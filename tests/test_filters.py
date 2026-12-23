import sys, pathlib, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from collector.config import Config
from collector.db import Storage
from collector.filters import ExcludeRules, RuleError, make_matcher, validate_hide
from collector.parser import parse_syslog
from collector.server import Collector

FW = "firewall,info DROP input: in:ether1 out:(unknown 0), proto UDP, 192.168.88.10:5353->224.0.0.251:5353, len 80"
LOGIN = "system,info,account user admin logged in from 192.168.88.5 via winbox"
FAIL = "system,error,critical login failure for user root from 198.51.100.7 via ssh"
DHCP = "dhcp,info dhcp1 offering lease 192.168.88.50 for AA:BB:CC:00:11:22 without success"


def rec(line, device="office-rb"):
    r = parse_syslog(line)
    r["device"] = device
    return r


def hit(specs, line, **kw):
    rule = ExcludeRules(specs).match(rec(line, **kw))
    return rule.name if rule else None


def test_glob_is_full_match_and_case_insensitive():
    assert hit([{"name": "g", "glob": "*LOGGED IN FROM 192.168.88.*"}], LOGIN) == "g"
    assert hit([{"glob": "logged in"}], LOGIN) is None            # без * — не повний збіг
    assert hit([{"glob": "user admin logged in*"}], LOGIN) == "#1"


def test_regex_and_contains():
    assert hit([{"regex": r"offering lease .* without success"}], DHCP) == "#1"
    assert hit([{"regex": r"^offering"}], DHCP) is None            # повідомлення починається з "dhcp1 ..."
    assert hit([{"regex": r"(?i)WINBOX"}], LOGIN) == "#1"
    assert hit([{"contains": ["nothing", "WinBox"]}], LOGIN) == "#1"


def test_and_inside_rule_or_between_rules():
    both = [{"name": "a", "contains": "logged in", "device": "other-*"}]
    assert hit(both, LOGIN) is None                                # device не збігся
    assert hit(both, LOGIN, device="other-1") == "a"
    two = [{"name": "a", "contains": "nothing"}, {"name": "b", "event": "login_failure"}]
    assert hit(two, FAIL) == "b"


def test_field_conditions():
    assert hit([{"category": "firewall", "dst_ip": "224.0.0.0/4"}], FW) == "#1"
    assert hit([{"dst_ip": "10.0.0.0/8"}], FW) is None
    assert hit([{"src_ip": ["10.0.0.0/8", "192.168.88.0/24"]}], FW) == "#1"
    assert hit([{"dst_port": [53, "5000-6000"]}], FW) == "#1"
    assert hit([{"dst_port": 53}], FW) is None
    assert hit([{"proto": "udp"}], FW) == "#1"
    assert hit([{"topics": "firewall"}], FW) == "#1"
    assert hit([{"topics": "info"}], FW) == "#1"
    assert hit([{"level": "critical"}], FAIL) == "#1"
    assert hit([{"mac": "aa:bb:cc:00:11:22"}], DHCP) == "#1"
    assert hit([{"src_ip": "192.168.88.0/24"}], LOGIN) == "#1"     # src_ip з події входу
    assert hit([{"dst_port": 22}], LOGIN) is None                  # поля немає -> не збіг


def test_invalid_rules_are_rejected_with_clear_errors():
    for bad, needle in [({}, "жодної умови"), ({"name": "x"}, "жодної умови"),
                        ({"regex": "("}, "regex"), ({"colour": "red"}, "невідомі"),
                        ({"src_ip": "not-an-ip"}, "правило"), ({"dst_port": "abc"}, "порт")]:
        try:
            ExcludeRules([bad])
        except RuleError as e:
            assert needle in str(e), (bad, str(e))
        else:
            raise AssertionError(f"має бути помилка для {bad}")


def test_collector_drops_excluded_and_counts():
    tmp = tempfile.mkdtemp()
    cfg = Config(db_path=f"{tmp}/l.db", exclude=[{"name": "winbox", "contains": "via winbox"}])
    c = Collector(cfg)
    c.handle(LOGIN.encode(), "192.168.88.1")
    c.handle(FAIL.encode(), "192.168.88.1")
    assert c.queue.qsize() == 1 and c.received == 1 and c.excluded == {"winbox": 1}


def test_prune_dry_run_and_delete():
    tmp = tempfile.mkdtemp()
    st = Storage(f"{tmp}/l.db")
    now = int(time.time())
    recs = []
    for i, line in enumerate([LOGIN, LOGIN, FAIL, FW, DHCP]):
        r = parse_syslog(line, now - i); r["device"] = "rb"; recs.append(r)
    st.insert_many(recs)
    rules = ExcludeRules([{"name": "w", "contains": "winbox"}, {"name": "d", "regex": "without success"}])
    ids = [r["id"] for batch in st.scan(2) for r in batch if rules.match(r)]
    assert len(ids) == 3
    assert st.delete_ids(ids) == 3
    left = st.search(limit=10)
    assert len(left) == 2
    assert st.search(text="winbox") == []                         # FTS теж очищено


def test_make_matcher_and_validate_hide():
    assert make_matcher("contains", "ADDRESS-LIST")("added 1.2.3.4 to address-list x")
    assert make_matcher("glob", "*address-list*")("Added to ADDRESS-LIST blocklist")
    assert not make_matcher("glob", "address-list")("added to address-list")      # повний збіг
    assert make_matcher("regex", r"to address-list \S+$")("added 1.1.1.1 to address-list bl")
    for kind, pat in [("regex", "("), ("nope", "x"), ("glob", ""), ("glob", "a" * 501)]:
        try:
            validate_hide(kind, pat)
        except RuleError:
            pass
        else:
            raise AssertionError((kind, pat))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)