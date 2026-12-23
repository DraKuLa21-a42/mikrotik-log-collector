"""Тести веб-API (потрібні fastapi та httpx)."""
import sys, pathlib, tempfile, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient
from collector.config import Config
from collector.db import Storage
from collector.parser import parse_syslog
from collector.web.app import create_app
from collector.web.auth import hash_password, Sessions, verify_password


def make_app():
    tmp = tempfile.mkdtemp()
    cfg = Config(db_path=f"{tmp}/logs.db")
    st = Storage(cfg.db_path)
    st.create_user("dmytro", hash_password("correct horse"))
    now = int(time.time())
    lines = [
        "firewall,info DROP input: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.5:51234->192.168.88.1:22, len 60",
        "system,error,critical login failure for user admin from 198.51.100.7 via ssh",
        "system,error,critical login failure for user <script>alert(1)</script> from 198.51.100.7 via ssh",
        "dhcp,info dhcp1 assigned 192.168.88.50 to AA:BB:CC:00:11:22",
        "wireless,info AA:BB:CC:00:11:22@wlan1: connected, signal strength -61",
    ]
    recs = []
    for i, l in enumerate(lines):
        r = parse_syslog(l, now - 60 * (len(lines) - i))
        r["device"], r["source_ip"] = "rb1", "192.168.88.1"
        recs.append(r)
    st.insert_many(recs)
    return TestClient(create_app(cfg)), cfg


def login(c, pw="correct horse"):
    return c.post("/api/login", json={"username": "Dmytro", "password": pw})


def test_password_and_session_primitives():
    h = hash_password("secret123")
    assert verify_password("secret123", h) and not verify_password("nope", h)
    s = Sessions(b"k" * 32, 60)
    users = {"u": {"pw_hash": h}}
    tok = s.issue("u", h)
    assert s.verify(tok, users.get) == "u"
    assert s.verify(tok + "x", users.get) is None
    users["u"] = {"pw_hash": hash_password("changed!!")}   # зміна пароля
    assert s.verify(tok, users.get) is None
    assert Sessions(b"z" * 32, 60).verify(tok, {"u": {"pw_hash": h}}.get) is None


def test_requires_login():
    c, _ = make_app()
    for path in ("/api/logs", "/api/pulse", "/api/meta", "/api/me"):
        assert c.get(path).status_code == 401
    assert c.get("/").status_code == 200           # сторінка входу віддається завжди
    assert c.get("/static/app.js").status_code == 200


def test_login_flow_and_cookie_flags():
    c, _ = make_app()
    assert login(c, "wrong").status_code == 401
    r = login(c)
    assert r.status_code == 200 and r.json()["user"] == "dmytro"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert c.get("/api/me").json()["user"] == "dmytro"
    c.post("/api/logout")
    assert c.get("/api/me").status_code == 401


def test_cookie_path_follows_base_path():
    tmp = tempfile.mkdtemp()
    cfg = Config(db_path=f"{tmp}/logs.db", base_path="/mikrotik")
    Storage(cfg.db_path).create_user("dmytro", hash_password("correct horse"))
    c = TestClient(create_app(cfg))
    r = login(c)
    assert "path=/mikrotik" in r.headers["set-cookie"].lower()


def test_brute_force_limit():
    c, _ = make_app()
    for _ in range(5):
        assert login(c, "bad").status_code == 401
    assert login(c, "bad").status_code == 429
    assert login(c).status_code == 429             # навіть з правильним паролем


def test_logs_filters_and_paging():
    c, _ = make_app()
    login(c)
    d = c.get("/api/logs").json()
    assert len(d["rows"]) == 5 and d["has_more"] is False
    assert d["rows"][0]["extra"] is None or isinstance(d["rows"][0]["extra"], dict)
    assert len(c.get("/api/logs", params={"event": "login_failure"}).json()["rows"]) == 2
    assert len(c.get("/api/logs", params={"ip": "198.51.100.7"}).json()["rows"]) == 2
    assert len(c.get("/api/logs", params={"mac": "aa:bb:cc:00:11:22"}).json()["rows"]) == 2
    assert len(c.get("/api/logs", params={"text": "signal"}).json()["rows"]) == 1
    assert len(c.get("/api/logs", params={"device": "nope"}).json()["rows"]) == 0
    p = c.get("/api/logs", params={"limit": 2}).json()
    assert len(p["rows"]) == 2 and p["has_more"] is True
    newest = max(r["id"] for r in d["rows"])
    assert c.get("/api/logs", params={"after_id": newest}).json()["rows"] == []
    assert len(c.get("/api/logs", params={"after_id": newest - 2}).json()["rows"]) == 2
    assert c.get("/api/logs", params={"limit": 9999}).status_code == 422


def test_fts_injection_is_harmless():
    c, _ = make_app()
    login(c)
    for q in ['"', "a OR b", "*", "NEAR(", "x' --", "message:foo"]:
        assert c.get("/api/logs", params={"text": q}).status_code == 200


def test_pulse_and_meta():
    c, _ = make_app()
    login(c)
    p = c.get("/api/pulse", params={"since": int(time.time()) - 3600}).json()
    assert sum(x["n"] for x in p["data"]) == 5 and p["step"] >= 60
    assert all(0 <= x["b"] < p["count"] for x in p["data"])
    m = c.get("/api/meta").json()
    assert m["devices"] == ["rb1"] and "login_failure" in m["events"]


def test_hide_rules_crud_apply_and_isolation():
    c, cfg = make_app()
    login(c)
    since = int(time.time()) - 3600
    r = c.post("/api/hide", json={"name": "dhcp", "kind": "glob", "pattern": "*assigned*"})
    assert r.status_code == 200
    rid = r.json()["id"]

    rows = c.get("/api/logs").json()["rows"]
    assert len(rows) == 4 and all("assigned" not in x["message"] for x in rows)
    p = c.get("/api/pulse", params={"since": since}).json()
    assert p["hidden"] == 1 and sum(x["n"] for x in p["data"]) == 4
    assert len(c.get("/api/logs", params={"nohide": 1}).json()["rows"]) == 5
    assert c.get("/api/pulse", params={"since": since, "nohide": 1}).json()["hidden"] == 0

    # вимкнення / зміна
    assert c.patch(f"/api/hide/{rid}", json={"enabled": False}).json()["enabled"] is False
    assert len(c.get("/api/logs").json()["rows"]) == 5
    assert c.patch(f"/api/hide/{rid}", json={"enabled": True, "kind": "contains",
                                              "pattern": "SIGNAL"}).status_code == 200
    rows = c.get("/api/logs").json()["rows"]
    assert len(rows) == 4 and all("signal" not in x["message"] for x in rows)

    # кілька правил діють разом (АБО), regex теж
    c.post("/api/hide", json={"kind": "regex", "pattern": r"^login failure for user (admin|root)"})
    rows = c.get("/api/logs").json()["rows"]       # сховано: wifi (SIGNAL) та вхід admin
    assert len(rows) == 3 and not any("signal" in x["message"] or "user admin" in x["message"] for x in rows)

    # валідація
    assert c.post("/api/hide", json={"kind": "regex", "pattern": "("}).status_code == 400
    assert c.post("/api/hide", json={"kind": "bogus", "pattern": "x"}).status_code == 422
    assert c.post("/api/hide", json={"kind": "glob", "pattern": ""}).status_code == 422
    assert c.patch(f"/api/hide/{rid}", json={"kind": "regex", "pattern": "("}).status_code == 400

    # попередній перегляд
    pv = c.get("/api/hide/preview", params={"kind": "contains", "pattern": "login failure"}).json()
    assert pv["count"] == 2 and len(pv["samples"]) == 2
    assert c.get("/api/hide/preview", params={"kind": "regex", "pattern": "("}).status_code == 400
    pv = c.get("/api/hide/preview", params={"kind": "contains", "pattern": "login failure",
                                            "device": "nope"}).json()
    assert pv["count"] == 0

    # ізоляція між користувачами
    Storage(cfg.db_path).create_user("other", hash_password("another pass1"))
    c2 = TestClient(c.app)
    assert c2.post("/api/login", json={"username": "other", "password": "another pass1"}).status_code == 200
    assert c2.get("/api/hide").json()["rules"] == []
    assert len(c2.get("/api/logs").json()["rows"]) == 5          # чужі правила не діють
    assert c2.delete(f"/api/hide/{rid}").status_code == 404
    assert c2.patch(f"/api/hide/{rid}", json={"enabled": False}).status_code == 404

    # видалення
    assert c.delete(f"/api/hide/{rid}").status_code == 200
    assert c.delete(f"/api/hide/{rid}").status_code == 404
    assert len(c.get("/api/hide").json()["rules"]) == 1
    assert c.get("/api/hide").status_code == 200


def test_hide_requires_login():
    c, _ = make_app()
    assert c.get("/api/hide").status_code == 401
    assert c.post("/api/hide", json={"kind": "glob", "pattern": "*"}).status_code == 401
    assert c.get("/api/hide/preview", params={"kind": "glob", "pattern": "*"}).status_code == 401


def test_hide_with_paging_and_filters_together():
    c, _ = make_app()
    login(c)
    c.post("/api/hide", json={"kind": "contains", "pattern": "login failure"})
    p = c.get("/api/logs", params={"limit": 2}).json()
    assert len(p["rows"]) == 2 and p["has_more"] is True         # 3 видимих із 5
    assert len(c.get("/api/logs", params={"limit": 2, "offset": 2}).json()["rows"]) == 1
    assert c.get("/api/logs", params={"event": "login_failure"}).json()["rows"] == []
    assert len(c.get("/api/logs", params={"event": "login_failure", "nohide": 1}).json()["rows"]) == 2


def test_distinct_values_match_naive_and_use_index():
    import random
    tmp = tempfile.mkdtemp()
    st = Storage(f"{tmp}/d.db")
    random.seed(3)
    recs = []
    for i in range(500):
        r = parse_syslog(random.choice([
            "firewall,info DROP input: in:e1, proto TCP, 1.1.1.1:1->2.2.2.2:2",
            "system,error,critical login failure for user a from 1.2.3.4 via ssh",
            "dhcp,info d assigned 192.168.88.5 to AA:BB:CC:00:11:22",
            "something unclassified"]), int(time.time()) - i)
        r["device"] = random.choice(["rb1", "rb2", "rb3", "gw"])
        recs.append(r)
    recs[0]["category"] = None                      # NULL не має потрапляти у вибірку
    st.insert_many(recs)
    got = st.distinct_values()
    for key, col in (("devices", "device"), ("categories", "category"), ("events", "event")):
        naive = sorted(r[0] for r in st.conn.execute(
            f"SELECT DISTINCT {col} FROM logs WHERE {col} IS NOT NULL"))
        assert got[key] == naive, (key, got[key], naive)
    assert "critical" in got["levels"] and "info" in got["levels"]
    plan = " ".join(r[3] for r in st.conn.execute(
        "EXPLAIN QUERY PLAN SELECT (ts - 0) / 60 AS b, category, COUNT(*) FROM logs "
        "WHERE ts >= 1 AND ts <= 99999999999 GROUP BY b, category"))
    assert "COVERING INDEX idx_logs_ts_cat" in plan, plan
    Storage(f"{tmp}/d.db").close()                  # повторне відкриття (міграція) ідемпотентне


def test_parallel_requests_use_separate_readers():
    from concurrent.futures import ThreadPoolExecutor
    c, _ = make_app()
    login(c)
    def hit(i):
        path = ("/api/logs", "/api/pulse", "/api/meta", "/api/hide")[i % 4]
        return c.get(path).status_code
    with ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(hit, range(48)))
    assert set(codes) == {200}
    # запис через окреме з'єднання одразу видно читачам
    assert c.post("/api/hide", json={"kind": "contains", "pattern": "signal"}).status_code == 200
    assert len(c.get("/api/logs").json()["rows"]) == 4


def test_xss_payload_stored_verbatim_and_headers():
    c, _ = make_app()
    r = login(c)
    rows = c.get("/api/logs", params={"event": "login_failure"}).json()["rows"]
    assert any("<script>" in (x["username"] or "") for x in rows)   # дані віддаємо як є (JSON)…
    resp = c.get("/")
    assert "script-src 'self'" in resp.headers["content-security-policy"]  # …а CSP + textContent захищають UI
    assert resp.headers["x-frame-options"] == "DENY"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)