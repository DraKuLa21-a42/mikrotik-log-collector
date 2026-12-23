import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from collector.parser import parse_syslog


def test_firewall_default_format():
    r = parse_syslog("<134>firewall,info DROP input: in:ether1 out:(unknown 0), "
                     "src-mac aa:bb:cc:dd:ee:ff, proto TCP (SYN), "
                     "203.0.113.5:51234->192.168.88.1:22, len 60")
    assert r["category"] == "firewall" and r["event"] == "firewall"
    assert r["src_ip"] == "203.0.113.5" and r["src_port"] == 51234
    assert r["dst_ip"] == "192.168.88.1" and r["dst_port"] == 22
    assert r["proto"] == "TCP" and r["in_iface"] == "ether1"
    assert r["out_iface"] == "(unknown 0)" and r["mac"] == "AA:BB:CC:DD:EE:FF"
    assert r["level"] == "info" and r["extra"]["chain"] == "input"
    assert r["extra"]["prefix"] == "DROP"


def test_firewall_icmp_no_ports():
    r = parse_syslog("firewall,info forward: in:LAN out:WAN, proto ICMP "
                     "(type 8, code 0), 192.168.88.10->8.8.8.8, len 84")
    assert r["src_ip"] == "192.168.88.10" and r["src_port"] is None
    assert r["dst_ip"] == "8.8.8.8" and r["proto"] == "ICMP"


def test_login_failure_bsd_format():
    r = parse_syslog("<187>Oct 30 12:00:01 MikroTik system,error,critical "
                     "login failure for user admin from 198.51.100.7 via ssh")
    assert r["event"] == "login_failure" and r["category"] == "auth"
    assert r["username"] == "admin" and r["src_ip"] == "198.51.100.7"
    assert r["extra"]["service"] == "ssh" and r["hostname"] == "MikroTik"
    assert r["level"] == "critical"


def test_login_success_and_logout():
    r = parse_syslog("system,info,account user admin logged in from 192.168.88.5 via winbox")
    assert r["event"] == "login_success" and r["extra"]["service"] == "winbox"
    r = parse_syslog("system,info,account user admin logged out from 192.168.88.5 via winbox")
    assert r["event"] == "logout"


def test_dhcp():
    r = parse_syslog("dhcp,info dhcp1 assigned 192.168.88.50 to AA:BB:CC:00:11:22")
    assert r["event"] == "dhcp_assigned" and r["dst_ip"] == "192.168.88.50"
    assert r["mac"] == "AA:BB:CC:00:11:22" and r["category"] == "dhcp"
    r = parse_syslog("dhcp,info dhcp1 deassigned 192.168.88.50 from AA:BB:CC:00:11:22")
    assert r["event"] == "dhcp_deassigned"


def test_wifi():
    r = parse_syslog("wireless,info AA:BB:CC:00:11:22@wlan1: connected, signal strength -61")
    assert r["event"] == "wifi_connected" and r["in_iface"] == "wlan1"
    assert r["extra"]["signal"] == -61
    r = parse_syslog("wireless,info AA:BB:CC:00:11:22@wlan1: disconnected, received deauth: sending station leaving (3)")
    assert r["event"] == "wifi_disconnected"


def test_vpn():
    r = parse_syslog("l2tp,ppp,info vpnuser logged in, 10.10.10.2 from 203.0.113.9")
    assert r["category"] == "vpn" and r["event"] == "vpn_login"
    assert r["username"] == "vpnuser" and r["dst_ip"] == "10.10.10.2"
    assert r["src_ip"] == "203.0.113.9"
    r = parse_syslog("l2tp,ppp,info <l2tp-vpnuser>: terminating... - peer is not responding")
    assert r["event"] == "vpn_other" and r["username"] == "vpnuser"


def test_unknown_is_kept():
    r = parse_syslog("щось зовсім незрозуміле")
    assert r["event"] == "other" and r["message"] == "щось зовсім незрозуміле"
    assert r["topics"] is None


def test_pri_decoding():
    r = parse_syslog("<189>system,info something happened")
    assert r["facility"] == 23 and r["severity"] == 5


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
