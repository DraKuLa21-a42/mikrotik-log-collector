"""Парсер syslog-повідомлень MikroTik RouterOS.

Підтримує і формат за замовчуванням (`<PRI>topics message`),
і BSD-формат (`<PRI>Oct 30 12:00:00 host topics message`).
Нерозпізнане повідомлення не губиться: event='other', текст зберігається.
"""
from __future__ import annotations

import re
import time
from datetime import datetime
from typing import Any

PRI_RE = re.compile(r"^<(\d{1,3})>")
BSD_TS_RE = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) ")
TOPICS_RE = re.compile(r"^[a-z0-9_!\-]+(?:,[a-z0-9_!\-]+)+$")
KNOWN_SINGLE_TOPICS = {"firewall", "dhcp", "wireless", "system", "account",
                       "ppp", "l2tp", "ovpn", "pptp", "sstp", "ipsec",
                       "wireguard", "pppoe", "info", "error", "warning",
                       "critical", "debug", "script", "route", "ospf", "bgp"}

LEVELS = ("critical", "error", "warning", "info", "debug")
VPN_TOPICS = {"ppp", "l2tp", "ovpn", "pptp", "sstp", "pppoe", "ipsec", "wireguard"}
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
MAC = r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"

CONN_RE = re.compile(IP + r"(?::(\d+))?->" + IP + r"(?::(\d+))?")
IN_RE = re.compile(r"\bin:(\([^)]*\)|[^,\s]+)")
OUT_RE = re.compile(r"\bout:(\([^)]*\)|[^,\s]+)")
SRC_MAC_RE = re.compile(r"\bsrc-mac " + MAC)
PROTO_RE = re.compile(r"\bproto (\w+)(?: \(([^)]*)\))?")
LEN_RE = re.compile(r"\blen (\d+)")
CHAIN_RE = re.compile(r"^(?:(\S+) )?(\S+): in:")

LOGIN_FAIL_RE = re.compile(r"login failure for user (\S+) from " + IP + r" via (\S+)")
LOGIN_OK_RE = re.compile(r"user (\S+) logged in from " + IP + r" via (\S+)")
LOGOUT_RE = re.compile(r"user (\S+) logged out from " + IP + r" via (\S+)")
DHCP_RE = re.compile(r"^(\S+) (assigned|deassigned) " + IP + r" (?:to|from) " + MAC)
DHCP_OFFER_RE = re.compile(r"^(\S+) offering lease " + IP + r" for " + MAC)
WIFI_RE = re.compile(MAC + r"@(\S+?): (connected|disconnected)(?:, (.*))?")
SIGNAL_RE = re.compile(r"signal strength (-?\d+)")
VPN_LOGIN_RE = re.compile(r"^(\S+) logged (in|out)(?:, " + IP + r")?(?: from " + IP + r")?")
VPN_IFACE_RE = re.compile(r"^<(?:[a-z0-9]+-)?([^>]+)>:")


def _split_header(raw: str) -> tuple[int | None, str | None, str | None, str]:
    """Повертає (pri, bsd_timestamp_str, hostname, rest)."""
    s = raw.strip()
    pri = None
    m = PRI_RE.match(s)
    if m:
        pri = int(m.group(1))
        s = s[m.end():]
    ts_str = host = None
    m = BSD_TS_RE.match(s)
    if m:
        ts_str = m.group(0).strip()
        s = s[m.end():]
        host, _, s = s.partition(" ")
    return pri, ts_str, host, s


def _device_ts(ts_str: str) -> float | None:
    m = BSD_TS_RE.match(ts_str + " ")
    if not m or m.group(1) not in MONTHS:
        return None
    now = datetime.now()
    try:
        dt = datetime(now.year, MONTHS[m.group(1)], int(m.group(2)),
                      int(m.group(3)), int(m.group(4)), int(m.group(5)))
    except ValueError:
        return None
    if dt > now and (dt - now).days > 1:   # перехід через Новий рік
        dt = dt.replace(year=dt.year - 1)
    return dt.timestamp()


def _split_topics(rest: str) -> tuple[str, str]:
    first, _, tail = rest.partition(" ")
    if first and (TOPICS_RE.match(first) or first in KNOWN_SINGLE_TOPICS):
        return first, tail
    return "", rest


def _int(v: str | None) -> int | None:
    return int(v) if v else None


def _classify(topics: list[str], msg: str) -> dict[str, Any]:
    out: dict[str, Any] = {"category": "system", "event": "other"}
    tset = set(topics)

    # --- firewall ---
    if "firewall" in tset or (CONN_RE.search(msg) and " in:" in msg):
        out["category"], out["event"] = "firewall", "firewall"
        m = CONN_RE.search(msg)
        if m:
            out.update(src_ip=m.group(1), src_port=_int(m.group(2)),
                       dst_ip=m.group(3), dst_port=_int(m.group(4)))
        if (m := IN_RE.search(msg)):
            out["in_iface"] = m.group(1)
        if (m := OUT_RE.search(msg)):
            out["out_iface"] = m.group(1)
        if (m := SRC_MAC_RE.search(msg)):
            out["mac"] = m.group(1).upper()
        if (m := PROTO_RE.search(msg)):
            out["proto"] = m.group(1).upper()
            if m.group(2):
                out.setdefault("extra", {})["flags"] = m.group(2)
        if (m := LEN_RE.search(msg)):
            out.setdefault("extra", {})["len"] = int(m.group(1))
        if (m := CHAIN_RE.match(msg)):
            out.setdefault("extra", {})["chain"] = m.group(2)
            if m.group(1):
                out["extra"]["prefix"] = m.group(1)
        return out

    # --- вхід в роутер ---
    for rx, ev in ((LOGIN_FAIL_RE, "login_failure"),
                   (LOGIN_OK_RE, "login_success"),
                   (LOGOUT_RE, "logout")):
        if (m := rx.search(msg)):
            out.update(category="auth", event=ev, username=m.group(1),
                       src_ip=m.group(2))
            out.setdefault("extra", {})["service"] = m.group(3)
            return out

    # --- DHCP ---
    if (m := DHCP_RE.match(msg)):
        out.update(category="dhcp", event=f"dhcp_{m.group(2)}",
                   dst_ip=m.group(3), mac=m.group(4).upper())
        out.setdefault("extra", {})["server"] = m.group(1)
        return out
    if (m := DHCP_OFFER_RE.match(msg)):
        out.update(category="dhcp", event="dhcp_offer",
                   dst_ip=m.group(2), mac=m.group(3).upper())
        out.setdefault("extra", {})["server"] = m.group(1)
        return out

    # --- wireless ---
    if (m := WIFI_RE.search(msg)):
        out.update(category="wifi", event=f"wifi_{m.group(3)}",
                   mac=m.group(1).upper(), in_iface=m.group(2))
        detail = m.group(4) or ""
        if (s := SIGNAL_RE.search(detail)):
            out.setdefault("extra", {})["signal"] = int(s.group(1))
        if detail:
            out.setdefault("extra", {})["detail"] = detail
        return out

    # --- VPN / PPP ---
    if tset & VPN_TOPICS:
        out["category"] = "vpn"
        out["event"] = "vpn_other"
        if (m := VPN_LOGIN_RE.match(msg)):
            out["event"] = f"vpn_log{m.group(2)}"   # vpn_login / vpn_logout
            out["username"] = m.group(1)
            out["dst_ip"] = m.group(3)               # виданий клієнту IP
            out["src_ip"] = m.group(4)               # зовнішній IP клієнта
        elif (m := VPN_IFACE_RE.match(msg)):
            out["username"] = m.group(1)
        return out

    if "account" in tset:
        out["category"] = "auth"
    elif "wireless" in tset:
        out["category"] = "wifi"
    elif "dhcp" in tset:
        out["category"] = "dhcp"
    return out


def parse_syslog(raw: str, received_at: float | None = None,
                 use_device_timestamp: bool = False) -> dict[str, Any]:
    """Розбирає один рядок syslog у словник полів для БД."""
    received_at = received_at or time.time()
    pri, ts_str, host, rest = _split_header(raw)
    topics_str, msg = _split_topics(rest)
    topics = [t for t in topics_str.split(",") if t]

    rec: dict[str, Any] = {
        "ts": int(received_at),
        "received_at": int(received_at),
        "hostname": host,
        "facility": pri >> 3 if pri is not None else None,
        "severity": pri & 7 if pri is not None else None,
        "level": next((l for l in LEVELS if l in topics), None),  # найвищий рівень
        "topics": topics_str or None,
        "message": msg.strip() or raw.strip(),
        "raw": raw.strip(),
    }
    if use_device_timestamp and ts_str and (dts := _device_ts(ts_str)):
        rec["ts"] = int(dts)

    rec.update(_classify(topics, rec["message"]))
    return rec
