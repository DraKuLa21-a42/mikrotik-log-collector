"""Правила виключення повідомлень (секції [[exclude]] у config.toml).

Усередині одного правила всі вказані умови мають збігтися (AND).
Між правилами — АБО: достатньо, щоб спрацювало будь-яке.
Будь-яка умова може бути рядком або списком рядків (збіг з будь-яким елементом).

Умови по тексту повідомлення (без префікса з темами RouterOS):
  glob      маска з * та ?, порівнюється з УСІМ повідомленням (регістр неважливий)
  regex     регулярний вираз, пошук у будь-якому місці (re.search; (?i) — без регістру)
  contains  підрядок (регістр неважливий)

Умови по полях запису:
  device, category, event, level, topics, proto, username, mac   (маски * ?)
  src_ip, dst_ip                                                 (IP або CIDR)
  src_port, dst_port                                             (число або "1000-2000")
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from typing import Any, Callable

TEXT_KEYS = ("glob", "regex", "contains")
GLOB_FIELDS = ("device", "category", "event", "level", "proto", "username", "mac")
IP_FIELDS = ("src_ip", "dst_ip")
PORT_FIELDS = ("src_port", "dst_port")
ALLOWED = set(TEXT_KEYS) | set(GLOB_FIELDS) | set(IP_FIELDS) | set(PORT_FIELDS) | {"topics", "name"}


class RuleError(ValueError):
    pass


def _as_list(v: Any) -> list:
    return list(v) if isinstance(v, (list, tuple)) else [v]


def _glob(pattern: str) -> re.Pattern:
    return re.compile(fnmatch.translate(pattern), re.IGNORECASE | re.DOTALL)


def _port_range(v: Any) -> tuple[int, int]:
    if isinstance(v, int) and not isinstance(v, bool):
        return v, v
    s = str(v).strip()
    lo, sep, hi = s.partition("-")
    try:
        return (int(lo), int(hi)) if sep else (int(lo), int(lo))
    except ValueError:
        raise RuleError(f"некоректний порт або діапазон: {v!r}") from None


class Rule:
    def __init__(self, spec: dict, index: int):
        if not isinstance(spec, dict):
            raise RuleError(f"правило #{index + 1}: очікується таблиця [[exclude]]")
        self.name = str(spec.get("name") or f"#{index + 1}")
        unknown = set(spec) - ALLOWED
        if unknown:
            raise RuleError(f"правило {self.name}: невідомі ключі {sorted(unknown)}; "
                            f"дозволені: {sorted(ALLOWED)}")
        self.checks: list[Callable[[dict], bool]] = []
        try:
            self._build(spec)
        except re.error as e:
            raise RuleError(f"правило {self.name}: некоректний regex: {e}") from None
        except ValueError as e:
            if isinstance(e, RuleError):
                raise RuleError(f"правило {self.name}: {e}") from None
            raise RuleError(f"правило {self.name}: {e}") from None
        if not self.checks:
            raise RuleError(f"правило {self.name}: не вказано жодної умови")

    def _build(self, spec: dict) -> None:
        add = self.checks.append
        if "glob" in spec:
            rxs = [_glob(str(p)) for p in _as_list(spec["glob"])]
            add(lambda r, rxs=rxs: any(x.match(r.get("message") or "") for x in rxs))
        if "regex" in spec:
            rxs = [re.compile(str(p)) for p in _as_list(spec["regex"])]
            add(lambda r, rxs=rxs: any(x.search(r.get("message") or "") for x in rxs))
        if "contains" in spec:
            subs = [str(s).lower() for s in _as_list(spec["contains"])]
            add(lambda r, subs=subs: any(s in (r.get("message") or "").lower() for s in subs))

        for key in GLOB_FIELDS:
            if key in spec:
                pats = [str(p).upper() if key == "mac" else str(p) for p in _as_list(spec[key])]
                rxs = [_glob(p) for p in pats]
                add(lambda r, k=key, rxs=rxs: r.get(k) is not None
                    and any(x.match(str(r[k])) for x in rxs))
        if "topics" in spec:
            rxs = [_glob(str(p)) for p in _as_list(spec["topics"])]
            def topics_check(r, rxs=rxs):
                raw = r.get("topics") or ""
                parts = [t for t in raw.split(",") if t] + [raw]
                return any(x.match(p) for x in rxs for p in parts)
            add(topics_check)

        for key in IP_FIELDS:
            if key in spec:
                nets = [ipaddress.ip_network(str(n), strict=False) for n in _as_list(spec[key])]
                def ip_check(r, k=key, nets=nets):
                    try:
                        ip = ipaddress.ip_address(r.get(k) or "")
                    except ValueError:
                        return False
                    return any(ip in n for n in nets if n.version == ip.version)
                add(ip_check)
        for key in PORT_FIELDS:
            if key in spec:
                ranges = [_port_range(v) for v in _as_list(spec[key])]
                add(lambda r, k=key, ranges=ranges: r.get(k) is not None
                    and any(lo <= int(r[k]) <= hi for lo, hi in ranges))

    def matches(self, rec: dict) -> bool:
        return all(check(rec) for check in self.checks)


class ExcludeRules:
    def __init__(self, specs: list[dict] | None = None):
        self.rules = [Rule(s, i) for i, s in enumerate(specs or [])]

    def __bool__(self) -> bool:
        return bool(self.rules)

    def __len__(self) -> int:
        return len(self.rules)

    def match(self, rec: dict) -> Rule | None:
        for rule in self.rules:
            if rule.matches(rec):
                return rule
        return None


# ---------- правила приховування в інтерфейсі ----------
HIDE_KINDS = ("contains", "glob", "regex")
MAX_PATTERN = 500


def make_matcher(kind: str, pattern: str) -> Callable[[str], bool]:
    """Повертає функцію text -> bool для одного типу правила."""
    if kind == "regex":
        rx = re.compile(pattern)
        return lambda t: rx.search(t) is not None
    if kind == "glob":
        rx = _glob(pattern)
        return lambda t: rx.match(t) is not None
    if kind == "contains":
        needle = pattern.lower()
        return lambda t: needle in t.lower()
    raise RuleError(f"невідомий тип правила: {kind!r}")


def validate_hide(kind: str, pattern: str) -> None:
    if kind not in HIDE_KINDS:
        raise RuleError(f"тип має бути одним із {HIDE_KINDS}")
    if not pattern:
        raise RuleError("шаблон порожній")
    if len(pattern) > MAX_PATTERN:
        raise RuleError(f"шаблон задовгий (максимум {MAX_PATTERN} символів)")
    try:
        make_matcher(kind, pattern)
    except re.error as e:
        raise RuleError(f"некоректний regex: {e}") from None