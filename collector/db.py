"""SQLite-сховище (WAL + FTS5 для повнотекстового пошуку)."""
from __future__ import annotations

import json
import sqlite3
import time
from functools import lru_cache

from .parser import LEVELS
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 4

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
    id          INTEGER PRIMARY KEY,
    ts          INTEGER NOT NULL,          -- unix time (UTC)
    received_at INTEGER NOT NULL,
    device      TEXT    NOT NULL,
    source_ip   TEXT,
    facility    INTEGER,
    severity    INTEGER,
    level       TEXT,
    topics      TEXT,
    category    TEXT,                      -- firewall/auth/dhcp/wifi/vpn/system
    event       TEXT,                      -- login_failure, dhcp_assigned, ...
    src_ip      TEXT,
    src_port    INTEGER,
    dst_ip      TEXT,
    dst_port    INTEGER,
    proto       TEXT,
    in_iface    TEXT,
    out_iface   TEXT,
    mac         TEXT,
    username    TEXT,
    extra       TEXT,                      -- JSON
    message     TEXT    NOT NULL,
    raw         TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_ts        ON logs(ts);
CREATE INDEX IF NOT EXISTS idx_logs_device_ts ON logs(device, ts);
CREATE INDEX IF NOT EXISTS idx_logs_event_ts  ON logs(event, ts);
CREATE INDEX IF NOT EXISTS idx_logs_cat_ts    ON logs(category, ts);
-- покриваючий індекс для графіка: рахує категорії, не читаючи таблицю
CREATE INDEX IF NOT EXISTS idx_logs_ts_cat    ON logs(ts, category);
CREATE INDEX IF NOT EXISTS idx_logs_src_ts    ON logs(src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_logs_user_ts   ON logs(username, ts);
CREATE INDEX IF NOT EXISTS idx_logs_mac       ON logs(mac);

CREATE TABLE IF NOT EXISTS users (
    username   TEXT PRIMARY KEY,
    pw_hash    TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hide_rules (
    id         INTEGER PRIMARY KEY,
    username   TEXT    NOT NULL,
    name       TEXT    NOT NULL DEFAULT '',
    kind       TEXT    NOT NULL,           -- contains / glob / regex
    pattern    TEXT    NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hide_user ON hide_rules(username);

CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(
    message, content='logs', content_rowid='id');
CREATE TRIGGER IF NOT EXISTS logs_ai AFTER INSERT ON logs BEGIN
    INSERT INTO logs_fts(rowid, message) VALUES (new.id, new.message);
END;
CREATE TRIGGER IF NOT EXISTS logs_ad AFTER DELETE ON logs BEGIN
    INSERT INTO logs_fts(logs_fts, rowid, message)
    VALUES ('delete', old.id, old.message);
END;
"""

@lru_cache(maxsize=256)
def _cached_matcher(kind: str, pattern: str):
    from .filters import make_matcher
    return make_matcher(kind, pattern)


def _msg_hide(kind: str, pattern: str, text: str | None) -> int:
    """SQL-функція: 1, якщо повідомлення підпадає під правило приховування."""
    try:
        return 1 if _cached_matcher(kind, pattern)(text or "") else 0
    except Exception:
        return 0


COLUMNS = ("ts", "received_at", "device", "source_ip", "facility", "severity",
           "level", "topics", "category", "event", "src_ip", "src_port",
           "dst_ip", "dst_port", "proto", "in_iface", "out_iface", "mac",
           "username", "extra", "message", "raw")
INSERT_SQL = (f"INSERT INTO logs ({','.join(COLUMNS)}) "
              f"VALUES ({','.join(':' + c for c in COLUMNS)})")


def _fts_query(text: str) -> str:
    """Безпечний FTS5-запит: кожне слово в лапках, зв'язка AND."""
    return " ".join('"' + t.replace('"', '""') + '"' for t in text.split())


class Storage:
    def __init__(self, path: str, readonly: bool = False):
        if not readonly:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        uri = f"file:{path}?mode={'ro' if readonly else 'rwc'}"
        self.conn = sqlite3.connect(uri, uri=True, check_same_thread=False,
                                    timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.create_function("msg_hide", 3, _msg_hide, deterministic=True)
        if not readonly:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)
            self.conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self.conn.commit()

    def insert_many(self, records: list[dict[str, Any]]) -> None:
        rows = []
        for r in records:
            row = {c: r.get(c) for c in COLUMNS}
            if isinstance(row["extra"], dict):
                row["extra"] = json.dumps(row["extra"], ensure_ascii=False)
            rows.append(row)
        with self.conn:
            self.conn.executemany(INSERT_SQL, rows)

    def purge(self, retention_days: int) -> int:
        if retention_days <= 0:
            return 0
        cutoff = int(time.time()) - retention_days * 86400
        with self.conn:
            cur = self.conn.execute("DELETE FROM logs WHERE ts < ?", (cutoff,))
        return cur.rowcount

    @staticmethod
    def _where(*, text=None, device=None, category=None, event=None, ip=None,
               username=None, mac=None, level=None, since=None, until=None,
               after_id=None, hide=None) -> tuple[str, list]:
        where: list[str] = []
        args: list[Any] = []
        if text:
            where.append("id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?)")
            args.append(_fts_query(text))
        for col, val in (("device", device), ("category", category),
                         ("event", event), ("username", username),
                         ("level", level)):
            if val:
                where.append(f"{col} = ?")
                args.append(val)
        if ip:
            where.append("(src_ip = ? OR dst_ip = ?)")
            args += [ip, ip]
        if mac:
            where.append("mac = ?")
            args.append(mac.upper())
        if since:
            where.append("ts >= ?")
            args.append(since)
        if until:
            where.append("ts <= ?")
            args.append(until)
        if after_id:
            where.append("id > ?")
            args.append(after_id)
        for kind, pattern in hide or ():       # правила приховування — в кінці
            where.append("NOT msg_hide(?, ?, message)")
            args += [kind, pattern]
        return (" WHERE " + " AND ".join(where)) if where else "", args

    def search(self, *, limit: int = 100, offset: int = 0,
               **filters) -> list[dict[str, Any]]:
        clause, args = self._where(**filters)
        sql = (f"SELECT * FROM logs{clause} "
               "ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?")
        return [dict(r) for r in self.conn.execute(sql, [*args, limit, offset])]

    NICE_STEPS = (60, 300, 900, 1800, 3600, 7200, 21600, 43200,
                  86400, 172800, 604800)

    def histogram(self, *, buckets: int = 60, **filters) -> dict[str, Any]:
        """Кількість подій по категоріях у часових кошиках."""
        filters.pop("after_id", None)
        hide = filters.pop("hide", None)
        until = filters.get("until") or int(time.time())
        since = filters.get("since")
        if not since:
            since = self.conn.execute("SELECT MIN(ts) FROM logs").fetchone()[0]
            since = since or until - 3600
        span = max(until - since, 60)
        step = next((s for s in self.NICE_STEPS if span / s <= buckets),
                    self.NICE_STEPS[-1])
        start = since - since % step
        clause, args = self._where(**{**filters, "since": start, "until": until,
                                      "hide": hide})
        rows = self.conn.execute(
            f"SELECT (ts - ?) / ? AS b, category, COUNT(*) AS n "
            f"FROM logs{clause} GROUP BY b, category", [start, step, *args])
        data = [{"b": r["b"], "category": r["category"] or "system",
                 "n": r["n"]} for r in rows]
        hidden = 0
        if hide:
            base, bargs = self._where(**{**filters, "since": start, "until": until})
            total = self.conn.execute(f"SELECT COUNT(*) FROM logs{base}", bargs).fetchone()[0]
            hidden = max(0, total - sum(d["n"] for d in data))
        return {"start": start, "end": until, "step": step,
                "count": (until - start) // step + 1, "data": data, "hidden": hidden}

    def _distinct(self, col: str) -> list[str]:
        """Унікальні значення колонки без повного перегляду таблиці.

        «Loose index scan»: кожен крок стрибає до наступного значення через
        індекс, тож вартість залежить від кількості різних значень, а не записів.
        Колонка має бути першою в якомусь індексі (device, category, event).
        """
        sql = (f"WITH RECURSIVE t(x) AS (SELECT MIN({col}) FROM logs "
               f"UNION ALL SELECT (SELECT MIN({col}) FROM logs WHERE {col} > t.x) "
               f"FROM t WHERE x IS NOT NULL) SELECT x FROM t WHERE x IS NOT NULL")
        return [r[0] for r in self.conn.execute(sql)]

    def distinct_values(self) -> dict[str, list[str]]:
        return {"devices": self._distinct("device"),
                "categories": self._distinct("category"),
                "events": self._distinct("event"),
                "levels": list(LEVELS)}     # фіксований набір; індексу по level немає

    # ---- службові дані та користувачі ----
    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                              (key, value))

    def get_user(self, username: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM users WHERE username=?",
                                (username,)).fetchone()
        return dict(row) if row else None

    def create_user(self, username: str, pw_hash: str) -> bool:
        try:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO users(username, pw_hash, created_at) VALUES (?,?,?)",
                    (username, pw_hash, int(time.time())))
            return True
        except sqlite3.IntegrityError:
            return False

    def set_password(self, username: str, pw_hash: str) -> bool:
        with self.conn:
            cur = self.conn.execute("UPDATE users SET pw_hash=? WHERE username=?",
                                    (pw_hash, username))
        return cur.rowcount > 0

    # ---- правила приховування (окремі для кожного користувача) ----
    def list_hide_rules(self, username: str) -> list[dict[str, Any]]:
        return [dict(r, enabled=bool(r["enabled"])) for r in self.conn.execute(
            "SELECT id, name, kind, pattern, enabled FROM hide_rules "
            "WHERE username=? ORDER BY id", (username,))]

    def active_hide(self, username: str) -> list[tuple[str, str]]:
        return [(r[0], r[1]) for r in self.conn.execute(
            "SELECT kind, pattern FROM hide_rules WHERE username=? AND enabled=1 "
            "ORDER BY id", (username,))]

    def add_hide_rule(self, username: str, name: str, kind: str, pattern: str,
                      enabled: bool = True) -> dict[str, Any]:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO hide_rules(username, name, kind, pattern, enabled, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (username, name, kind, pattern, int(enabled), int(time.time())))
        return {"id": cur.lastrowid, "name": name, "kind": kind,
                "pattern": pattern, "enabled": enabled}

    def get_hide_rule(self, rule_id: int, username: str) -> dict[str, Any] | None:
        r = self.conn.execute(
            "SELECT id, name, kind, pattern, enabled FROM hide_rules "
            "WHERE id=? AND username=?", (rule_id, username)).fetchone()
        return dict(r, enabled=bool(r["enabled"])) if r else None

    def update_hide_rule(self, rule_id: int, username: str, **fields) -> bool:
        cols = [k for k in ("name", "kind", "pattern", "enabled") if k in fields]
        if not cols:
            return self.get_hide_rule(rule_id, username) is not None
        vals = [int(fields[k]) if k == "enabled" else fields[k] for k in cols]
        with self.conn:
            cur = self.conn.execute(
                f"UPDATE hide_rules SET {', '.join(c + '=?' for c in cols)} "
                "WHERE id=? AND username=?", [*vals, rule_id, username])
        return cur.rowcount > 0

    def delete_hide_rule(self, rule_id: int, username: str) -> bool:
        with self.conn:
            cur = self.conn.execute("DELETE FROM hide_rules WHERE id=? AND username=?",
                                    (rule_id, username))
        return cur.rowcount > 0

    def preview_hide(self, kind: str, pattern: str, **filters) -> dict[str, Any]:
        """Скільки записів у поточній вибірці збігається з правилом + кілька прикладів."""
        filters.pop("hide", None)
        filters.pop("after_id", None)
        clause, args = self._where(**filters)
        cond = "msg_hide(?, ?, message)"
        sql_where = f"{clause} AND {cond}" if clause else f" WHERE {cond}"
        count = self.conn.execute(f"SELECT COUNT(*) FROM logs{sql_where}",
                                  [*args, kind, pattern]).fetchone()[0]
        samples = [r[0] for r in self.conn.execute(
            f"SELECT message FROM logs{sql_where} ORDER BY ts DESC, id DESC LIMIT 5",
            [*args, kind, pattern])]
        return {"count": count, "samples": samples}

    def delete_user(self, username: str) -> bool:
        with self.conn:
            self.conn.execute("DELETE FROM hide_rules WHERE username=?", (username,))
            cur = self.conn.execute("DELETE FROM users WHERE username=?", (username,))
        return cur.rowcount > 0

    def list_users(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT username, created_at FROM users ORDER BY username")]

    def scan(self, batch: int = 5000):
        """Послідовно віддає всі записи пачками (для prune)."""
        last = 0
        while True:
            rows = self.conn.execute(
                "SELECT * FROM logs WHERE id > ? ORDER BY id LIMIT ?", (last, batch)).fetchall()
            if not rows:
                return
            last = rows[-1]["id"]
            yield [dict(r) for r in rows]

    def delete_ids(self, ids: list[int]) -> int:
        n = 0
        with self.conn:
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                cur = self.conn.execute(
                    f"DELETE FROM logs WHERE id IN ({','.join('?' * len(chunk))})", chunk)
                n += cur.rowcount
        return n

    def stats(self) -> dict[str, Any]:
        c = self.conn
        total = c.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        by_cat = {r[0]: r[1] for r in c.execute(
            "SELECT category, COUNT(*) FROM logs GROUP BY category")}
        by_dev = {r[0]: r[1] for r in c.execute(
            "SELECT device, COUNT(*) FROM logs GROUP BY device")}
        span = c.execute("SELECT MIN(ts), MAX(ts) FROM logs").fetchone()
        return {"total": total, "by_category": by_cat, "by_device": by_dev,
                "first_ts": span[0], "last_ts": span[1]}

    def close(self) -> None:
        self.conn.close()