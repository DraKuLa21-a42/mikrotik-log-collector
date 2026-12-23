"""CLI: python -m collector {run,web,adduser,passwd,deluser,users,search,stats,purge}"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import signal
import sys
from datetime import datetime, timedelta

from .config import load_config
from .db import Storage
from .server import Collector
from .web.auth import USERNAME_RE, hash_password


def _parse_since(v: str | None) -> int | None:
    """'30m', '2h', '7d' або 'YYYY-MM-DD[ HH:MM]'."""
    if not v:
        return None
    units = {"m": 60, "h": 3600, "d": 86400}
    if v[-1] in units and v[:-1].isdigit():
        return int(datetime.now().timestamp()) - int(v[:-1]) * units[v[-1]]
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return int(datetime.strptime(v, fmt).timestamp())
        except ValueError:
            pass
    sys.exit(f"Не розумію час: {v!r}")


def cmd_run(cfg) -> None:
    logging.basicConfig(level=cfg.log_level,
                        format="%(asctime)s %(levelname)s %(message)s")

    async def main() -> None:
        col = Collector(cfg)
        loop = asyncio.get_running_loop()
        task = asyncio.create_task(col.run())
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, task.cancel)
        try:
            await task
        except asyncio.CancelledError:
            logging.getLogger("collector").info("Зупинка, дописую чергу…")

    asyncio.run(main())


def cmd_web(cfg) -> None:
    try:
        import uvicorn
        from .web.app import create_app
    except ImportError:
        sys.exit("Для веб-інтерфейсу потрібні fastapi та uvicorn: "
                 "pip install -r requirements.txt")
    logging.basicConfig(level=cfg.log_level,
                        format="%(asctime)s %(levelname)s %(message)s")
    uvicorn.run(create_app(cfg), host=cfg.web_host, port=cfg.web_port,
                proxy_headers=True, forwarded_allow_ips=cfg.forwarded_allow_ips,
                log_level=cfg.log_level.lower(), access_log=False)


def _read_password(a) -> str:
    if a.password_stdin:
        pw = sys.stdin.readline().rstrip("\n")
    else:
        pw = getpass.getpass("Пароль: ")
        if pw != getpass.getpass("Повторіть пароль: "):
            sys.exit("Паролі не збігаються")
    if len(pw) < 8:
        sys.exit("Пароль має бути не коротший за 8 символів")
    return pw


def cmd_users(cfg, a) -> None:
    st = Storage(cfg.db_path)
    if a.cmd == "users":
        for u in st.list_users():
            created = datetime.fromtimestamp(u["created_at"]).strftime("%Y-%m-%d")
            print(f"{u['username']}  (створено {created})")
        return
    name = a.username.strip().lower()
    if a.cmd == "deluser":
        print("видалено" if st.delete_user(name) else "такого користувача немає")
        return
    if not USERNAME_RE.match(name):
        sys.exit("Логін: 1–32 символи a-z, 0-9, '.', '_', '-'")
    pw_hash = hash_password(_read_password(a))
    if a.cmd == "adduser":
        print("створено" if st.create_user(name, pw_hash)
              else "такий користувач уже є (змініть пароль: passwd)")
    else:
        print("пароль змінено, усі сесії користувача завершено"
              if st.set_password(name, pw_hash) else "такого користувача немає")


def cmd_search(cfg, a) -> None:
    st = Storage(cfg.db_path, readonly=True)
    rows = st.search(text=a.text, device=a.device, category=a.category,
                     event=a.event, ip=a.ip, username=a.user, mac=a.mac,
                     level=a.level, since=_parse_since(a.since),
                     until=_parse_since(a.until), limit=a.limit)
    if a.json:
        for r in rows:
            print(json.dumps(r, ensure_ascii=False))
        return
    for r in reversed(rows):
        t = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        print(f"{t} [{r['device']}] {r['event'] or '-':<16} {r['message']}")


def main() -> None:
    p = argparse.ArgumentParser(prog="collector")
    p.add_argument("-c", "--config", help="шлях до config.toml")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="запустити приймач")
    sub.add_parser("stats", help="коротка статистика БД")
    sub.add_parser("purge", help="видалити записи старші за retention_days")
    sub.add_parser("web", help="запустити веб-інтерфейс")
    sub.add_parser("users", help="список користувачів веб-інтерфейсу")
    for name, helptext in (("adduser", "створити користувача"),
                           ("passwd", "змінити пароль"),
                           ("deluser", "видалити користувача")):
        u = sub.add_parser(name, help=helptext)
        u.add_argument("username")
        if name != "deluser":
            u.add_argument("--password-stdin", action="store_true",
                           help="прочитати пароль зі stdin (для скриптів)")
    s = sub.add_parser("search", help="пошук у БД")
    s.add_argument("text", nargs="?", help="повнотекстовий пошук по повідомленню")
    for flag in ("device", "category", "event", "ip", "user", "mac", "level"):
        s.add_argument(f"--{flag}")
    s.add_argument("--since", help="30m / 2h / 7d / 2026-10-30")
    s.add_argument("--until")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--json", action="store_true")
    a = p.parse_args()
    cfg = load_config(a.config)

    if a.cmd == "run":
        cmd_run(cfg)
    elif a.cmd == "web":
        cmd_web(cfg)
    elif a.cmd in ("users", "adduser", "passwd", "deluser"):
        cmd_users(cfg, a)
    elif a.cmd == "search":
        cmd_search(cfg, a)
    elif a.cmd == "stats":
        print(json.dumps(Storage(cfg.db_path, readonly=True).stats(),
                         ensure_ascii=False, indent=2))
    elif a.cmd == "purge":
        print("видалено:", Storage(cfg.db_path).purge(cfg.retention_days))


if __name__ == "__main__":
    main()
