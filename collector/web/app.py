"""FastAPI-застосунок: авторизація + JSON API + статика."""
from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from typing import Literal, Optional

from ..config import Config
from ..db import Storage
from ..filters import RuleError, validate_hide
from .auth import DUMMY_HASH, LoginLimiter, Sessions, verify_password

STATIC = Path(__file__).parent / "static"
COOKIE = "mt_session"
log = logging.getLogger("collector.web")

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; "
       "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")


class LoginBody(BaseModel):
    username: str
    password: str


Kind = Literal["contains", "glob", "regex"]
MAX_HIDE_RULES = 100


class HideBody(BaseModel):
    name: str = Field("", max_length=80)
    kind: Kind
    pattern: str = Field(min_length=1, max_length=500)
    enabled: bool = True


class HidePatch(BaseModel):
    name: Optional[str] = Field(None, max_length=80)
    kind: Optional[Kind] = None
    pattern: Optional[str] = Field(None, min_length=1, max_length=500)
    enabled: Optional[bool] = None


def create_app(cfg: Config) -> FastAPI:
    storage = Storage(cfg.db_path)   # лише для запису (користувачі, правила, службові дані)
    lock = threading.Lock()          # серіалізує записи через це з'єднання

    # Читання йде паралельно: у кожного потоку власне read-only з'єднання (WAL це дозволяє),
    # тож повільний запит не блокує решту.
    local = threading.local()

    def rd() -> Storage:
        s = getattr(local, "s", None)
        if s is None:
            s = local.s = Storage(cfg.db_path, readonly=True)
        return s
    secret = storage.get_meta("session_secret")
    if not secret:
        secret = secrets.token_hex(32)
        storage.set_meta("session_secret", secret)
    sessions = Sessions(bytes.fromhex(secret), cfg.session_hours * 3600)
    limiter = LoginLimiter()
    cookie_path = cfg.base_path or "/"
    meta_cache: dict = {"at": 0.0, "value": None}
    meta_lock = threading.Lock()

    def warm_up() -> None:
        """Підігріває кеш ОС та список фільтрів, щоб перший візит не читав диск з нуля."""
        try:
            s = Storage(cfg.db_path, readonly=True)
            meta_cache.update(value=s.distinct_values(), at=time.time())
            since = int(time.time()) - 86400
            s.conn.execute("SELECT COUNT(*), SUM(LENGTH(message)) FROM logs WHERE ts >= ?",
                           (since,)).fetchone()
            s.close()
        except Exception:
            log.exception("Не вдалося прогріти кеш")

    threading.Thread(target=warm_up, daemon=True, name="warm-up").start()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def current_user(request: Request) -> str:
        token = request.cookies.get(COOKIE)
        if token:
            name = sessions.verify(token, rd().get_user)
            if name:
                return name
        raise HTTPException(status_code=401, detail="Потрібен вхід")

    # ---- авторизація ----
    @app.post("/api/login")
    def api_login(body: LoginBody, request: Request, response: Response):
        ip = request.client.host if request.client else "?"
        if not limiter.allowed(ip):
            raise HTTPException(429, "Забагато спроб входу. Спробуйте за кілька хвилин.")
        user = rd().get_user(body.username.strip().lower())
        ok = verify_password(body.password, user["pw_hash"] if user else DUMMY_HASH)
        if not (user and ok):
            limiter.fail(ip)
            log.warning("Невдалий вхід у веб-інтерфейс: user=%r ip=%s",
                        body.username[:32], ip)
            raise HTTPException(401, "Невірний логін або пароль")
        limiter.success(ip)
        response.set_cookie(COOKIE, sessions.issue(user["username"], user["pw_hash"]),
                            max_age=cfg.session_hours * 3600, httponly=True,
                            samesite="strict", secure=cfg.cookie_secure, path=cookie_path)
        return {"user": user["username"]}

    @app.post("/api/logout")
    def api_logout(response: Response):
        response.delete_cookie(COOKIE, path=cookie_path)
        return {"ok": True}

    @app.get("/api/me")
    def api_me(user: str = Depends(current_user)):
        return {"user": user}

    # ---- дані ----
    def _filters(text, device, category, event, ip, user, mac, level, since, until):
        return dict(text=text or None, device=device or None,
                    category=category or None, event=event or None,
                    ip=ip or None, username=user or None, mac=mac or None,
                    level=level or None, since=since or None, until=until or None)

    @app.get("/api/logs")
    def api_logs(text: str | None = None, device: str | None = None,
                 category: str | None = None, event: str | None = None,
                 ip: str | None = None, user: str | None = None,
                 mac: str | None = None, level: str | None = None,
                 since: int | None = None, until: int | None = None,
                 after_id: int | None = None, nohide: bool = False,
                 limit: int = Query(100, ge=1, le=500),
                 offset: int = Query(0, ge=0),
                 me: str = Depends(current_user)):
        f = _filters(text, device, category, event, ip, user, mac, level, since, until)
        s = rd()
        hide = None if nohide else s.active_hide(me)
        rows = s.search(limit=limit + 1, offset=offset, after_id=after_id, hide=hide, **f)
        has_more = len(rows) > limit
        rows = rows[:limit]
        for r in rows:
            if r.get("extra"):
                try:
                    r["extra"] = json.loads(r["extra"])
                except ValueError:
                    pass
        return {"rows": rows, "has_more": has_more}

    @app.get("/api/pulse")
    def api_pulse(text: str | None = None, device: str | None = None,
                  category: str | None = None, event: str | None = None,
                  ip: str | None = None, user: str | None = None,
                  mac: str | None = None, level: str | None = None,
                  since: int | None = None, until: int | None = None,
                  nohide: bool = False, me: str = Depends(current_user)):
        f = _filters(text, device, category, event, ip, user, mac, level, since, until)
        s = rd()
        hide = None if nohide else s.active_hide(me)
        return s.histogram(hide=hide, **f)

    @app.get("/api/meta")
    def api_meta(_: str = Depends(current_user)):
        if time.time() - meta_cache["at"] > 600 or meta_cache["value"] is None:
            with meta_lock:                       # один потік оновлює, решта чекає
                if time.time() - meta_cache["at"] > 600 or meta_cache["value"] is None:
                    meta_cache["value"] = rd().distinct_values()
                    meta_cache["at"] = time.time()
        return meta_cache["value"]

    # ---- правила приховування ----
    def _check(kind: str, pattern: str) -> None:
        try:
            validate_hide(kind, pattern)
        except RuleError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/api/hide")
    def api_hide_list(me: str = Depends(current_user)):
        return {"rules": rd().list_hide_rules(me)}

    @app.post("/api/hide")
    def api_hide_add(body: HideBody, me: str = Depends(current_user)):
        _check(body.kind, body.pattern)
        with lock:
            if len(storage.list_hide_rules(me)) >= MAX_HIDE_RULES:
                raise HTTPException(400, f"Забагато правил (максимум {MAX_HIDE_RULES})")
            return storage.add_hide_rule(me, body.name.strip(), body.kind,
                                         body.pattern, body.enabled)

    @app.get("/api/hide/preview")
    def api_hide_preview(kind: Kind, pattern: str = Query(min_length=1, max_length=500),
                         text: str | None = None, device: str | None = None,
                         category: str | None = None, event: str | None = None,
                         ip: str | None = None, user: str | None = None,
                         mac: str | None = None, level: str | None = None,
                         since: int | None = None, until: int | None = None,
                         _: str = Depends(current_user)):
        _check(kind, pattern)
        f = _filters(text, device, category, event, ip, user, mac, level, since, until)
        return rd().preview_hide(kind, pattern, **f)

    @app.patch("/api/hide/{rule_id}")
    def api_hide_update(rule_id: int, body: HidePatch, me: str = Depends(current_user)):
        changes = body.model_dump(exclude_unset=True)
        if "name" in changes and changes["name"] is not None:
            changes["name"] = changes["name"].strip()
        changes = {k: v for k, v in changes.items() if v is not None}
        with lock:
            cur = storage.get_hide_rule(rule_id, me)
            if not cur:
                raise HTTPException(404, "Правило не знайдено")
            _check(changes.get("kind", cur["kind"]), changes.get("pattern", cur["pattern"]))
            storage.update_hide_rule(rule_id, me, **changes)
            return storage.get_hide_rule(rule_id, me)

    @app.delete("/api/hide/{rule_id}")
    def api_hide_delete(rule_id: int, me: str = Depends(current_user)):
        with lock:
            if not storage.delete_hide_rule(rule_id, me):
                raise HTTPException(404, "Правило не знайдено")
        return {"ok": True}

    # ---- статика ----
    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app