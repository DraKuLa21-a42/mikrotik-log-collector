"""Паролі (scrypt), підписані cookie-сесії та обмеження спроб входу. Лише stdlib."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import time
from typing import Callable

USERNAME_RE = re.compile(r"^[a-z0-9._-]{1,32}$")
_N, _R, _P = 2 ** 14, 8, 1


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, digest = stored.split("$")
        h = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt),
                           n=int(n), r=int(r), p=int(p), dklen=len(digest) // 2)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(h.hex(), digest)


DUMMY_HASH = hash_password("dummy-password-for-timing")


def _b64(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def _unb64(s: str) -> str:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode()


class Sessions:
    """Токен = base64(user|exp|відбиток_пароля).HMAC.

    Відбиток прив'язує сесію до поточного пароля: після зміни пароля
    або видалення користувача всі його сесії стають недійсними.
    """

    def __init__(self, secret: bytes, ttl: int):
        self.secret, self.ttl = secret, ttl

    @staticmethod
    def _fp(pw_hash: str) -> str:
        return hashlib.sha256(pw_hash.encode()).hexdigest()[:12]

    def _sign(self, body: str) -> str:
        return hmac.new(self.secret, body.encode(), "sha256").hexdigest()

    def issue(self, username: str, pw_hash: str) -> str:
        body = _b64(f"{username}|{int(time.time()) + self.ttl}|{self._fp(pw_hash)}")
        return f"{body}.{self._sign(body)}"

    def verify(self, token: str, get_user: Callable[[str], dict | None]) -> str | None:
        try:
            body, sig = token.rsplit(".", 1)
            if not hmac.compare_digest(sig, self._sign(body)):
                return None
            name, exp, fp = _unb64(body).rsplit("|", 2)
            if int(exp) < time.time():
                return None
        except (ValueError, UnicodeDecodeError):
            return None
        user = get_user(name)
        if user and hmac.compare_digest(fp, self._fp(user["pw_hash"])):
            return name
        return None


class LoginLimiter:
    """Не більше max_fails невдалих входів з одного IP за window секунд."""

    def __init__(self, max_fails: int = 5, window: int = 300):
        self.max_fails, self.window = max_fails, window
        self._fails: dict[str, list[float]] = {}

    def _recent(self, ip: str) -> list[float]:
        cutoff = time.time() - self.window
        recent = [t for t in self._fails.get(ip, []) if t > cutoff]
        if recent:
            self._fails[ip] = recent
        else:
            self._fails.pop(ip, None)
        return recent

    def allowed(self, ip: str) -> bool:
        return len(self._recent(ip)) < self.max_fails

    def fail(self, ip: str) -> None:
        self._fails.setdefault(ip, []).append(time.time())

    def success(self, ip: str) -> None:
        self._fails.pop(ip, None)
