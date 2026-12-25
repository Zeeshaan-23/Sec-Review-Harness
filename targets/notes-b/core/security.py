"""Passwords, signed session tokens, form tokens and rate limiting."""

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque

from itsdangerous import BadSignature, TimestampSigner

from core import settings

SCRYPT = {"n": 2**14, "r": 8, "p": 5, "dklen": 32}

_signer = TimestampSigner(settings.SECRET_KEY, salt="notes-session", digest_method=hashlib.sha256)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    salt, expected = stored.split(":")
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT)
    return hmac.compare_digest(digest, bytes.fromhex(expected))


PLACEHOLDER_HASH = hash_password(secrets.token_hex(16))


def keyed_hash(purpose: str, value: str) -> str:
    message = f"{purpose}:{value}".encode()
    return hmac.new(settings.SECRET_KEY.encode(), message, hashlib.sha256).hexdigest()


def sign_session(token: str) -> str:
    return _signer.sign(token).decode()


def read_session(cookie: str) -> str | None:
    try:
        return _signer.unsign(cookie, max_age=settings.SESSION_SECONDS).decode()
    except BadSignature:
        return None


def form_token(session_token: str) -> str:
    return keyed_hash("form", session_token)


def new_reset_code() -> str:
    return f"{secrets.randbelow(10**8):08d}"


class RateLimiter:
    """Sliding window counter kept in memory."""

    def __init__(self) -> None:
        self._hits: dict[str, tuple[float, deque[float]]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 10_000:
                self._hits = {k: v for k, v in self._hits.items() if v[0] > now}
            hits = self._hits.get(key, (0.0, deque()))[1]
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            self._hits[key] = (now + window, hits)
            return True


limiter = RateLimiter()
