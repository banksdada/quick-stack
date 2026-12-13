"""Security pack for quick-stack apps (global_test.md HIGH items).

Framework-free core (rate limiting, daily spend cap, login lockout, TOTP)
so the logic is unit-testable without FastAPI, plus a small FastAPI glue
layer. Copy this file into new apps built on the stack, or import it.

Enforces:
  #1  per-IP / per-key rate limits, per-recipient 10-min cooldown,
      daily spend cap that hard-stops (raises DailyCapExceeded + [ALERT])
  #2  production boot guard: no default SECRET_KEY, no wildcard CORS,
      API docs off in production
  #3  failed-login lockout (pure function over attempt timestamps),
      TOTP helpers (stdlib RFC 4226/6238) for admin two-factor

State is in-memory per process. For multi-worker/multi-instance deploys,
swap the stores for Redis/DB counters with the same interfaces — the
decisions (allow/deny) stay identical.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

# --------------------------------------------------------------------------
# #1 Rate limiting: sliding-window per key (IP, email, user id...)
# --------------------------------------------------------------------------


class SlidingWindowLimiter:
    """Allow at most `limit` hits per key within `window_seconds`."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window = float(window_seconds)
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def retry_after(self, key: str, now: float | None = None) -> float:
        now = time.time() if now is None else now
        with self._lock:
            q = self._hits.get(key)
            if not q:
                return 0.0
            return max(0.0, self.window - (now - q[0]))


# --------------------------------------------------------------------------
# #1 Daily spend cap: persisted counter per provider, hard-stop when hit
# --------------------------------------------------------------------------


class DailyCapExceeded(RuntimeError):
    pass


class DailySpendCap:
    """Counts spend (calls or money units) per provider per UTC day.

    `store` is any object with get(key)->float / set(key, value); the
    default in-memory store suits single-process dev and tests.
    """

    class _MemoryStore:
        def __init__(self):
            self.data: dict[str, float] = {}

        def get(self, key):
            return self.data.get(key, 0.0)

        def set(self, key, value):
            self.data[key] = value

    def __init__(self, caps: dict[str, float] | None = None, store=None):
        self.caps = dict(caps or {})
        self.store = store or self._MemoryStore()
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls, prefix: str = "DAILY_CAP_"):
        caps = {}
        for key, value in os.environ.items():
            if key.startswith(prefix):
                try:
                    caps[key[len(prefix):].lower()] = float(value)
                except ValueError:
                    continue
        return cls(caps)

    @staticmethod
    def _day_key(provider: str, now: float | None = None) -> str:
        day = datetime.fromtimestamp(now or time.time(), tz=timezone.utc).date().isoformat()
        return f"spend:{provider}:{day}"

    def spent(self, provider: str, now: float | None = None) -> float:
        return float(self.store.get(self._day_key(provider, now)))

    def hit(self, provider: str, amount: float = 1.0, now: float | None = None) -> float:
        with self._lock:
            key = self._day_key(provider, now)
            total = float(self.store.get(key)) + float(amount)
            cap = self.caps.get(provider)
            if cap is not None and total > cap:
                print(f"[ALERT] daily spend cap reached for {provider}: {total} > {cap} — hard-stopped")
                raise DailyCapExceeded(f"Daily cap for {provider} reached ({cap}/day). Try again tomorrow.")
            self.store.set(key, total)
            return total


# --------------------------------------------------------------------------
# #3 Login lockout (pure) + TOTP two-factor (stdlib)
# --------------------------------------------------------------------------


def login_locked_out(failure_timestamps, max_failures: int = 5, window_seconds: int = 900,
                     now: float | None = None) -> bool:
    """True once `max_failures` failures landed inside the trailing window."""
    now = time.time() if now is None else now
    recent = [t for t in failure_timestamps if now - t < window_seconds]
    return len(recent) >= max_failures


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp_code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def verify_totp(secret: str, code: str, now: datetime | None = None) -> bool:
    code = (code or "").strip()
    if len(code) != 6 or not code.isdigit() or not secret:
        return False
    ts = (now or datetime.now(timezone.utc)).timestamp()
    counter = int(ts) // 30
    return any(hmac.compare_digest(_totp_code(secret, c), code) for c in (counter - 1, counter, counter + 1))


def totp_provisioning_uri(secret: str, account: str, issuer: str = "quick-stack") -> str:
    return f"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}"


# --------------------------------------------------------------------------
# #2 Production guard
# --------------------------------------------------------------------------


def assert_production_safe(environment: str | None = None, secret_key: str | None = None,
                           cors_origins: str | None = None) -> None:
    env = environment if environment is not None else os.getenv("ENVIRONMENT", "development")
    if env != "production":
        return
    secret = secret_key if secret_key is not None else os.getenv("SECRET_KEY", "")
    if not secret or secret == "dev-secret-key-change-in-production" or len(secret) < 32:
        raise RuntimeError("SECRET_KEY must be set to a random 32+ char value in production")
    origins = cors_origins if cors_origins is not None else os.getenv("CORS_ORIGINS", "*")
    if "*" in [o.strip() for o in origins.split(",")]:
        raise RuntimeError("CORS_ORIGINS must list explicit origins in production (never '*')")


def fastapi_docs_kwargs(environment: str | None = None) -> dict:
    """Kwargs for FastAPI(...) that hide docs/debug surfaces in production."""
    env = environment if environment is not None else os.getenv("ENVIRONMENT", "development")
    if env == "production":
        return {"docs_url": None, "redoc_url": None, "openapi_url": None}
    return {}
