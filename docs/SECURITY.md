# Security pack — global_test.md HIGH items

`packages/api/security_pack.py` carries the HIGH-severity controls every
app built on this stack must wire up. Framework-free core + tests
(`packages/api/test_security_pack.py`, 14 tests).

## Honest status of this template

`packages/api/main.py` is currently a 13-line fragment (pre-existing):
the routers import `engine`/`get_current_user` from it, but those are not
defined there, and `models.py` has no `User`/`Job` models the routers
reference. Repairing the template app itself is separate work; the pack
below is ready to drop into the repaired template and into derived apps.

## Wire-up (when main.py is repaired)

```python
from security_pack import (
    assert_production_safe, fastapi_docs_kwargs,
    SlidingWindowLimiter, DailySpendCap, login_locked_out,
)

assert_production_safe()  # raises in production on dev SECRET_KEY / CORS *

app = FastAPI(title="...", version="0.1.0", **fastapi_docs_kwargs())

# #1 cost endpoints (magic-link mail, SMS, paid APIs):
mail_limiter = SlidingWindowLimiter(limit=30, window_seconds=3600)   # per IP/hour
mail_cooldown = SlidingWindowLimiter(limit=1, window_seconds=600)    # per email/10 min
spend_cap = DailySpendCap.from_env()  # DAILY_CAP_SMTP=500 etc.

def guard_paid_send(email: str, ip: str) -> None:
    if not mail_cooldown.allow(email):
        raise HTTPException(429, "Please wait before requesting another email")
    if not mail_limiter.allow(ip):
        raise HTTPException(429, "Too many requests")
    spend_cap.hit("smtp")  # raises DailyCapExceeded + [ALERT] over the daily cap
```

Login endpoints: record failure timestamps per account+IP and refuse
with `login_locked_out(failures)` (≥5 in 15 min by default).
Admin 2FA: `generate_totp_secret()` / `verify_totp()` / `totp_provisioning_uri()`.

## Backups (#9)

`scripts/backup-db.sh` — schedule nightly (Coolify cron), set
`BACKUP_RCLONE_REMOTE` (e.g. `r2:backups/<app>`) so dumps leave the server.
Restore drill: `pg_restore -d <scratch_db> backups/latest` then compare
row counts (`SELECT count(*) FROM users;`).
