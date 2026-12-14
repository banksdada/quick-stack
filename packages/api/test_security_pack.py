"""Unit tests for security_pack (global_test.md HIGH items).

Run from the packages/api directory:
    python3 -m unittest test_security_pack -v
"""
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from security_pack import (  # noqa: E402
    DailyCapExceeded,
    DailySpendCap,
    SlidingWindowLimiter,
    assert_production_safe,
    fastapi_docs_kwargs,
    generate_totp_secret,
    login_locked_out,
    totp_provisioning_uri,
    verify_totp,
)


class RateLimitTest(unittest.TestCase):
    def test_allows_up_to_limit_then_blocks(self):
        lim = SlidingWindowLimiter(limit=3, window_seconds=60)
        self.assertTrue(lim.allow("1.2.3.4", now=1000.0))
        self.assertTrue(lim.allow("1.2.3.4", now=1001.0))
        self.assertTrue(lim.allow("1.2.3.4", now=1002.0))
        self.assertFalse(lim.allow("1.2.3.4", now=1003.0))

    def test_window_slides(self):
        lim = SlidingWindowLimiter(limit=1, window_seconds=60)
        self.assertTrue(lim.allow("k", now=0.0))
        self.assertFalse(lim.allow("k", now=59.0))
        self.assertTrue(lim.allow("k", now=61.0))

    def test_keys_independent(self):
        lim = SlidingWindowLimiter(limit=1, window_seconds=60)
        self.assertTrue(lim.allow("a", now=0.0))
        self.assertTrue(lim.allow("b", now=0.0))


class DailyCapTest(unittest.TestCase):
    def test_hard_stop_over_cap(self):
        cap = DailySpendCap({"smtp": 3})
        cap.hit("smtp")
        cap.hit("smtp")
        cap.hit("smtp")
        with self.assertRaises(DailyCapExceeded):
            cap.hit("smtp")
        self.assertEqual(cap.spent("smtp"), 3.0)

    def test_uncapped_provider_unlimited(self):
        cap = DailySpendCap({"smtp": 1})
        for _ in range(10):
            cap.hit("other")
        self.assertEqual(cap.spent("other"), 10.0)


class LockoutTest(unittest.TestCase):
    def test_locks_after_max_failures_in_window(self):
        now = 100_000.0
        fails = [now - 10, now - 20, now - 30, now - 40, now - 50]
        self.assertTrue(login_locked_out(fails, max_failures=5, window_seconds=900, now=now))

    def test_old_failures_expire(self):
        now = 100_000.0
        fails = [now - 1000] * 5
        self.assertFalse(login_locked_out(fails, max_failures=5, window_seconds=900, now=now))


class TotpTest(unittest.TestCase):
    def test_secret_verifies_current_code(self):
        secret = generate_totp_secret()
        # Compute the expected code independently via the pack's primitive.
        from security_pack import _totp_code
        now = datetime.now(timezone.utc)
        code = _totp_code(secret, int(now.timestamp()) // 30)
        self.assertTrue(verify_totp(secret, code, now=now))
        self.assertFalse(verify_totp(secret, "000000", now=now) and code != "000000")

    def test_provisioning_uri(self):
        uri = totp_provisioning_uri("SECRET", "admin@example.com", "MyApp")
        self.assertTrue(uri.startswith("otpauth://totp/MyApp:admin@example.com?secret=SECRET"))


class ProductionGuardTest(unittest.TestCase):
    def test_rejects_default_secret_in_production(self):
        with self.assertRaises(RuntimeError):
            assert_production_safe("production", "dev-secret-key-change-in-production", "https://x.test")

    def test_rejects_wildcard_cors_in_production(self):
        with self.assertRaises(RuntimeError):
            assert_production_safe("production", "x" * 40, "*")

    def test_passes_with_strong_config(self):
        assert_production_safe("production", "x" * 40, "https://x.test")  # no raise

    def test_development_is_lenient(self):
        assert_production_safe("development", "", "*")  # no raise

    def test_docs_hidden_in_production(self):
        self.assertEqual(fastapi_docs_kwargs("production")["docs_url"], None)
        self.assertEqual(fastapi_docs_kwargs("development"), {})


if __name__ == "__main__":
    unittest.main()

class MedPackTest(unittest.TestCase):
    def test_maintenance_modes(self):
        from security_pack import maintenance_allows
        self.assertTrue(maintenance_allows("off", "POST", is_admin=False, is_login_path=False))
        self.assertFalse(maintenance_allows("down", "GET", is_admin=False, is_login_path=False))
        self.assertTrue(maintenance_allows("down", "GET", is_admin=False, is_login_path=True))
        self.assertTrue(maintenance_allows("down", "POST", is_admin=True, is_login_path=False))
        self.assertTrue(maintenance_allows("readonly", "GET", is_admin=False, is_login_path=False))
        self.assertFalse(maintenance_allows("readonly", "POST", is_admin=False, is_login_path=False))
        self.assertTrue(maintenance_allows("readonly", "POST", is_admin=True, is_login_path=False))

    def test_security_headers(self):
        from security_pack import apply_security_headers
        h = {}
        apply_security_headers(h, production=True)
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertIn("max-age", h["Strict-Transport-Security"])
        h2 = {}
        apply_security_headers(h2, production=False)
        self.assertNotIn("Strict-Transport-Security", h2)

    def test_turnstile_noop_without_secret(self):
        from security_pack import verify_turnstile
        self.assertTrue(verify_turnstile("", secret=""))

    def test_turnstile_verifies_with_opener(self):
        import io, json as _json
        from security_pack import verify_turnstile

        class Resp(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def opener(req, timeout=None):
            return Resp(_json.dumps({"success": True}).encode())

        self.assertTrue(verify_turnstile("tok", secret="s", opener=opener))
        self.assertFalse(verify_turnstile("", secret="s", opener=opener))

    def test_sentry_noop_without_dsn(self):
        from security_pack import init_sentry
        self.assertFalse(init_sentry(dsn=""))
