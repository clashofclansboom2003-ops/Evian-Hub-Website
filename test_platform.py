import os
import tempfile
import unittest
from pathlib import Path

# Use an isolated temporary database for tests
_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["EVIAN_DATA_DIR"] = _TMP_DIR.name
os.environ["EVIAN_DB_PATH"] = str(Path(_TMP_DIR.name) / "test_evian.db")
os.environ["EVIAN_ENV"] = "development"
os.environ["EVIAN_ADMIN_BOOTSTRAP_TOKEN"] = "test-bootstrap-secret"

from fastapi.testclient import TestClient  # noqa: E402
from database import db_session, init_db  # noqa: E402
from main import app  # noqa: E402
from security import rate_limiter  # noqa: E402


class TestEvianHubPlatform(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        init_db()
        cls.client = TestClient(app)

    def setUp(self) -> None:
        rate_limiter.reset()

    def test_01_public_endpoints_and_real_status(self) -> None:
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("EVIAN HUB", r.text)
        self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")

        ov = self.client.get("/api/public/overview")
        self.assertEqual(ov.status_code, 200)
        data = ov.json()
        self.assertEqual(data["status"]["components"]["website"], "operational")
        self.assertEqual(data["status"]["components"]["key_validation_api"], "operational")

        docs = self.client.get("/api/public/docs?q=Key")
        self.assertEqual(docs.status_code, 200)
        self.assertGreaterEqual(len(docs.json()["docs"]), 1)

    def test_02_admin_bootstrap_and_lockout(self) -> None:
        # Wrong bootstrap token fails
        bad = self.client.post(
            "/api/auth/bootstrap-admin",
            json={
                "username": "owner",
                "email": "owner@evianhub.test",
                "password": "AdminPassword123!",
                "bootstrap_token": "wrong-token",
            },
        )
        self.assertEqual(bad.status_code, 403)

        # Valid bootstrap succeeds
        ok = self.client.post(
            "/api/auth/bootstrap-admin",
            json={
                "username": "owner",
                "email": "owner@evianhub.test",
                "password": "AdminPassword123!",
                "bootstrap_token": "test-bootstrap-secret",
            },
        )
        self.assertEqual(ok.status_code, 201)
        self.assertEqual(ok.json()["user"]["role"], "admin")

        # Second bootstrap attempt is permanently blocked
        again = self.client.post(
            "/api/auth/bootstrap-admin",
            json={
                "username": "owner2",
                "email": "owner2@evianhub.test",
                "password": "AdminPassword123!",
                "bootstrap_token": "test-bootstrap-secret",
            },
        )
        self.assertEqual(again.status_code, 403)

    def test_03_user_registration_auth_csrf_and_sessions(self) -> None:
        c = TestClient(app)
        reg = c.post(
            "/api/auth/register",
            json={
                "username": "lumber_player",
                "email": "player@example.com",
                "password": "PlayerPassword123!",
            },
        )
        self.assertEqual(reg.status_code, 201)
        csrf = reg.json()["csrf_token"]
        verify_tok = reg.json()["dev_verification_token"]

        # Duplicate registration rejected
        dup = c.post(
            "/api/auth/register",
            json={
                "username": "lumber_player",
                "email": "player@example.com",
                "password": "PlayerPassword123!",
            },
        )
        self.assertEqual(dup.status_code, 409)

        # Verify email
        ver = c.post("/api/auth/verify-email", json={"token": verify_tok})
        self.assertEqual(ver.status_code, 200)

        # Regular user cannot access admin endpoints
        adm_denied = c.get("/api/admin/overview")
        self.assertEqual(adm_denied.status_code, 403)

        # CSRF required for state-changing requests
        no_csrf = c.post("/api/keys/generate")
        self.assertEqual(no_csrf.status_code, 403)

        # Sessions list
        sess_res = c.get("/api/auth/sessions")
        self.assertEqual(sess_res.status_code, 200)
        self.assertEqual(len(sess_res.json()["sessions"]), 1)

        # Forgot password anti-enumeration (unknown email still returns 200 generic)
        fg_unknown = c.post("/api/auth/forgot-password", json={"email": "nobody@example.com"})
        self.assertEqual(fg_unknown.status_code, 200)
        self.assertNotIn("dev_reset_token", fg_unknown.json())

        fg_known = c.post("/api/auth/forgot-password", json={"email": "player@example.com"})
        self.assertEqual(fg_known.status_code, 200)
        reset_tok = fg_known.json()["dev_reset_token"]

        # Reset password revokes existing sessions
        rst = c.post(
            "/api/auth/reset-password",
            json={"token": reset_tok, "new_password": "NewPlayerPassword123!"},
        )
        self.assertEqual(rst.status_code, 200)
        self.assertFalse(c.get("/api/auth/me").json()["authenticated"])

        # Login with new password succeeds
        login = c.post(
            "/api/auth/login",
            json={"identifier": "lumber_player", "password": "NewPlayerPassword123!"},
        )
        self.assertEqual(login.status_code, 200)
        self.assertTrue(login.json()["user"]["email_verified"])

    def test_04_brute_force_rate_limit(self) -> None:
        c = TestClient(app)
        for _ in range(8):
            r = c.post("/api/auth/login", json={"identifier": "lumber_player", "password": "WrongPassword!"})
            self.assertEqual(r.status_code, 401)
        blocked = c.post("/api/auth/login", json={"identifier": "lumber_player", "password": "WrongPassword!"})
        self.assertEqual(blocked.status_code, 429)

    def test_05_key_lifecycle_and_validation_api(self) -> None:
        c = TestClient(app)
        login = c.post(
            "/api/auth/login",
            json={"identifier": "lumber_player", "password": "NewPlayerPassword123!"},
        )
        csrf = login.json()["csrf_token"]
        headers = {"X-CSRF-Token": csrf}

        # Generate key
        gen = c.post("/api/keys/generate", headers=headers)
        self.assertEqual(gen.status_code, 201)
        raw_key = gen.json()["key"]
        key_id = gen.json()["key_record"]["id"]

        # Second active key blocked
        gen2 = c.post("/api/keys/generate", headers=headers)
        self.assertEqual(gen2.status_code, 409)

        # Validate key via public API
        val = c.post("/api/v1/keys/validate", json={"key": raw_key})
        self.assertEqual(val.status_code, 200)
        self.assertTrue(val.json()["valid"])
        self.assertEqual(val.json()["code"], "VALID")

        # Regenerate revokes old key and issues new one
        regen = c.post(f"/api/keys/{key_id}/regenerate", headers=headers)
        self.assertEqual(regen.status_code, 200)
        new_key = regen.json()["key"]

        # Old key now fails validation with KEY_REVOKED
        val_old = c.post("/api/v1/keys/validate", json={"key": raw_key})
        self.assertFalse(val_old.json()["valid"])
        self.assertEqual(val_old.json()["code"], "KEY_REVOKED")

        # New key validates
        val_new = c.post("/api/v1/keys/validate", json={"key": new_key})
        self.assertTrue(val_new.json()["valid"])

        # Non-existent key fails
        val_fake = c.post("/api/v1/keys/validate", json={"key": "EVIAN-AAAA-BBBB-CCCC-DDDD"})
        self.assertFalse(val_fake.json()["valid"])
        self.assertEqual(val_fake.json()["code"], "KEY_NOT_FOUND")

    def test_06_admin_operations_tickets_scripts_and_audit_logs(self) -> None:
        # Admin client
        adm = TestClient(app)
        adm_login = adm.post(
            "/api/auth/login",
            json={"identifier": "owner", "password": "AdminPassword123!"},
        )
        self.assertEqual(adm_login.status_code, 200)
        adm_h = {"X-CSRF-Token": adm_login.json()["csrf_token"]}

        # Bulk generate 2 single-use unassigned keys
        bulk = adm.post(
            "/api/admin/keys/generate",
            headers=adm_h,
            json={"count": 2, "key_type": "single_use", "expires_in_hours": 48, "note": "Test batch"},
        )
        self.assertEqual(bulk.status_code, 201)
        single_key = bulk.json()["keys"][0]["key"]

        # User redeems unassigned key
        usr = TestClient(app)
        u_login = usr.post(
            "/api/auth/login",
            json={"identifier": "lumber_player", "password": "NewPlayerPassword123!"},
        )
        u_h = {"X-CSRF-Token": u_login.json()["csrf_token"]}
        redeem = usr.post("/api/keys/redeem", headers=u_h, json={"key": single_key})
        self.assertEqual(redeem.status_code, 200)

        # Single-use key validates once, then depletes
        v1 = usr.post("/api/v1/keys/validate", json={"key": single_key})
        self.assertTrue(v1.json()["valid"])
        v2 = usr.post("/api/v1/keys/validate", json={"key": single_key})
        self.assertFalse(v2.json()["valid"])
        self.assertEqual(v2.json()["code"], "MAX_ACTIVATIONS_REACHED")

        # Expired key detection
        with db_session() as conn:
            conn.execute(
                "UPDATE script_keys SET expires_at = '2020-01-01T00:00:00Z', status = 'active' WHERE key_prefix = ?",
                (bulk.json()["keys"][1]["key_prefix"],),
            )
        v_exp = usr.post("/api/v1/keys/validate", json={"key": bulk.json()["keys"][1]["key"]})
        self.assertFalse(v_exp.json()["valid"])
        self.assertEqual(v_exp.json()["code"], "KEY_EXPIRED")

        # Script release versioning preserves old releases
        s1 = adm.post(
            "/api/admin/scripts",
            headers=adm_h,
            json={"version": "1.0.0", "title": "Initial Release", "release_notes": "Base release", "set_current": True},
        )
        self.assertEqual(s1.status_code, 201)
        s2 = adm.post(
            "/api/admin/scripts",
            headers=adm_h,
            json={"version": "1.1.0", "title": "Update", "release_notes": "Stability update", "set_current": True},
        )
        self.assertEqual(s2.status_code, 201)
        all_scripts = adm.get("/api/admin/scripts").json()["releases"]
        self.assertEqual(len(all_scripts), 2)

        # Support ticket flow
        tk = usr.post(
            "/api/support/tickets",
            headers=u_h,
            json={"category": "bug", "subject": "Key display check", "description": "Testing support ticket workflow end to end."},
        )
        self.assertEqual(tk.status_code, 201)
        tid = tk.json()["ticket_id"]

        adm_reply = adm.patch(
            f"/api/admin/tickets/{tid}",
            headers=adm_h,
            json={"status": "resolved", "reply_message": "Verified and resolved."},
        )
        self.assertEqual(adm_reply.status_code, 200)

        # Audit logs recorded
        logs = adm.get("/api/admin/audit-logs").json()["logs"]
        actions = {l["action"] for l in logs}
        self.assertIn("KEYS_GENERATED", actions)
        self.assertIn("SCRIPT_RELEASE_PUBLISHED", actions)
        self.assertIn("TICKET_UPDATED", actions)



    def test_07_linkvertise_anti_bypass_claim(self) -> None:
        from unittest.mock import patch
        import routes_keys

        c = TestClient(app)
        login = c.post(
            "/api/auth/login",
            json={"identifier": "lumber_player", "password": "NewPlayerPassword123!"},
        )
        self.assertEqual(login.status_code, 200)
        headers = {"X-CSRF-Token": login.json()["csrf_token"]}

        # Unconfigured token returns 503
        no_tok = c.post("/api/keys/linkvertise/claim", headers=headers, json={"hash": "a" * 64})
        self.assertEqual(no_tok.status_code, 503)

        # Configured token with invalid hash returns 403
        with patch.object(routes_keys, "LINKVERTISE_ANTI_BYPASS_TOKEN", "lv_secret_token"), \
             patch.object(routes_keys, "verify_linkvertise_hash", return_value=False):
            bad_hash = c.post("/api/keys/linkvertise/claim", headers=headers, json={"hash": "b" * 64})
            self.assertEqual(bad_hash.status_code, 403)

        # Configured token with valid hash issues a key (201)
        with patch.object(routes_keys, "LINKVERTISE_ANTI_BYPASS_TOKEN", "lv_secret_token"), \
             patch.object(routes_keys, "verify_linkvertise_hash", return_value=True):
            good_hash = c.post("/api/keys/linkvertise/claim", headers=headers, json={"hash": "c" * 64})
            self.assertEqual(good_hash.status_code, 201)
            issued_key = good_hash.json()["key"]
            self.assertTrue(issued_key.startswith("EVIAN-"))

            val = c.post("/api/v1/keys/validate", json={"key": issued_key})
            self.assertTrue(val.json()["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
