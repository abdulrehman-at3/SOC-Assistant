"""Authentication tests (spec section 42): login, sessions, CSRF, throttling, passwords."""
import json

from tests.helpers import ADMIN_PW, ANALYST_PW, AppTestCase


class AuthTests(AppTestCase):
    def test_valid_login(self):
        resp = self.anon.login("analyst1", ANALYST_PW)
        body = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(body["user"]["role"], "analyst")
        self.assertTrue(body["csrf_token"])
        self.assertNotIn("password", json.dumps(body).lower())

    def test_invalid_password_and_unknown_user_return_same_generic_error(self):
        a = self.anon.login("analyst1", "wrong-password-1!")
        b = self.anon.login("nobody", "wrong-password-1!")
        self.assertEqual((a.status_code, b.status_code), (401, 401))
        self.assertEqual(a.get_json()["error"]["message"], b.get_json()["error"]["message"])   # no user enumeration
        self.assertEqual(a.get_json()["error"]["code"], "invalid_credentials")

    def test_empty_credentials_rejected(self):
        c = self.anon
        for body in ({}, {"username": "", "password": ""}, {"username": "analyst1"}, {"password": "x"}):
            resp = c.request("POST", "/api/auth/login", json=body)
            self.assertEqual(resp.status_code, 400, body)
            self.assertIn("fields", resp.get_json()["error"])

    def test_unauthorized_access_is_blocked(self):
        c = self.anon
        for path in ("/api/dashboard", "/api/alerts", "/api/investigations", "/api/hosts/WIN-PC-07", "/api/auth/me"):
            self.assertEqual(c.get(path).status_code, 401, path)

    def test_session_endpoint_is_quiet_for_anonymous_users(self):
        body = self.anon.get("/api/auth/session").get_json()
        self.assertFalse(body["authenticated"])
        self.assertTrue(self.a1.get("/api/auth/session").get_json()["authenticated"])

    def test_session_expires_after_inactivity(self):
        c = self.a1
        self.assertEqual(c.get("/api/dashboard").status_code, 200)
        with c.http.session_transaction() as sess:
            sess["last_seen"] = 1            # long ago
        resp = c.get("/api/dashboard")
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.get_json()["error"]["code"], "session_expired")
        self.assertEqual(c.get("/api/dashboard").status_code, 401)      # session was cleared

    def test_logout_ends_session(self):
        c = self.a1
        self.assertEqual(c.post("/api/auth/logout").status_code, 200)
        self.assertEqual(c.get("/api/dashboard").status_code, 401)

    def test_csrf_token_required_for_state_changing_requests(self):
        c = self.a1
        self.assertEqual(c.http.post("/api/investigations", json={"alert_id": "ALT-1001"}).status_code, 403)
        resp = c.http.post("/api/investigations", json={"alert_id": "ALT-1001"}, headers={"X-CSRF-Token": "forged"})
        self.assertEqual(resp.get_json()["error"]["code"], "csrf_failed")
        self.assertEqual(c.http.put("/api/investigations/INV-2026-000125", json={"findings": "x"}).status_code, 403)
        self.assertEqual(c.http.delete("/api/alerts/ALT-0920").status_code, 403)
        self.assertEqual(self.anon.http.post("/api/auth/login", json={"username": "a", "password": "b"}).status_code, 403)

    def test_login_is_throttled_after_repeated_failures(self):
        c = self.anon
        for _ in range(5):
            self.assertEqual(c.login("analyst1", "bad-password-1!").status_code, 401)
        resp = c.login("analyst1", ANALYST_PW)         # even the right password is refused while locked
        self.assertEqual(resp.status_code, 429)
        self.assertIn("Retry-After", resp.headers)

    def test_session_cookie_is_hardened(self):
        cookie = self.anon.login("analyst1", ANALYST_PW).headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)

    def test_change_password_enforces_policy_and_rotates_credentials(self):
        c = self.a1
        weak = c.post("/api/auth/change-password", {"current_password": ANALYST_PW, "new_password": "short"})
        self.assertEqual(weak.status_code, 400)
        wrong = c.post("/api/auth/change-password", {"current_password": "nope", "new_password": "Str0ng!Passphrase"})
        self.assertEqual(wrong.status_code, 400)
        same = c.post("/api/auth/change-password", {"current_password": ANALYST_PW, "new_password": ANALYST_PW})
        self.assertEqual(same.status_code, 400)
        ok = c.post("/api/auth/change-password", {"current_password": ANALYST_PW, "new_password": "N3w!Passphrase#9"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(self.anon.login("analyst1", ANALYST_PW).status_code, 401)
        self.assertEqual(self.anon.login("analyst1", "N3w!Passphrase#9").status_code, 200)

    def test_deactivated_account_cannot_sign_in_or_keep_a_session(self):
        victim = self.a2
        row = self.db().one("SELECT id FROM analysts WHERE username = 'analyst2'")
        self.assertEqual(self.admin.delete(f"/api/admin/analysts/{row['id']}").status_code, 200)
        self.assertEqual(victim.get("/api/dashboard").status_code, 401)
        self.assertEqual(self.anon.login("analyst2", ANALYST_PW).status_code, 401)

    def test_passwords_are_stored_hashed(self):
        rows = self.db().all("SELECT password_hash FROM analysts")
        self.assertTrue(rows)
        for r in rows:
            self.assertTrue(r["password_hash"].startswith("pbkdf2:"), r["password_hash"][:12])
            self.assertNotIn(ANALYST_PW, r["password_hash"])
            self.assertNotIn(ADMIN_PW, r["password_hash"])
