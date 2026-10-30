"""Security tests (spec sections 41-42): SQLi, XSS, authN/authZ, validation, headers, sensitive data."""
import json
import logging
import re

from tests.helpers import ANALYST_PW, ROOT, AppTestCase

SQLI = ["' OR '1'='1", "'; DROP TABLE alerts; --", "\" OR 1=1 --", "%' UNION SELECT password_hash, 1, 1 FROM analysts --",
        "1; DELETE FROM investigations", "admin'--", "\\", "%", "_"]


def walk(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk(v)


class InjectionTests(AppTestCase):
    def test_sql_injection_in_search_and_filters_is_inert(self):
        c = self.a1
        total = c.get("/api/alerts").get_json()["total"]
        for payload in SQLI:
            for param in ("q", "host", "user", "ip", "analyst", "alert_type", "category", "log_source"):
                resp = c.get("/api/alerts", query_string={param: payload})
                self.assertEqual(resp.status_code, 200, (param, payload))
                self.assertNotIn("password_hash", resp.get_data(as_text=True))
            for path in ("/api/investigations", "/api/search"):
                resp = c.get(path, query_string={"q": payload})
                self.assertIn(resp.status_code, (200, 400), (path, payload))
        self.assertEqual(c.get("/api/alerts").get_json()["total"], total)         # nothing was dropped
        self.assertEqual(self.db().val("SELECT COUNT(*) FROM investigations"), 6)

    def test_like_wildcards_are_treated_literally(self):
        c = self.a1
        self.assertEqual(c.get("/api/alerts", query_string={"q": "%"}).get_json()["total"], 0)
        self.assertEqual(c.get("/api/alerts", query_string={"q": "WIN_PC_07"}).get_json()["total"], 0)   # '_' is not a wildcard

    def test_sort_parameter_cannot_inject_sql(self):
        c = self.a1
        for sort in ("timestamp;DROP TABLE alerts", "1 OR 1=1", "(SELECT 1)", "password_hash"):
            self.assertEqual(c.get("/api/alerts", query_string={"sort": sort}).status_code, 400, sort)
            self.assertEqual(c.get("/api/investigations", query_string={"sort": sort}).status_code, 400, sort)
        self.assertEqual(c.get("/api/alerts", query_string={"order": "desc; DROP TABLE alerts"}).status_code, 200)   # falls back to DESC
        self.assertGreater(self.db().val("SELECT COUNT(*) FROM alerts"), 0)

    def test_path_parameters_are_validated(self):
        c = self.a1
        for path in ("/api/alerts/ALT-1001'%20OR%20'1'='1", "/api/alerts/..%2f..%2fetc", "/api/investigations/INV-2026-000127'%3B--",
                     "/api/hosts/WIN-PC-07'%20OR%201=1--", "/api/users/..%2fadmin"):
            self.assertEqual(c.get(path).status_code, 404, path)
        self.assertEqual(c.get("/api/ip/1.1.1.1;DROP").status_code, 400)
        self.assertEqual(c.get("/api/ip/not-an-ip").status_code, 400)


class XssTests(AppTestCase):
    PAYLOAD = "<script>alert(1)</script><img src=x onerror=alert(2)>"

    def test_markup_round_trips_as_inert_json_data(self):
        c = self.a1
        case = self.open_case(c)
        notes = c.post(f"/api/investigations/{case}/notes", {"note": self.PAYLOAD})
        self.assertEqual(notes.status_code, 201)
        self.assertEqual(notes.get_json()["notes"][0]["note"], self.PAYLOAD)        # stored verbatim; escaping happens at render time
        self.assertTrue(notes.headers["Content-Type"].startswith("application/json"))
        self.assertEqual(notes.headers["X-Content-Type-Options"], "nosniff")
        alert = self.admin.post("/api/alerts", {"title": self.PAYLOAD, "description": self.PAYLOAD}).get_json()["alert"]
        raw = c.get(f"/api/alerts/{alert['alert_id']}")
        self.assertTrue(raw.headers["Content-Type"].startswith("application/json"))

    def test_csp_forbids_inline_and_foreign_scripts(self):
        for path in ("/", "/api/auth/csrf", "/assets/js/app.js"):
            csp = self.anon.get(path).headers["Content-Security-Policy"]
            self.assertIn("script-src 'self'", csp, path)
            self.assertNotIn("unsafe-inline", csp)
            self.assertNotIn("unsafe-eval", csp)
            self.assertIn("object-src 'none'", csp)
            self.assertIn("frame-ancestors 'none'", csp)

    def test_frontend_never_uses_html_injection_sinks(self):
        banned = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function\(|setAttribute\(\s*['\"]style['\"]|\son[a-z]+\s*=\s*['\"]")
        offenders = []
        for path in (ROOT / "frontend").rglob("*"):
            if path.suffix in (".js", ".html") and path.is_file():
                for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    if banned.search(line):
                        offenders.append(f"{path.relative_to(ROOT)}:{n}")
        self.assertEqual(offenders, [])

    def test_no_external_resources_are_loaded(self):
        html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"(src|href)=[\"']https?://", html))
        for path in (ROOT / "frontend").rglob("*.js"):
            self.assertIsNone(re.search(r"(from|import\()\s*['\"]https?://", path.read_text(encoding="utf-8")), path)


class AuthorizationTests(AppTestCase):
    ADMIN_ENDPOINTS = [("GET", "/api/admin/analysts"), ("POST", "/api/admin/analysts"), ("GET", "/api/admin/severity-rules"),
                       ("POST", "/api/admin/severity-rules"), ("GET", "/api/admin/ti-sources"), ("GET", "/api/admin/settings"),
                       ("PUT", "/api/admin/settings"), ("GET", "/api/admin/audit"), ("GET", "/api/admin/stats"),
                       ("DELETE", "/api/admin/severity-rules/1"), ("PUT", "/api/admin/analysts/1")]

    def test_analysts_are_denied_every_admin_endpoint(self):
        c = self.a1
        for method, path in self.ADMIN_ENDPOINTS:
            self.assertEqual(c.request(method, path, json={} if method != "GET" else None).status_code, 403, (method, path))

    def test_anonymous_users_are_denied_everything(self):
        c = self.anon
        for method, path in self.ADMIN_ENDPOINTS + [("GET", "/api/alerts"), ("GET", "/api/investigations/INV-2026-000121/report?format=pdf"),
                                                    ("GET", "/api/users/employee01"), ("GET", "/api/search?q=abc")]:
            self.assertEqual(c.request(method, path, json={} if method != "GET" else None).status_code, 401, (method, path))

    def test_analyst_cannot_tamper_with_another_analysts_case(self):
        case = "INV-2026-000125"                                   # seeded, owned by analyst1
        c = self.a2
        self.assertEqual(c.put(f"/api/investigations/{case}", {"findings": "overwritten by someone else"}).status_code, 403)
        self.assertEqual(c.post(f"/api/investigations/{case}/verdict", {"verdict": "BENIGN"}).status_code, 403)
        self.assertEqual(self.db().val("SELECT verdict FROM investigations WHERE case_id = ?", (case,)), "NEEDS_INVESTIGATION")

    def test_admin_cannot_lock_out_the_last_admin(self):
        me = self.admin.get("/api/auth/me").get_json()["user"]["id"]
        self.assertEqual(self.admin.delete(f"/api/admin/analysts/{me}").status_code, 409)
        self.assertEqual(self.admin.put(f"/api/admin/analysts/{me}", {"role": "analyst"}).status_code, 409)


class ValidationAndErrorTests(AppTestCase):
    def test_malformed_and_oversized_input_is_rejected_cleanly(self):
        c = self.a1
        tok = {"X-CSRF-Token": c.token()}
        bad_json = c.http.post("/api/investigations", data="{not json", headers={**tok, "Content-Type": "application/json"})
        self.assertEqual(bad_json.status_code, 400)
        self.assertEqual(c.http.post("/api/investigations", data="alert_id=ALT-1001", headers={**tok, "Content-Type": "application/x-www-form-urlencoded"}).status_code, 415)
        self.assertEqual(c.post("/api/investigations", [1, 2, 3]).status_code, 400)
        huge = c.http.post("/api/investigations", data="x" * (3 * 1024 * 1024), headers={**tok, "Content-Type": "application/json"})
        self.assertEqual(huge.status_code, 413)
        self.assertEqual(c.post("/api/investigations", {"alert_id": 12345}).status_code, 400)

    def test_errors_are_json_without_stack_traces(self):
        c = self.a1
        for resp in (c.get("/api/does-not-exist"), c.request("PATCH", "/api/alerts"), c.get("/api/alerts/ALT-9999"),
                     c.post("/api/investigations", {"alert_id": "NOPE"})):
            self.assertTrue(resp.headers["Content-Type"].startswith("application/json"), resp.status_code)
            body = resp.get_data(as_text=True)
            for leak in ("Traceback", "sqlite3", "File \"", "/mnt/", "werkzeug"):
                self.assertNotIn(leak, body)
            self.assertIn("error", resp.get_json())

    def test_unexpected_server_errors_do_not_leak_details(self):
        @self.app.get("/api/_boom")
        def boom():                                                # route added only for this test
            raise RuntimeError("secret internal detail /etc/passwd")
        logging.getLogger("backend.app").disabled = True            # the (expected) traceback belongs in the server log only
        try:
            resp = self.a1.get("/api/_boom")
        finally:
            logging.getLogger("backend.app").disabled = False
        self.assertEqual(resp.status_code, 500)
        self.assertNotIn("secret internal detail", resp.get_data(as_text=True))
        self.assertEqual(resp.get_json()["error"]["code"], "internal_error")

    def test_static_server_cannot_read_outside_the_frontend_folder(self):
        c = self.anon
        for path in ("/backend/config.py", "/../backend/config.py", "/..%2fbackend%2fconfig.py", "/assets/../../backend/config.py",
                     "/%2e%2e/%2e%2e/etc/passwd", "/database/schema.sql", "/.env"):
            resp = c.http.get(path)
            self.assertEqual(resp.status_code, 404, path)
            self.assertNotIn("SECRET_KEY", resp.get_data(as_text=True))
        self.assertEqual(c.http.get("/").status_code, 200)

    def test_security_headers_everywhere(self):
        for path in ("/", "/api/auth/csrf", "/assets/css/main.css"):
            h = self.anon.http.get(path).headers
            self.assertEqual(h["X-Frame-Options"], "DENY")
            self.assertEqual(h["X-Content-Type-Options"], "nosniff")
            self.assertEqual(h["Referrer-Policy"], "no-referrer")
        self.assertEqual(self.anon.http.get("/api/auth/csrf").headers["Cache-Control"], "no-store")


class SensitiveDataTests(AppTestCase):
    def test_password_hashes_never_appear_in_api_responses(self):
        c, admin = self.a1, self.admin
        case = self.open_case(c)
        responses = [c.get("/api/auth/me"), c.get(f"/api/investigations/{case}"), c.get("/api/alerts?per_page=100"), c.get("/api/alerts/facets"),
                     c.get("/api/dashboard"), admin.get("/api/admin/analysts"), admin.get("/api/admin/audit?per_page=200"),
                     admin.get("/api/admin/stats"), c.get(f"/api/investigations/{case}/report?format=json"), c.get(f"/api/investigations/{case}/notes")]
        for resp in responses:
            self.assertEqual(resp.status_code, 200)
            text = resp.get_data(as_text=True)
            self.assertNotIn("pbkdf2:", text)
            self.assertNotIn("password_hash", set(walk(resp.get_json())))

    def test_audit_log_records_actions_but_never_secrets(self):
        self.anon.login("analyst1", "wrong-password-1!")
        c = self.a1
        case = self.open_case(c)
        c.post("/api/auth/change-password", {"current_password": ANALYST_PW, "new_password": "Sup3r!Secret#Phrase"})
        log = self.admin.get("/api/admin/audit?per_page=200").get_json()["items"]
        actions = {e["action"] for e in log}
        self.assertTrue({"auth.login_failed", "auth.login", "investigation.create", "auth.password_change"} <= actions)
        blob = json.dumps(log)
        self.assertNotIn("Sup3r!Secret", blob)
        self.assertNotIn(ANALYST_PW, blob)
        self.assertTrue(any(e["target_id"] == case for e in log))
        filtered = self.admin.get("/api/admin/audit?action=investigation.&actor=analyst1").get_json()["items"]
        self.assertTrue(filtered and all(e["action"].startswith("investigation.") for e in filtered))

    def test_threat_intel_api_keys_are_never_stored_or_returned(self):
        admin = self.admin
        self.assertEqual(admin.post("/api/admin/ti-sources", {"name": "Bad source", "type": "abuseipdb", "api_key_env": "sk-live-1234abcd5678"}).status_code, 400)
        ok = admin.post("/api/admin/ti-sources", {"name": "Second source", "type": "abuseipdb", "api_key_env": "MY_TI_KEY"})
        self.assertEqual(ok.status_code, 201)
        self.assertNotIn("api_key\"", json.dumps(ok.get_json()))

    def test_csv_export_neutralises_spreadsheet_formulas(self):
        c = self.a1
        case = self.open_case(c)
        c.post(f"/api/investigations/{case}/evidence", {"description": "=HYPERLINK(\"http://evil.example\",\"click\")"})
        csv_text = c.get(f"/api/investigations/{case}/report?format=csv").get_data(as_text=True)
        self.assertIn("'=HYPERLINK", csv_text)
        self.assertNotRegex(csv_text, r'(^|,)"=HYPERLINK')
