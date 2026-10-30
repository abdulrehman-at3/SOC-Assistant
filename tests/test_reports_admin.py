"""Report export (spec section 30) and administration tests (spec section 4B)."""
import csv
import io
import json

from tests.helpers import ANALYST_PW, AppTestCase

FINDINGS = "PowerShell was spawned by WINWORD.EXE with an encoded payload and an external connection."


class ReportTests(AppTestCase):
    def prepared_case(self):
        c = self.a1
        case = self.open_case(c)
        base = f"/api/investigations/{case}"
        c.post(base + "/evidence", {"indicator_keys": ["cmd.ps.encoded"]})
        c.post(base + "/notes", {"note": "Called the user."})
        c.put(base, {"findings": FINDINGS, "recommended_actions": ["Isolate endpoint"]})
        c.post(base + "/verdict", {"verdict": "TRUE_POSITIVE", "note": "confirmed"})
        return c, case

    def test_json_report_contains_every_spec_section(self):
        c, case = self.prepared_case()
        r = c.get(f"/api/investigations/{case}/report?format=json").get_json()
        for section in ("report", "case", "summary", "alert", "priority", "indicators", "evidence", "timeline", "related",
                        "threat_intelligence", "mitre", "findings", "notes", "recommended_actions", "verdict", "analyst", "investigation_date"):
            self.assertIn(section, r, section)
        self.assertEqual(r["case"]["case_id"], case)
        self.assertEqual((r["summary"]["host"], r["summary"]["user"], r["summary"]["source_ip"], r["summary"]["severity"]),
                         ("WIN-PC-07", "employee01", "10.10.10.45", "HIGH"))
        self.assertEqual((r["findings"], r["recommended_actions"], r["verdict"]["value"], r["verdict"]["set_by"]),
                         (FINDINGS, ["Isolate endpoint"], "TRUE_POSITIVE", "Ayesha Malik"))
        self.assertEqual(len(r["evidence"]), 1)
        self.assertEqual(r["notes"][0]["note"], "Called the user.")
        self.assertTrue(r["timeline"] and r["mitre"])

    def test_report_without_verdict_says_so(self):
        c = self.a1
        r = c.get(f"/api/investigations/{self.open_case(c)}/report?format=json").get_json()
        self.assertIsNone(r["verdict"]["value"])
        self.assertIn("Not yet assigned", r["verdict"]["label"])

    def test_csv_export(self):
        c, case = self.prepared_case()
        resp = c.get(f"/api/investigations/{case}/report?format=csv")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/csv", resp.headers["Content-Type"])
        self.assertIn(f'filename="{case}_report.csv"', resp.headers["Content-Disposition"])
        rows = list(csv.reader(io.StringIO(resp.get_data(as_text=True))))
        self.assertEqual(rows[0], ["section", "timestamp", "type", "severity", "source", "description"])
        sections = {r[0] for r in rows[1:]}
        self.assertTrue({"summary", "evidence", "indicator", "timeline", "mitre", "note", "findings", "recommended_action", "verdict"} <= sections)

    def test_pdf_export(self):
        c, case = self.prepared_case()
        resp = c.get(f"/api/investigations/{case}/report?format=pdf")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["Content-Type"], "application/pdf")
        self.assertIn(f'filename="{case}_report.pdf"', resp.headers["Content-Disposition"])
        data = resp.get_data()
        self.assertTrue(data.startswith(b"%PDF-") and b"%%EOF" in data[-64:])
        self.assertGreater(len(data), 5000)

    def test_json_download_and_unsupported_formats(self):
        c, case = self.prepared_case()
        dl = c.get(f"/api/investigations/{case}/report?format=json&download=1")
        self.assertIn("attachment", dl.headers["Content-Disposition"])
        self.assertEqual(json.loads(dl.get_data(as_text=True))["case"]["case_id"], case)
        self.assertEqual(c.get(f"/api/investigations/{case}/report?format=docx").status_code, 400)
        self.assertEqual(c.get("/api/investigations/INV-2026-999999/report?format=pdf").status_code, 404)

    def test_any_analyst_can_export_but_every_export_is_audited(self):
        c, case = self.prepared_case()
        self.assertEqual(self.a2.get(f"/api/investigations/{case}/report?format=pdf").status_code, 200)
        log = self.admin.get("/api/admin/audit?action=report.export").get_json()["items"]
        self.assertEqual({e["actor"] for e in log}, {"analyst2"})
        self.assertIn(case, {e["target_id"] for e in log})

    def test_seeded_resolved_case_exports(self):
        resp = self.a1.get("/api/investigations/INV-2026-000124/report?format=pdf")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_data().startswith(b"%PDF-"))


class AdminAccountTests(AppTestCase):
    def test_create_update_and_deactivate_analysts(self):
        c = self.admin
        weak = c.post("/api/admin/analysts", {"username": "newbie", "full_name": "New Bie", "role": "analyst", "password": "weak"})
        self.assertEqual(weak.status_code, 400)
        ok = c.post("/api/admin/analysts", {"username": "newbie", "full_name": "New Bie", "email": "newbie@soc.example", "role": "analyst", "password": "Str0ng!Passphrase"})
        self.assertEqual(ok.status_code, 201)
        self.assertNotIn("password", json.dumps(ok.get_json()).lower())
        uid = ok.get_json()["analyst"]["id"]
        self.assertEqual(c.post("/api/admin/analysts", {"username": "newbie", "full_name": "Dup", "role": "analyst", "password": "Str0ng!Passphrase"}).status_code, 409)
        self.assertEqual(c.post("/api/admin/analysts", {"username": "Bad Name!", "full_name": "X Y", "role": "analyst", "password": "Str0ng!Passphrase"}).status_code, 400)
        self.assertEqual(self.anon.login("newbie", "Str0ng!Passphrase").status_code, 200)
        self.assertEqual(c.put(f"/api/admin/analysts/{uid}", {"role": "admin"}).get_json()["analyst"]["role"], "admin")
        self.assertEqual(c.put(f"/api/admin/analysts/{uid}", {"password": "An0ther!Passphrase"}).status_code, 200)
        self.assertEqual(self.anon.login("newbie", "Str0ng!Passphrase").status_code, 401)
        self.assertEqual(c.delete(f"/api/admin/analysts/{uid}").get_json()["analyst"]["active"], 0)
        self.assertEqual(self.anon.login("newbie", "An0ther!Passphrase").status_code, 401)
        self.assertEqual(c.put("/api/admin/analysts/9999", {"full_name": "Ghost Name"}).status_code, 404)


class AdminConfigTests(AppTestCase):
    def test_severity_rule_lifecycle_and_effect_on_ingestion(self):
        c = self.admin
        self.assertEqual(c.post("/api/admin/severity-rules", {"name": "bad regex", "field": "title", "operator": "regex", "value": "([", "severity": "HIGH"}).status_code, 400)
        self.assertEqual(c.post("/api/admin/severity-rules", {"name": "bad field", "field": "password", "operator": "equals", "value": "x", "severity": "HIGH"}).status_code, 400)
        rule = c.post("/api/admin/severity-rules", {"name": "Backup tool abuse", "field": "process", "operator": "equals", "value": "wbadmin.exe", "severity": "CRITICAL"}).get_json()["rule"]
        raised = c.post("/api/alerts", {"title": "Backup deletion", "process": "wbadmin.exe", "severity": "low"}).get_json()["alert"]
        self.assertEqual(raised["severity"], "CRITICAL")
        c.put(f"/api/admin/severity-rules/{rule['id']}", {"enabled": False})
        self.assertEqual(c.post("/api/alerts", {"title": "Backup deletion 2", "process": "wbadmin.exe", "severity": "low"}).get_json()["alert"]["severity"], "LOW")
        self.assertEqual(c.delete(f"/api/admin/severity-rules/{rule['id']}").status_code, 200)
        self.assertEqual(c.delete(f"/api/admin/severity-rules/{rule['id']}").status_code, 404)

    def test_threat_intel_sources(self):
        c = self.admin
        sources = c.get("/api/admin/ti-sources").get_json()["items"]
        local = next(s for s in sources if s["type"] == "local")
        self.assertEqual(c.delete(f"/api/admin/ti-sources/{local['id']}").status_code, 409)         # the local dataset stays
        self.assertEqual(c.put(f"/api/admin/ti-sources/{local['id']}", {"enabled": False}).status_code, 200)
        self.assertEqual(c.put(f"/api/admin/ti-sources/{local['id']}", {"timeout_sec": 99}).status_code, 400)
        extra = c.post("/api/admin/ti-sources", {"name": "Second", "type": "abuseipdb", "api_key_env": "SECOND_KEY"}).get_json()["items"]
        self.assertEqual(len(extra), 3)
        self.assertFalse(next(s for s in extra if s["name"] == "Second")["api_key_configured"])
        self.assertEqual(c.post("/api/admin/ti-sources", {"name": "Second", "type": "abuseipdb"}).status_code, 409)

    def test_settings_validation(self):
        c = self.admin
        self.assertEqual(c.put("/api/admin/settings", {"window_before_min": 90}).status_code, 200)
        items = {i["key"]: i for i in c.get("/api/admin/settings").get_json()["items"]}
        self.assertEqual(items["window_before_min"]["value"], 90)
        for bad in ({"window_before_min": 0}, {"window_before_min": 10_000}, {"window_before_min": "60"}, {"unknown": 1}, {}):
            self.assertEqual(c.put("/api/admin/settings", bad).status_code, 400, bad)

    def test_dashboard_and_admin_statistics(self):
        d = self.a1.get("/api/dashboard").get_json()
        self.assertEqual(d["cards"], {"open_alerts": 26, "critical_alerts": 3, "investigating": 1, "closed_24h": 3})
        self.assertEqual(d["alerts_by_severity"], {"CRITICAL": 4, "HIGH": 4, "MEDIUM": 11, "LOW": 11})
        self.assertEqual(d["verdicts"], {"TRUE_POSITIVE": 2, "FALSE_POSITIVE": 2, "BENIGN": 1, "NEEDS_INVESTIGATION": 1})
        self.assertEqual(d["investigations"], {"open": 2, "closed": 4})
        self.assertIsNotNone(d["avg_investigation_minutes"])
        self.assertEqual(len(d["trend"]), 7)
        self.assertTrue(d["alerts_by_category"] and d["alerts_by_source"] and d["recent_alerts"])
        s = self.admin.get("/api/admin/stats").get_json()
        self.assertEqual(s["alerts_total"], 30)
        self.assertEqual({a["username"] for a in s["by_analyst"]} & {"analyst1", "analyst2"}, {"analyst1", "analyst2"})
        self.assertEqual(sum(a["total_cases"] for a in s["by_analyst"]), 6)

    def test_entity_endpoints_and_global_search(self):
        c = self.a1
        u = c.get("/api/users/employee01").get_json()
        self.assertEqual((u["department"], u["in_directory"]), ("Finance", True))
        self.assertEqual(c.get("/api/hosts/WIN-PC-07").get_json()["ip_address"], "10.10.10.45")
        ip = c.get("/api/ip/203.0.113.50").get_json()
        self.assertTrue(ip["external"] and ip["threat_intel"]["reputation"] == "malicious")
        self.assertEqual(c.get("/api/ip/10.10.10.45").get_json()["tags"], ["Private", "Internal"])
        self.assertEqual(c.get("/api/users/nobody-here").status_code, 404)
        found = c.get("/api/search?q=WIN-PC-07").get_json()
        self.assertTrue(found["alerts"] and found["hosts"])
        self.assertEqual(c.get("/api/search?q=a").status_code, 400)
        self.assertTrue(c.get("/api/search?q=10.10.10.45").get_json()["ips"])


class DemoAccountTests(AppTestCase):
    def test_seeded_demo_accounts_exist_with_expected_roles(self):
        rows = {r["username"]: r["role"] for r in self.db().all("SELECT username, role FROM analysts")}
        self.assertEqual(rows, {"admin": "admin", "analyst1": "analyst", "analyst2": "analyst"})
        self.assertEqual(self.anon.login("analyst2", ANALYST_PW).status_code, 200)
