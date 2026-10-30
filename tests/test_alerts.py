"""Alert tests (spec sections 6, 7, 29, 42): list, view, search, filter, create, status, validation."""
from tests.helpers import AppTestCase


def ids(resp):
    return {a["alert_id"] for a in resp.get_json()["items"]}


class AlertQueryTests(AppTestCase):
    def test_list_and_pagination(self):
        c = self.a1
        first = c.get("/api/alerts?per_page=10&page=1").get_json()
        self.assertEqual(first["total"], 30)
        self.assertEqual((len(first["items"]), first["pages"]), (10, 3))
        last = c.get("/api/alerts?per_page=10&page=3").get_json()
        self.assertEqual(len(last["items"]), 10)
        self.assertEqual(c.get("/api/alerts?per_page=999").get_json()["per_page"], 100)    # capped
        self.assertEqual(c.get("/api/alerts?per_page=abc").status_code, 400)

    def test_view_alert_contains_every_spec_field(self):
        body = self.a1.get("/api/alerts/ALT-1001").get_json()
        a = body["alert"]
        for field in ("alert_id", "title", "description", "severity", "detection_rule", "timestamp", "source_ip", "destination_ip",
                      "host", "username", "process", "command_line", "event_id", "log_source", "mitre_technique", "status",
                      "assigned_analyst_id", "created_at", "updated_at"):
            self.assertIn(field, a)
        self.assertEqual((a["host"], a["username"], a["source_ip"], a["severity"]), ("WIN-PC-07", "employee01", "10.10.10.45", "HIGH"))
        self.assertEqual(a["timestamp"], "2026-10-02T00:31:22")
        self.assertIsNone(body["investigation"])
        self.assertEqual(self.a1.get("/api/alerts/ALT-9999").status_code, 404)

    def test_search_by_host_user_ip_and_keyword(self):
        c = self.a1
        self.assertIn("ALT-1001", ids(c.get("/api/alerts?q=WIN-PC-07")))
        self.assertIn("ALT-1001", ids(c.get("/api/alerts?q=employee01")))
        self.assertIn("ALT-1001", ids(c.get("/api/alerts?q=10.10.10.45")))
        hits = ids(c.get("/api/alerts?q=PowerShell"))
        self.assertTrue({"ALT-1001", "ALT-1011", "ALT-0962"} <= hits)
        self.assertEqual(ids(c.get("/api/alerts?q=zzz-no-such-thing")), set())
        self.assertIn("ALT-1007", ids(c.get("/api/alerts?q=lsass")))          # searches command lines too

    def test_filters(self):
        c = self.a1
        crit = c.get("/api/alerts?severity=CRITICAL").get_json()["items"]
        self.assertTrue(crit and all(a["severity"] == "CRITICAL" for a in crit))
        self.assertEqual({a["severity"] for a in c.get("/api/alerts?severity=HIGH,CRITICAL").get_json()["items"]}, {"HIGH", "CRITICAL"})
        self.assertTrue(all(a["host"] == "WIN-PC-07" for a in c.get("/api/alerts?host=WIN-PC-07").get_json()["items"]))
        self.assertTrue(all(a["username"] == "employee01" for a in c.get("/api/alerts?user=employee01").get_json()["items"]))
        self.assertTrue({"ALT-1001", "ALT-1007"} <= ids(c.get("/api/alerts?ip=10.10.10.45")))
        self.assertEqual(ids(c.get("/api/alerts?verdict=TRUE_POSITIVE")), {"ALT-0970", "ALT-1006"})
        self.assertEqual(ids(c.get("/api/alerts?status=INVESTIGATING")), {"ALT-1005"})
        self.assertEqual(ids(c.get("/api/alerts?analyst=analyst1&status=INVESTIGATING")), {"ALT-1005"})
        self.assertIn("ALT-1001", ids(c.get("/api/alerts?alert_type=PS-ENC-001: Encoded PowerShell Execution")))
        day = ids(c.get("/api/alerts?date_from=2026-10-02&date_to=2026-10-02&per_page=100"))
        self.assertTrue({"ALT-1001", "ALT-1005"} <= day and "ALT-0951" not in day)
        both = ids(c.get("/api/alerts?severity=HIGH&host=SRV-DEPLOY-01"))
        self.assertEqual(both, {"ALT-1011"})
        self.assertEqual(c.get("/api/alerts?severity=BOGUS").status_code, 400)
        self.assertEqual(c.get("/api/alerts?date_from=not-a-date").status_code, 400)

    def test_sorting(self):
        items = self.a1.get("/api/alerts?sort=severity&order=desc&per_page=5").get_json()["items"]
        self.assertEqual(items[0]["severity"], "CRITICAL")
        asc = self.a1.get("/api/alerts?sort=timestamp&order=asc&per_page=3").get_json()["items"]
        self.assertLessEqual(asc[0]["timestamp"], asc[1]["timestamp"])
        self.assertEqual(self.a1.get("/api/alerts?sort=password_hash").status_code, 400)

    def test_facets_for_filter_controls(self):
        f = self.a1.get("/api/alerts/facets").get_json()
        self.assertIn("WIN-PC-07", f["hosts"])
        self.assertTrue(f["detection_rules"] and f["analysts"])


class AlertWriteTests(AppTestCase):
    def test_admin_creates_alert_with_defaults_and_severity_rules(self):
        c = self.admin
        resp = c.post("/api/alerts", {"title": "Manual test alert", "host": "WIN-PC-02", "source_ip": "10.10.10.14"})
        self.assertEqual(resp.status_code, 201)
        a = resp.get_json()["alert"]
        self.assertEqual((a["status"], a["severity"], a["alert_id"]), ("NEW", "MEDIUM", "ALT-1014"))
        self.assertIsNotNone(a["category"])
        hot = c.post("/api/alerts", {"title": "Credential tool", "command_line": "mimikatz.exe sekurlsa::logonpasswords", "severity": "low"})
        self.assertEqual(hot.get_json()["alert"]["severity"], "CRITICAL")        # severity rule raised it
        self.assertEqual(hot.get_json()["alert"]["process"], "mimikatz.exe")      # derived from command line

    def test_parser_accepts_common_siem_field_names(self):
        raw = {"name": "Imported", "hostname": "WIN-PC-02", "user": "employee06", "src_ip": "10.10.10.14", "level": "high",
               "time": "2026-10-02 01:02:03", "eventid": "4688"}
        a = self.admin.post("/api/alerts", raw).get_json()["alert"]
        self.assertEqual((a["host"], a["username"], a["source_ip"], a["severity"], a["event_id"]), ("WIN-PC-02", "employee06", "10.10.10.14", "HIGH", 4688))
        self.assertEqual(a["timestamp"], "2026-10-02T01:02:03")

    def test_analyst_cannot_create_edit_or_delete_alerts(self):
        c = self.a1
        self.assertEqual(c.post("/api/alerts", {"title": "x"}).status_code, 403)
        self.assertEqual(c.post("/api/alerts/bulk", {"alerts": []}).status_code, 403)
        self.assertEqual(c.put("/api/alerts/ALT-1001", {"title": "renamed"}).status_code, 403)
        self.assertEqual(c.delete("/api/alerts/ALT-0920").status_code, 403)

    def test_validation_errors_name_the_bad_fields(self):
        c = self.admin
        resp = c.post("/api/alerts", {"title": "", "severity": "SEVERE", "source_ip": "999.1.1.1", "timestamp": "yesterday", "host": "bad host!"})
        self.assertEqual(resp.status_code, 400)
        fields = resp.get_json()["error"]["fields"]
        for f in ("title", "severity", "source_ip", "timestamp", "host"):
            self.assertIn(f, fields)
        self.assertEqual(c.post("/api/alerts", {"title": "x" * 500}).status_code, 400)
        self.assertEqual(c.post("/api/alerts", {"title": "ok", "event_id": "abc"}).status_code, 400)

    def test_duplicate_alert_id_rejected(self):
        self.assertEqual(self.admin.post("/api/alerts", {"title": "dup", "alert_id": "ALT-1001"}).status_code, 409)

    def test_bulk_import_is_all_or_nothing(self):
        c = self.admin
        before = c.get("/api/alerts").get_json()["total"]
        bad = c.post("/api/alerts/bulk", {"alerts": [{"title": "good one"}, {"title": "bad", "source_ip": "nope"}]})
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(c.get("/api/alerts").get_json()["total"], before)
        good = c.post("/api/alerts/bulk", {"alerts": [{"title": "one"}, {"title": "two", "severity": "high"}]})
        self.assertEqual((good.status_code, good.get_json()["imported"]), (201, 2))
        self.assertEqual(c.get("/api/alerts").get_json()["total"], before + 2)

    def test_alert_status_rules_without_an_investigation(self):
        c = self.a1
        self.assertEqual(c.put("/api/alerts/ALT-1001", {"status": "ASSIGNED"}).get_json()["alert"]["assigned_analyst_id"] is not None, True)
        self.assertEqual(c.put("/api/alerts/ALT-1001", {"status": "CLOSED"}).status_code, 409)       # must use the case workflow
        self.assertEqual(c.put("/api/alerts/ALT-1001", {"status": "NEW"}).get_json()["alert"]["status"], "NEW")
        self.assertEqual(c.put("/api/alerts/ALT-1005", {"status": "NEW"}).status_code, 409)           # has an active case

    def test_assignment_permissions(self):
        c = self.a1
        me = c.get("/api/auth/me").get_json()["user"]["id"]
        other = self.a2.get("/api/auth/me").get_json()["user"]["id"]
        self.assertEqual(c.put("/api/alerts/ALT-1012", {"assigned_analyst_id": me}).status_code, 200)
        self.assertEqual(c.put("/api/alerts/ALT-1013", {"assigned_analyst_id": other}).status_code, 403)
        self.assertEqual(self.admin.put("/api/alerts/ALT-1013", {"assigned_analyst_id": other}).status_code, 200)
        self.assertEqual(c.put("/api/alerts/ALT-1013", {"assigned_analyst_id": 9999}).status_code, 400)

    def test_admin_can_edit_details_and_delete_uninvestigated_alerts(self):
        c = self.admin
        edited = c.put("/api/alerts/ALT-0920", {"title": "Edited title", "severity": "HIGH"}).get_json()["alert"]
        self.assertEqual((edited["title"], edited["severity"]), ("Edited title", "HIGH"))
        self.assertEqual(c.delete("/api/alerts/ALT-0920").status_code, 200)
        self.assertEqual(c.get("/api/alerts/ALT-0920").status_code, 404)
        self.assertEqual(c.delete("/api/alerts/ALT-0958").status_code, 409)           # has an investigation
