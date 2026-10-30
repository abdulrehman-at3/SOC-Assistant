"""Investigation tests (spec sections 22-28, 42): cases, ownership, evidence, notes, findings, verdict, status."""
import re

from backend.utils import now_utc
from tests.helpers import AppTestCase

LONG_FINDINGS = "PowerShell was spawned by WINWORD.EXE with an encoded payload and an external connection."


class CaseLifecycleTests(AppTestCase):
    def test_create_case_assigns_id_owner_and_status(self):
        c = self.a1
        resp = c.post("/api/investigations", {"alert_id": "ALT-1001"})
        self.assertEqual(resp.status_code, 201)
        inv = resp.get_json()["investigation"]
        self.assertRegex(inv["case_id"], r"^INV-\d{4}-\d{6}$")
        expected_seq = 127 if now_utc().year == 2026 else 1               # seeded cases are INV-2026-000121..126
        self.assertEqual(int(inv["case_id"][-6:]), expected_seq)
        self.assertEqual((inv["status"], inv["analyst_username"], inv["severity"]), ("INVESTIGATING", "analyst1", "HIGH"))
        self.assertIsNone(inv["verdict"])                                  # never auto-selected
        self.assertEqual(c.get("/api/alerts/ALT-1001").get_json()["alert"]["status"], "INVESTIGATING")

    def test_creating_twice_returns_the_same_case(self):
        c = self.a1
        first = self.open_case(c)
        again = c.post("/api/investigations", {"alert_id": "ALT-1001"})
        self.assertEqual((again.status_code, again.get_json()["created"]), (200, False))
        self.assertEqual(again.get_json()["investigation"]["case_id"], first)
        self.assertEqual(c.post("/api/investigations", {"alert_id": "ALT-0000"}).status_code, 404)
        self.assertEqual(c.post("/api/investigations", {}).status_code, 400)

    def test_seeded_cases_are_listed_and_filterable(self):
        c = self.a1
        all_cases = c.get("/api/investigations?per_page=50").get_json()
        self.assertEqual(all_cases["total"], 6)
        self.assertEqual({x["case_id"] for x in all_cases["items"]}, {f"INV-2026-0001{n}" for n in range(21, 27)})
        self.assertEqual(c.get("/api/investigations?status=ESCALATED").get_json()["total"], 1)
        self.assertEqual(c.get("/api/investigations?verdict=TRUE_POSITIVE").get_json()["total"], 2)
        self.assertEqual({x["analyst_username"] for x in c.get("/api/investigations?mine=1").get_json()["items"]}, {"analyst1"})
        self.assertEqual(c.get("/api/investigations?open=1").get_json()["total"], 2)
        self.assertEqual(c.get("/api/investigations?q=ALT-1006").get_json()["total"], 1)

    def test_workspace_payload_has_all_sections(self):
        c = self.a1
        case = self.open_case(c)
        body = c.get(f"/api/investigations/{case}").get_json()
        for key in ("investigation", "alert", "workspace"):
            self.assertIn(key, body)
        for key in ("user", "host", "source_ip", "process", "process_tree", "authentication", "network", "related_alerts", "timeline",
                    "indicators", "priority", "mitre", "threat_intel", "graph", "rules_triggered", "command_analysis"):
            self.assertIn(key, body["workspace"], key)
        self.assertTrue(body["investigation"]["can_edit"])
        self.assertIn("allowed_transitions", body["investigation"])
        self.assertEqual(c.get("/api/investigations/INV-2026-999999").status_code, 404)
        self.assertEqual(c.get("/api/investigations/not-a-case").status_code, 404)


class OwnershipTests(AppTestCase):
    def test_only_owner_or_admin_can_modify_a_case(self):
        owner, other, admin = self.a1, self.a2, self.admin
        case = self.open_case(owner)
        base = f"/api/investigations/{case}"
        self.assertFalse(other.get(base).get_json()["investigation"]["can_edit"])
        self.assertEqual(other.put(base, {"findings": LONG_FINDINGS}).status_code, 403)
        self.assertEqual(other.post(base + "/verdict", {"verdict": "BENIGN"}).status_code, 403)
        self.assertEqual(other.post(base + "/notes", {"note": "hi"}).status_code, 403)
        self.assertEqual(other.post(base + "/evidence", {"description": "manual evidence"}).status_code, 403)
        self.assertEqual(other.put(base, {"status": "PENDING"}).status_code, 403)
        self.assertEqual(admin.put(base, {"findings": LONG_FINDINGS}).status_code, 200)      # admin override

    def test_reassign_case_is_admin_only(self):
        case = self.open_case(self.a1)
        target = self.a2.get("/api/auth/me").get_json()["user"]["id"]
        self.assertEqual(self.a1.put(f"/api/investigations/{case}", {"analyst_id": target}).status_code, 403)
        resp = self.admin.put(f"/api/investigations/{case}", {"analyst_id": target})
        self.assertEqual(resp.get_json()["investigation"]["analyst_username"], "analyst2")
        self.assertEqual(self.admin.put(f"/api/investigations/{case}", {"analyst_id": 9999}).status_code, 400)


class EvidenceNotesTests(AppTestCase):
    def test_add_evidence_from_engine_indicators(self):
        c = self.a1
        case = self.open_case(c)
        base = f"/api/investigations/{case}"
        keys = [i["key"] for i in c.get(base).get_json()["workspace"]["indicators"]]
        self.assertIn("cmd.ps.encoded", keys)
        resp = c.post(base + "/evidence", {"indicator_keys": ["cmd.ps.encoded", "net.external_connection"]})
        self.assertEqual((resp.status_code, sorted(resp.get_json()["added"])), (201, ["cmd.ps.encoded", "net.external_connection"]))
        again = c.post(base + "/evidence", {"indicator_keys": ["cmd.ps.encoded"]})
        self.assertEqual(again.get_json()["added"], [])                      # duplicates ignored
        self.assertEqual(len(c.get(base + "/evidence").get_json()["evidence"]), 2)
        selected = [i for i in c.get(base + "/evidence").get_json()["candidates"] if i["selected"]]
        self.assertEqual(len(selected), 2)
        self.assertEqual(c.post(base + "/evidence", {"indicator_keys": ["made.up.key"]}).status_code, 400)
        self.assertEqual(c.post(base + "/evidence", {"indicator_keys": []}).status_code, 400)

    def test_manual_evidence_validation_and_removal(self):
        c = self.a1
        base = f"/api/investigations/{self.open_case(c)}"
        ok = c.post(base + "/evidence", {"evidence_type": "Manual", "severity": "HIGH", "description": "User confirmed they did not run PowerShell"})
        self.assertEqual(ok.status_code, 201)
        ev = ok.get_json()["evidence"][0]
        self.assertEqual((ev["evidence_type"], ev["source"]), ("Manual", "Analyst"))
        self.assertEqual(c.post(base + "/evidence", {"description": ""}).status_code, 400)
        self.assertEqual(c.post(base + "/evidence", {"description": "ok text", "severity": "SEVERE"}).status_code, 400)
        self.assertEqual(c.post(base + "/evidence", {"description": "ok text", "evidence_type": "Bogus"}).status_code, 400)
        self.assertEqual(c.delete(f"{base}/evidence/{ev['id']}").status_code, 200)
        self.assertEqual(c.delete(f"{base}/evidence/{ev['id']}").status_code, 404)

    def test_notes_with_edit_history(self):
        c = self.a1
        base = f"/api/investigations/{self.open_case(c)}"
        notes = c.post(base + "/notes", {"note": "First thoughts"}).get_json()["notes"]
        self.assertEqual((len(notes), notes[0]["author_username"], notes[0]["edited"]), (1, "analyst1", False))
        nid = notes[0]["id"]
        edited = c.put(f"{base}/notes/{nid}", {"note": "Revised thoughts"}).get_json()["notes"][0]
        self.assertTrue(edited["edited"])
        self.assertEqual(edited["history"][0]["previous_text"], "First thoughts")
        self.assertEqual(c.post(base + "/notes", {"note": "   "}).status_code, 400)
        self.assertEqual(c.post(base + "/notes", {"note": "x" * 4001}).status_code, 400)
        self.assertEqual(c.put(f"{base}/notes/9999", {"note": "ghost"}).status_code, 404)

    def test_findings_actions_and_action_notes(self):
        c = self.a1
        base = f"/api/investigations/{self.open_case(c)}"
        inv = c.put(base, {"findings": LONG_FINDINGS, "recommended_actions": ["Isolate endpoint", "Escalate to Tier-2"], "action_notes": "Isolate first."}).get_json()["investigation"]
        self.assertEqual((inv["findings"], inv["recommended_actions"], inv["action_notes"]), (LONG_FINDINGS, ["Isolate endpoint", "Escalate to Tier-2"], "Isolate first."))
        self.assertEqual(c.put(base, {"recommended_actions": ["Delete everything"]}).status_code, 400)
        self.assertEqual(c.put(base, {"recommended_actions": "Isolate endpoint"}).status_code, 400)
        self.assertEqual(c.put(base, {}).status_code, 400)


class VerdictStatusTests(AppTestCase):
    def test_verdict_is_chosen_by_the_analyst_only(self):
        c = self.a1
        base = f"/api/investigations/{self.open_case(c)}"
        self.assertIsNone(c.get(base).get_json()["investigation"]["verdict"])
        for bad in ({}, {"verdict": "MALICIOUS"}, {"verdict": ""}, {"verdict": None}):
            self.assertEqual(c.post(base + "/verdict", bad).status_code, 400, bad)
        for verdict in ("TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "NEEDS_INVESTIGATION"):
            inv = c.post(base + "/verdict", {"verdict": verdict, "note": "because"}).get_json()["investigation"]
            self.assertEqual(inv["verdict"], verdict)
        self.assertEqual(inv["verdict_note"], "because")

    def test_status_workflow_and_close_guards(self):
        c = self.a1
        base = f"/api/investigations/{self.open_case(c)}"
        self.assertEqual(c.put(base, {"status": "CLOSED"}).status_code, 409)               # cannot skip the workflow
        self.assertEqual(c.put(base, {"status": "NOPE"}).status_code, 400)
        self.assertEqual(c.put(base, {"status": "PENDING"}).get_json()["investigation"]["status"], "PENDING")
        self.assertEqual(c.put(base, {"status": "INVESTIGATING"}).status_code, 200)
        self.assertEqual(c.put(base, {"status": "RESOLVED"}).status_code, 400)             # no verdict yet
        c.post(base + "/verdict", {"verdict": "NEEDS_INVESTIGATION"})
        self.assertEqual(c.put(base, {"status": "RESOLVED"}).status_code, 400)             # verdict still undecided
        c.post(base + "/verdict", {"verdict": "TRUE_POSITIVE"})
        self.assertEqual(c.put(base, {"status": "RESOLVED"}).status_code, 400)             # no findings yet
        done = c.put(base, {"findings": LONG_FINDINGS, "status": "RESOLVED"}).get_json()["investigation"]
        self.assertEqual(done["status"], "RESOLVED")
        self.assertIsNotNone(done["closed_at"])
        self.assertEqual(c.get("/api/alerts/ALT-1001").get_json()["alert"]["status"], "RESOLVED")   # alert follows the case
        self.assertEqual(c.put(base, {"status": "CLOSED"}).get_json()["investigation"]["status"], "CLOSED")

    def test_closed_case_is_read_only_until_admin_reopens(self):
        c = self.a1
        base = f"/api/investigations/{self.open_case(c)}"
        c.post(base + "/verdict", {"verdict": "BENIGN"})
        c.put(base, {"findings": LONG_FINDINGS, "status": "RESOLVED"})
        c.put(base, {"status": "CLOSED"})
        self.assertEqual(c.post(base + "/notes", {"note": "late note"}).status_code, 409)
        self.assertEqual(c.put(base, {"findings": "edited after close " * 3}).status_code, 409)
        self.assertEqual(c.put(base, {"status": "INVESTIGATING"}).status_code, 409)         # analysts cannot reopen
        self.assertFalse(c.get(base).get_json()["investigation"]["can_edit"])
        reopened = self.admin.put(base, {"status": "INVESTIGATING"}).get_json()["investigation"]
        self.assertEqual((reopened["status"], reopened["closed_at"]), ("INVESTIGATING", None))

    def test_closing_a_case_updates_dashboard_counts(self):
        c = self.a1
        before = c.get("/api/dashboard").get_json()
        self.assertEqual(before["cards"]["closed_24h"], 3)
        base = f"/api/investigations/{self.open_case(c)}"
        c.post(base + "/verdict", {"verdict": "FALSE_POSITIVE"})
        c.put(base, {"findings": LONG_FINDINGS, "status": "RESOLVED"})
        after = c.get("/api/dashboard").get_json()
        self.assertEqual(after["cards"]["closed_24h"], 4)
        self.assertEqual(after["cards"]["open_alerts"], before["cards"]["open_alerts"] - 1)
        self.assertEqual(after["verdicts"]["FALSE_POSITIVE"], before["verdicts"]["FALSE_POSITIVE"] + 1)

    def test_timeline_endpoint_accepts_custom_window(self):
        c = self.a1
        case = self.open_case(c)
        narrow = c.get(f"/api/investigations/{case}/timeline?before=5&after=1").get_json()["timeline"]
        wide = c.get(f"/api/investigations/{case}/timeline?before=120&after=15").get_json()["timeline"]
        self.assertLess(len(narrow), len(wide))
        self.assertEqual(c.get(f"/api/investigations/{case}/timeline?before=0").status_code, 400)
        self.assertEqual(c.get(f"/api/investigations/{case}/timeline?before=abc").status_code, 400)

    def test_case_ids_are_unique_and_sequential(self):
        c = self.a1
        a, b = self.open_case(c, "ALT-1001"), self.open_case(c, "ALT-1012")
        self.assertEqual(int(b[-6:]), int(a[-6:]) + 1)
        self.assertTrue(re.match(r"^INV-\d{4}-\d{6}$", b))
