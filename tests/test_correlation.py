"""Correlation engine tests (spec sections 9-21, 36, 42): user/host/IP/process/auth/network/related-alert correlation."""
import os

from backend.correlation.engine import build_workspace
from backend.services.settings import get_settings
from backend.threat_intel.service import ThreatIntel
from tests.helpers import AppTestCase


class EngineTestCase(AppTestCase):
    def ws(self, alert_id, settings=None, ti=None):
        db = self.db()
        alert = db.one("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        return build_workspace(db, alert, settings or get_settings(db), ti or ThreatIntel(db))

    @staticmethod
    def keys(ws):
        return {i["key"] for i in ws["indicators"]}

    @staticmethod
    def rules(ws):
        return {r["id"] for r in ws["rules_triggered"]}


class PrimaryScenarioTests(EngineTestCase):
    """ALT-1001: Word macro -> encoded PowerShell -> external C2 (the spec's sample investigation)."""

    def setUp(self):
        super().setUp()
        self.w = self.ws("ALT-1001")

    def test_user_correlation(self):
        u = self.w["user"]
        self.assertEqual((u["username"], u["department"], u["account_status"]), ("employee01", "Finance", "active"))
        self.assertGreaterEqual(u["failed_login_count"], 3)
        self.assertIn("WIN-PC-07", u["hosts_used"])
        self.assertTrue(u["recent_auth"] and u["recent_alerts"])
        self.assertTrue(any("failed logons" in r["title"] for r in u["risk_indicators"]))

    def test_host_correlation(self):
        h = self.w["host"]
        self.assertEqual((h["hostname"], h["ip_address"], h["operating_system"]), ("WIN-PC-07", "10.10.10.45", "Windows 11"))
        self.assertIn("powershell.exe", {p["process_name"] for p in h["processes"]})
        self.assertTrue(h["recent_alerts"] and h["network_connections"] and h["recent_events"])
        self.assertIn("edr", h["security_status"])
        self.assertIn("Encoded PowerShell command", h["suspicious_activity"])

    def test_ip_correlation_and_threat_intel_are_supporting_only(self):
        src, dst = self.w["source_ip"], self.w["destination_ip"]
        self.assertEqual((src["scope"], src["internal"], src["external"]), ("private", True, False))
        self.assertIn("WIN-PC-07", src["assigned_hosts"])
        self.assertTrue(dst["external"])
        self.assertEqual((dst["threat_intel"]["reputation"], dst["threat_intel"]["confidence"]), ("malicious", 87))
        self.assertIn("Known malicious", dst["tags"])
        ti_indicators = [i for i in self.w["indicators"] if i["key"].startswith("ti.")]
        self.assertTrue(ti_indicators and all(i["supporting"] for i in ti_indicators))

    def test_process_correlation_and_tree(self):
        p = self.w["process"]
        self.assertEqual((p["name"], p["pid"], p["parent_name"], p["parent_pid"], p["user"]), ("powershell.exe", 4216, "winword.exe", 2388, "employee01"))
        tree = self.w["process_tree"]
        self.assertEqual(tree["path"], ["explorer.exe", "winword.exe", "powershell.exe"])
        root = tree["root"]
        self.assertEqual((root["name"], root["children"][0]["name"]), ("explorer.exe", "winword.exe"))
        ps = root["children"][0]["children"][0]
        self.assertTrue(ps["is_alert"] and ps["anomaly"])
        self.assertEqual({c["name"] for c in ps["children"]}, {"cmd.exe", "rundll32.exe"})
        self.assertTrue(any(c["external"] for c in ps["network"]))

    def test_command_line_analysis_flags_without_declaring_malicious(self):
        c = self.w["command_analysis"]
        flags = {f["key"] for f in c["flags"]}
        self.assertTrue({"ps.encoded", "ps.bypass", "ps.iex", "ps.download"} <= flags)
        self.assertIn("DownloadString", c["decoded"])
        self.assertIn("http://cdn-update-check.example/stage2.ps1", c["urls"])
        self.assertNotIn("verdict", self.w)
        self.assertIn("NOT a verdict", self.w["priority"]["note"])

    def test_authentication_correlation(self):
        auth = self.w["authentication"]
        self.assertEqual([e["timestamp"][11:] for e in auth], ["00:18:32", "00:21:44", "00:21:51", "00:22:03", "00:22:11"])
        self.assertEqual([e["status"] for e in auth], ["SUCCESS", "FAILURE", "FAILURE", "FAILURE", "SUCCESS"])
        self.assertTrue(all("user" in e["matched_on"] for e in auth))

    def test_network_correlation(self):
        ext = [e for e in self.w["network"] if e["external"]]
        self.assertTrue(ext)
        self.assertEqual({(e["destination_ip"], e["port"]) for e in ext}, {("203.0.113.50", 443)})
        self.assertEqual(ext[0]["domain"], "cdn-update-check.example")

    def test_related_alert_correlation(self):
        rel = {r["alert_id"]: r for r in self.w["related_alerts"]}
        self.assertEqual(set(rel), {"ALT-1002", "ALT-1003", "ALT-1007"})
        self.assertIn("ip", rel["ALT-1007"]["matched_on"])
        self.assertEqual(rel["ALT-1007"]["host"], "WIN-PC-09")            # the same IP pivoted to another host

    def test_spec_correlation_rules_r1_to_r4_fire(self):
        self.assertTrue({"R1", "R2", "R3", "R4"} <= self.rules(self.w))
        self.assertTrue({"cmd.ps.encoded", "corr.ps_bypass_external", "corr.auth_anomaly", "corr.same_ip_alerts"} <= self.keys(self.w))

    def test_timeline_is_chronological_and_tells_the_story(self):
        tl = self.w["timeline"]
        stamps = [e["timestamp"] for e in tl]
        self.assertEqual(stamps, sorted(stamps))

        def at(title_part, kind=None):
            return next(e["timestamp"] for e in tl if title_part in e["title"] and (kind is None or e["type"] == kind))
        order = [at("Successful logon", "authentication"), at("Failed logon"), at("winword.exe started"), at("powershell.exe started"),
                 at("External connection"), at("Security alert generated")]
        self.assertEqual(order, sorted(order))
        key_events = [e for e in tl if e["key"]]
        self.assertEqual({e["type"] for e in key_events}, {"process", "alert_generated"})

    def test_priority_is_a_labelled_heuristic_not_a_verdict(self):
        p = self.w["priority"]
        self.assertGreaterEqual(p["score"], 75)
        self.assertEqual(p["label"], "VERY HIGH")
        self.assertTrue(p["breakdown"])

    def test_mitre_mapping_is_evidence_based(self):
        m = {x["id"]: x for x in self.w["mitre"]}
        self.assertIn("T1059.001", m)
        self.assertEqual((m["T1059.001"]["tactic"], m["T1059.001"]["name"]), ("Execution", "Command and Scripting Interpreter: PowerShell"))
        self.assertTrue(m["T1059.001"]["because"])
        self.assertIn("T1204.002", m)         # via the Office -> PowerShell parent anomaly
        self.assertTrue(all(x["url"].startswith("https://attack.mitre.org/techniques/") for x in m.values()))

    def test_evidence_graph_is_consistent(self):
        g = self.w["graph"]
        ids = {n["id"] for n in g["nodes"]}
        self.assertTrue({"alert:ALT-1001", "user:employee01", "host:WIN-PC-07", "ip:10.10.10.45", "ip:203.0.113.50"} <= ids)
        self.assertTrue(all(e["from"] in ids and e["to"] in ids for e in g["edges"]))
        self.assertTrue(any(n["type"] == "process" for n in g["nodes"]))


class OtherScenarioTests(EngineTestCase):
    def test_legitimate_deployment_script_scores_low_thanks_to_context(self):
        fp, attack = self.ws("ALT-1011"), self.ws("ALT-1001")
        self.assertTrue({"ctx.mgmt_parent", "ctx.managed_path", "ctx.internal_only", "ctx.it_account"} <= self.keys(fp))
        self.assertLess(fp["priority"]["score"], 35)
        self.assertLess(fp["priority"]["score"], attack["priority"]["score"] - 50)
        self.assertNotIn("R3", self.rules(fp))
        self.assertTrue(all(i["kind"] == "context" for i in fp["indicators"] if i["key"].startswith("ctx.") and i["rule"] and i["rule"].startswith("C")))

    def test_external_rdp_brute_force_followed_by_success(self):
        w = self.ws("ALT-1010")
        self.assertTrue({"auth.bruteforce.198.51.100.23", "auth.success_after_failures.198.51.100.23", "ti.malicious.198.51.100.23"} <= self.keys(w))
        self.assertIsNone(w["process_tree"])                               # authentication alert: no process
        self.assertEqual(next(i for i in w["indicators"] if i["key"].startswith("auth.bruteforce"))["severity"], "HIGH")
        self.assertIn("T1110", {m["id"] for m in w["mitre"]})

    def test_internal_failed_logons_then_success_is_only_medium(self):
        w = self.ws("ALT-1005")
        brute = next(i for i in w["indicators"] if i["key"].startswith("auth.bruteforce"))
        self.assertEqual(brute["severity"], "MEDIUM")
        self.assertIn("ctx.usual_host", self.keys(w))
        self.assertLess(w["priority"]["score"], self.ws("ALT-1010")["priority"]["score"])

    def test_lateral_movement_links_alerts_across_hosts(self):
        dump, ransom = self.ws("ALT-1007"), self.ws("ALT-1008")
        for w in (dump, ransom):
            self.assertTrue({"R4", "R13"} <= self.rules(w))
            self.assertIn("auth.lateral_logon", self.keys(w))
        self.assertIn("cmd.cred.dump", self.keys(dump))
        self.assertEqual(next(i for i in dump["indicators"] if i["key"] == "cmd.cred.dump")["severity"], "CRITICAL")
        self.assertIn("cmd.impact.shadow", self.keys(ransom))
        self.assertIn("T1003.001", {m["id"] for m in dump["mitre"]})
        self.assertIn("T1490", {m["id"] for m in ransom["mitre"]})

    def test_malware_alert_flags_unusual_parent_and_shared_destination(self):
        w = self.ws("ALT-1006")
        self.assertTrue({"av.detection", "proc.parent_anomaly", "corr.same_ip_alerts", "net.external_connection"} <= self.keys(w))
        self.assertIn("ALT-1013", {r["alert_id"] for r in w["related_alerts"]})      # same destination on another host

    def test_scheduled_task_persistence(self):
        w = self.ws("ALT-1009")
        self.assertTrue({"cmd.persist.schtask", "cmd.persist.userpath", "ctx.off_hours"} <= self.keys(w))
        self.assertIn("T1053.005", {m["id"] for m in w["mitre"]})

    def test_alert_without_any_telemetry_still_builds(self):
        db = self.db()
        db.run("INSERT INTO alerts (alert_id, title, severity, timestamp, status, created_at, updated_at, host, username, source_ip) "
               "VALUES ('ALT-5000', 'Unknown asset', 'LOW', '2026-10-03T10:00:00', 'NEW', '2026-10-03T10:00:00', '2026-10-03T10:00:00', 'GHOST-PC', 'nobody', '10.99.99.99')")
        db.commit()
        w = build_workspace(db, db.one("SELECT * FROM alerts WHERE alert_id = 'ALT-5000'"), get_settings(db), ThreatIntel(db))
        self.assertFalse(w["user"]["in_directory"])                  # known only through this alert
        self.assertFalse(w["host"]["in_directory"])
        self.assertEqual((w["authentication"], w["network"], w["related_alerts"]), ([], [], []))
        self.assertIsNone(w["process_tree"])

    def test_admin_settings_change_the_evidence_window(self):
        before = len(self.ws("ALT-1001")["authentication"])
        db = self.db()
        settings = dict(get_settings(db), window_before_min=5)
        self.assertLess(len(self.ws("ALT-1001", settings)["authentication"]), before)


class ThreatIntelFallbackTests(EngineTestCase):
    def test_provider_failure_never_breaks_the_investigation(self):
        db = self.db()
        db.run("UPDATE ti_sources SET enabled = 1 WHERE type = 'abuseipdb'")
        db.commit()
        os.environ["ABUSEIPDB_API_KEY"] = "test-key-not-real"
        try:
            def boom(ip, key, timeout):
                raise OSError("network unreachable")
            res = ThreatIntel(db, remote_lookup=boom).lookup("203.0.113.99")
            self.assertEqual((res["reputation"], res["available"]), ("unknown", False))
            self.assertNotIn("test-key", str(res))                         # key never leaks
            w = self.ws("ALT-1001", ti=ThreatIntel(db, remote_lookup=boom))
            self.assertEqual(w["priority"]["label"], "VERY HIGH")           # local evidence still drives the outcome
        finally:
            os.environ.pop("ABUSEIPDB_API_KEY", None)

    def test_remote_result_is_cached_locally(self):
        db = self.db()
        db.run("UPDATE ti_sources SET enabled = 1 WHERE type = 'abuseipdb'")
        db.commit()
        os.environ["ABUSEIPDB_API_KEY"] = "test-key-not-real"
        calls = []
        try:
            def fake(ip, key, timeout):
                calls.append(ip)
                return {"reputation": "suspicious", "confidence": 55, "country": "ZZ", "asn": None, "isp": "x", "abuse_reports": 4,
                        "malware_reports": 0, "last_reported": None, "labels": ["test"]}
            ti = ThreatIntel(db, remote_lookup=fake)
            self.assertEqual(ti.lookup("203.0.113.77")["reputation"], "suspicious")
            self.assertEqual(ThreatIntel(db, remote_lookup=fake).lookup("203.0.113.77")["source"], "AbuseIPDB (optional)")
            self.assertEqual(calls, ["203.0.113.77"])                      # second lookup served from the local cache
        finally:
            os.environ.pop("ABUSEIPDB_API_KEY", None)

    def test_private_addresses_are_never_sent_to_external_providers(self):
        res = ThreatIntel(self.db(), remote_lookup=lambda *a, **k: 1 / 0).lookup("10.10.10.45")
        self.assertEqual((res["reputation"], res["scope"]), ("internal", "internal"))
