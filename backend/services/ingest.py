"""Dataset loader / demo seeder. Loads data/*.json into SQLite (spec section 31)."""
import json
from datetime import timedelta
from pathlib import Path

from ..authentication.passwords import DEFAULT_METHOD, hash_password, validate_password
from ..database import drop_all, init_schema
from ..utils import iso, now_iso, now_utc

DEMO_ADMIN_DEFAULT = "Guardian#Soc2026"
DEMO_ANALYST_DEFAULT = "Watchtower#Soc2026"
DEMO_ACCOUNTS = [
    ("admin", "SOC Administrator", "admin@soc.example", "admin"),
    ("analyst1", "Ayesha Malik", "ayesha.malik@soc.example", "analyst"),
    ("analyst2", "Hamza Ali", "hamza.ali@soc.example", "analyst"),
]
DEFAULT_SEVERITY_RULES = [
    ("Credential dumping tooling", "command_line", "regex", r"(?i)mimikatz|sekurlsa|lsass\.dmp|procdump.*lsass", "CRITICAL"),
    ("Shadow copy deletion", "command_line", "regex", r"(?i)vssadmin.*delete\s+shadows|wmic\s+shadowcopy\s+delete", "CRITICAL"),
    ("Encoded PowerShell", "command_line", "regex", r"(?i)\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", "HIGH"),
    ("Malware detections", "category", "equals", "Malware", "CRITICAL"),
    ("Scheduled task in user path", "command_line", "regex", r"(?i)schtasks.*/create.*\\appdata\\", "MEDIUM"),
]
DEFAULT_TI_SOURCES = [
    ("Local threat-intel dataset", "local", 1, None, 3),
    ("AbuseIPDB (optional)", "abuseipdb", 0, "ABUSEIPDB_API_KEY", 3),
]
COLS = {
    "processes": ["host", "process_name", "pid", "parent_process", "parent_pid", "command_line", "user", "timestamp", "end_time"],
    "authentication_events": ["event_id", "username", "source_ip", "host", "auth_type", "event_type", "status", "failure_reason", "timestamp"],
    "network_events": ["host", "source_ip", "destination_ip", "port", "protocol", "domain", "process", "pid", "username", "status", "bytes_out", "timestamp"],
}
ALERT_COLS = ["alert_id", "title", "description", "severity", "detection_rule", "category", "timestamp", "source_ip",
              "destination_ip", "host", "username", "process", "command_line", "event_id", "log_source", "mitre_technique",
              "status", "assigned_analyst_id", "created_at", "updated_at"]


def insert_alert(db, alert):
    db.run(f"INSERT INTO alerts ({', '.join(ALERT_COLS)}) VALUES ({', '.join('?' * len(ALERT_COLS))})",
           [alert.get(c) for c in ALERT_COLS])


def _insert_rows(db, table, rows):
    cols = COLS[table]
    db.many(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join(':' + c for c in cols)})",
            [{c: r.get(c) for c in cols} for r in rows])


def seed_database(db, data_dir, reset=False, admin_password=None, analyst_password=None, hash_method=DEFAULT_METHOD):
    from .alert_parser import normalize_alert  # local import avoids a cycle at module load
    if reset:
        drop_all(db)
    init_schema(db)
    if db.val("SELECT COUNT(*) FROM alerts", (), 0) or db.val("SELECT COUNT(*) FROM analysts", (), 0):
        raise RuntimeError("Database already contains data - use reset=True / --reset to rebuild it")
    data = Path(data_dir)

    def load(name):
        return json.loads((data / name).read_text(encoding="utf-8"))

    admin_password = admin_password or DEMO_ADMIN_DEFAULT
    analyst_password = analyst_password or DEMO_ANALYST_DEFAULT
    validate_password(admin_password, "admin")
    validate_password(analyst_password)
    now = now_iso()
    analyst_ids = {}
    for username, full_name, email, role in DEMO_ACCOUNTS:
        cur = db.run("INSERT INTO analysts (username, full_name, email, password_hash, role, active, created_at) "
                     "VALUES (?, ?, ?, ?, ?, 1, ?)",
                     (username, full_name, email, hash_password(admin_password if role == "admin" else analyst_password,
                                                                hash_method), role, now))
        analyst_ids[username] = cur.lastrowid

    for u in load("users.json"):
        db.run("INSERT INTO users (username, full_name, department, email, title, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
               (u["username"], u["full_name"], u["department"], u["email"], u["title"], u["status"], now))
    for h in load("hosts.json"):
        db.run("INSERT INTO hosts (hostname, ip_address, operating_system, role, status, last_seen, logged_in_user, security_status) "
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
               (h["hostname"], h["ip_address"], h["operating_system"], h["role"], h["status"], h["last_seen"],
                h["logged_in_user"], json.dumps(h["security_status"])))
    for t in load("threat_intelligence.json"):
        db.run("INSERT INTO threat_intelligence (indicator, indicator_type, reputation, confidence, country, asn, isp, "
               "abuse_reports, malware_reports, last_reported, labels, source, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
               (t["indicator"], t["indicator_type"], t["reputation"], t["confidence"], t["country"], t["asn"], t["isp"],
                t["abuse_reports"], t["malware_reports"], t["last_reported"], json.dumps(t["labels"]), t["source"], now))
    for name, typ, enabled, env_name, timeout in DEFAULT_TI_SOURCES:
        db.run("INSERT INTO ti_sources (name, type, enabled, api_key_env, timeout_sec, created_at) VALUES (?, ?, ?, ?, ?, ?)",
               (name, typ, enabled, env_name, timeout, now))
    for name, field, op, value, sev in DEFAULT_SEVERITY_RULES:
        db.run("INSERT INTO severity_rules (name, field, operator, value, severity, enabled, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
               (name, field, op, value, sev, now))

    for raw in load("alerts.json"):
        analyst = raw.pop("assigned_analyst", None)
        alert, _ = normalize_alert(raw, db=None, apply_rules=False)
        alert["assigned_analyst_id"] = analyst_ids.get(analyst)
        insert_alert(db, alert)
    _insert_rows(db, "processes", load("processes.json"))
    _insert_rows(db, "authentication_events", load("authentication.json"))
    _insert_rows(db, "network_events", load("network_events.json"))
    db.run("UPDATE users SET last_login = (SELECT MAX(timestamp) FROM authentication_events a "
           "WHERE a.username = users.username AND a.status = 'SUCCESS')")
    _seed_investigations(db, load("investigations.json"), analyst_ids)
    db.commit()
    return {t: db.val(f"SELECT COUNT(*) FROM {t}", (), 0) for t in
            ("analysts", "users", "hosts", "alerts", "processes", "authentication_events", "network_events",
             "threat_intelligence", "investigations", "evidence", "notes")}


def _seed_investigations(db, cases, analyst_ids):
    """Seeded cases are timestamped relative to first run so dashboard 'closed today' is not empty."""
    now = now_utc()
    for c in cases:
        alert = db.one("SELECT severity FROM alerts WHERE alert_id = ?", (c["alert_id"],))
        if not alert:
            continue
        created = iso(now - timedelta(minutes=c["created_minutes_ago"]))
        closed = iso(now - timedelta(minutes=c["closed_minutes_ago"])) if c.get("closed_minutes_ago") else None
        updated = closed or iso(now - timedelta(minutes=20))
        aid = analyst_ids[c["analyst"]]
        cur = db.run(
            "INSERT INTO investigations (case_id, alert_id, analyst_id, status, severity, verdict, verdict_by, verdict_at, "
            "findings, recommended_actions, action_notes, created_at, updated_at, closed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (c["case_id"], c["alert_id"], aid, c["status"], alert["severity"], c["verdict"], aid, updated, c["findings"],
             json.dumps(c["recommended_actions"]), c["action_notes"], created, updated, closed if c["status"] in ("RESOLVED", "CLOSED") else None))
        inv_id = cur.lastrowid
        for etype, desc, sev in c["evidence"]:
            db.run("INSERT INTO evidence (investigation_id, evidence_type, description, source, timestamp, severity, indicator_key, added_by, created_at) "
                   "VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)", (inv_id, etype, desc, "Analyst", created, sev, aid, created))
        for author, text, minutes_ago in c["notes"]:
            ts = iso(now - timedelta(minutes=minutes_ago))
            db.run("INSERT INTO notes (investigation_id, analyst_id, note, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                   (inv_id, analyst_ids[author], text, ts, ts))
        db.run("UPDATE alerts SET status = ?, assigned_analyst_id = ?, updated_at = ? WHERE alert_id = ?",
               (c["status"], aid, updated, c["alert_id"]))
        for action, when in (("investigation.create", created), ("investigation.verdict", updated)):
            db.run("INSERT INTO audit_log (ts, actor, actor_role, action, target_type, target_id, details, ip_address) "
                   "VALUES (?, ?, 'analyst', ?, 'investigation', ?, ?, NULL)",
                   (when, c["analyst"], action, c["case_id"], json.dumps({"seed": True, "verdict": c["verdict"]})))
