"""Entity investigation profiles (spec sections 9-11): user, host and IP."""
from datetime import timedelta

from ..utils import classify_ip, iso, json_loads, parse_ts

ALERT_COLS = ("alert_id, title, severity, status, timestamp, host, username, source_ip, destination_ip, "
              "detection_rule")


def _upto(ref, sql_col="timestamp"):
    return (f" AND {sql_col} <= ?", [iso(ref + timedelta(minutes=15))]) if ref else ("", [])


def user_profile(db, username, settings, ref=None):
    if not username:
        return None
    ref = parse_ts(ref) if ref else None
    rec = db.one("SELECT * FROM users WHERE username = ?", (username,))
    n_events = db.val("SELECT COUNT(*) FROM authentication_events WHERE username = ?", (username,), 0)
    n_alerts = db.val("SELECT COUNT(*) FROM alerts WHERE username = ?", (username,), 0)
    if not rec and not n_events and not n_alerts:
        return None
    clause, extra = _upto(ref)
    recent_auth = db.all("SELECT * FROM authentication_events WHERE username = ?" + clause +
                         " ORDER BY timestamp DESC LIMIT 10", [username] + extra)
    fail_sql = "SELECT COUNT(*) FROM authentication_events WHERE username = ? AND status = 'FAILURE'"
    fail_args = [username]
    if ref:
        fail_sql += " AND timestamp BETWEEN ? AND ?"
        fail_args += [iso(ref - timedelta(hours=24)), iso(ref + timedelta(minutes=15))]
    failed = db.val(fail_sql, fail_args, 0)
    last = db.val("SELECT MAX(timestamp) FROM authentication_events WHERE username = ? AND status = 'SUCCESS'" + clause,
                  [username] + extra) or (rec or {}).get("last_login")
    alerts = db.all(f"SELECT {ALERT_COLS} FROM alerts WHERE username = ? ORDER BY timestamp DESC LIMIT 10", (username,))
    hosts = [r["host"] for r in db.all(
        "SELECT DISTINCT host FROM authentication_events WHERE username = ? AND status = 'SUCCESS' AND host IS NOT NULL "
        "UNION SELECT DISTINCT host FROM processes WHERE user = ?", (username, username))]
    risks = []
    if failed >= settings["failed_logon_threshold"]:
        risks.append({"title": f"{failed} failed logons in the period", "severity": "MEDIUM"})
    if n_alerts >= 2:
        risks.append({"title": f"{n_alerts} alerts involve this account", "severity": "MEDIUM" if n_alerts < 4 else "HIGH"})
    if len(hosts) >= 3:
        risks.append({"title": f"Active on {len(hosts)} hosts", "severity": "LOW"})
    if rec and rec["status"] != "active":
        risks.append({"title": f"Account status: {rec['status']}", "severity": "MEDIUM"})
    return {"username": username, "full_name": (rec or {}).get("full_name"), "department": (rec or {}).get("department"),
            "email": (rec or {}).get("email"), "title": (rec or {}).get("title"),
            "account_status": (rec or {}).get("status", "unknown"), "in_directory": bool(rec), "last_login": last,
            "failed_login_count": failed, "recent_auth": recent_auth, "recent_alerts": alerts, "hosts_used": hosts,
            "risk_indicators": risks}


def host_profile(db, hostname, settings, ref=None):
    if not hostname:
        return None
    ref = parse_ts(ref) if ref else None
    rec = db.one("SELECT * FROM hosts WHERE hostname = ?", (hostname,))
    n = db.val("SELECT COUNT(*) FROM processes WHERE host = ?", (hostname,), 0) + \
        db.val("SELECT COUNT(*) FROM alerts WHERE host = ?", (hostname,), 0)
    if not rec and not n:
        return None
    clause, extra = _upto(ref)
    procs = db.all("SELECT * FROM processes WHERE host = ?" + clause +
                   (" AND (end_time IS NULL OR end_time > ?)" if ref else " AND end_time IS NULL") +
                   " ORDER BY timestamp DESC LIMIT 25", [hostname] + extra + ([iso(ref)] if ref else []))
    net = db.all("SELECT * FROM network_events WHERE host = ?" + clause + " ORDER BY timestamp DESC LIMIT 10",
                 [hostname] + extra)
    for e in net:
        e["external"] = classify_ip(e["destination_ip"])["external"]
    auth = db.all("SELECT * FROM authentication_events WHERE host = ?" + clause + " ORDER BY timestamp DESC LIMIT 8",
                  [hostname] + extra)
    alerts = db.all(f"SELECT {ALERT_COLS} FROM alerts WHERE host = ? ORDER BY timestamp DESC LIMIT 10", (hostname,))
    events = ([{"timestamp": a["timestamp"], "type": "authentication",
                "text": f"{a['status'].title()} logon: {a['username']} ({a['auth_type']})"} for a in auth] +
              [{"timestamp": p["timestamp"], "type": "process", "text": f"{p['process_name']} started (PID {p['pid']})"}
               for p in procs[:8]] +
              [{"timestamp": e["timestamp"], "type": "network",
                "text": f"{e['process'] or 'process'} -> {e['destination_ip']}:{e['port']}"} for e in net[:6]])
    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return {"hostname": hostname, "ip_address": (rec or {}).get("ip_address"),
            "operating_system": (rec or {}).get("operating_system"), "role": (rec or {}).get("role"),
            "status": (rec or {}).get("status", "unknown"), "last_seen": (rec or {}).get("last_seen"),
            "logged_in_user": (rec or {}).get("logged_in_user"), "in_directory": bool(rec),
            "security_status": json_loads((rec or {}).get("security_status"), {}), "processes": procs,
            "recent_events": events[:12], "recent_alerts": alerts, "network_connections": net,
            "suspicious_activity": list(dict.fromkeys(a["title"] for a in alerts))[:6]}


def ip_profile(db, ip, ti, ref=None):
    cls = classify_ip(ip)
    if not cls["valid"]:
        return None
    ref = parse_ts(ref) if ref else None
    alerts = db.all(f"SELECT {ALERT_COLS} FROM alerts WHERE source_ip = ? OR destination_ip = ? "
                    "ORDER BY timestamp DESC LIMIT 15", (ip, ip))
    auth = db.one("SELECT COUNT(*) AS total, SUM(status = 'FAILURE') AS failures, COUNT(DISTINCT username) AS users "
                  "FROM authentication_events WHERE source_ip = ?", (ip,))
    net = db.one("SELECT COUNT(*) AS total, COUNT(DISTINCT host) AS hosts FROM network_events "
                 "WHERE source_ip = ? OR destination_ip = ?", (ip, ip))
    owner = db.all("SELECT hostname FROM hosts WHERE ip_address = ?", (ip,))
    intel = ti.lookup(ip)
    tags = list(cls["tags"])
    if intel["reputation"] == "malicious":
        tags.append("Known malicious")
    elif intel["reputation"] in ("unknown",) and cls["external"]:
        tags.append("Unknown reputation")
    return {"ip": ip, "version": cls["version"], "scope": cls["scope"], "internal": cls["internal"],
            "external": cls["external"], "tags": tags, "threat_intel": intel, "alerts": alerts,
            "auth_summary": {"total": auth["total"] or 0, "failures": auth["failures"] or 0, "users": auth["users"] or 0},
            "network_summary": {"total": net["total"] or 0, "hosts": net["hosts"] or 0},
            "assigned_hosts": [o["hostname"] for o in owner]}
