"""Dashboard and admin statistics (spec section 5). All queries are static SQL."""
from datetime import datetime, timedelta

from ..models.constants import DONE_STATUSES, SEVERITIES, VERDICTS
from ..utils import iso, now_utc

OPEN_SQL = "status NOT IN ('RESOLVED', 'CLOSED')"
AVG_MIN = "AVG((julianday({p}closed_at) - julianday({p}created_at)) * 1440.0)"


def _rows(db, sql, params=()):
    return [{"label": r["label"], "count": r["count"]} for r in db.all(sql, params)]


def dashboard(db):
    since = iso(now_utc() - timedelta(hours=24))
    sev = {s: 0 for s in SEVERITIES}
    sev.update({r["severity"]: r["c"] for r in db.all("SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity")})
    verdicts = {v: 0 for v in VERDICTS}
    verdicts.update({r["verdict"]: r["c"] for r in db.all(
        "SELECT verdict, COUNT(*) AS c FROM investigations WHERE verdict IS NOT NULL GROUP BY verdict")})
    last = db.val("SELECT MAX(substr(timestamp, 1, 10)) FROM alerts")
    trend = []
    if last:
        end = datetime.strptime(last, "%Y-%m-%d")
        per_day = {r["d"]: r["c"] for r in db.all("SELECT substr(timestamp, 1, 10) AS d, COUNT(*) AS c FROM alerts GROUP BY d")}
        for i in range(6, -1, -1):
            d = (end - timedelta(days=i)).strftime("%Y-%m-%d")
            trend.append({"date": d, "count": per_day.get(d, 0)})
    avg = db.val(f"SELECT {AVG_MIN.format(p='')} FROM investigations WHERE closed_at IS NOT NULL")
    return {
        "cards": {
            "open_alerts": db.val(f"SELECT COUNT(*) FROM alerts WHERE {OPEN_SQL}", (), 0),
            "critical_alerts": db.val(f"SELECT COUNT(*) FROM alerts WHERE severity = 'CRITICAL' AND {OPEN_SQL}", (), 0),
            "investigating": db.val("SELECT COUNT(*) FROM alerts WHERE status = 'INVESTIGATING'", (), 0),
            "closed_24h": db.val("SELECT COUNT(*) FROM investigations WHERE status IN ('RESOLVED', 'CLOSED') AND closed_at >= ?",
                                 (since,), 0),
        },
        "alerts_by_severity": sev,
        "alerts_by_category": _rows(db, "SELECT COALESCE(category, 'Other') AS label, COUNT(*) AS count FROM alerts "
                                        "GROUP BY label ORDER BY count DESC LIMIT 8"),
        "alerts_by_source": _rows(db, "SELECT COALESCE(log_source, 'Unknown') AS label, COUNT(*) AS count FROM alerts "
                                      "GROUP BY label ORDER BY count DESC LIMIT 8"),
        "top_hosts": _rows(db, "SELECT host AS label, COUNT(*) AS count FROM alerts WHERE host IS NOT NULL "
                               "GROUP BY host ORDER BY count DESC, host LIMIT 6"),
        "verdicts": verdicts,
        "avg_investigation_minutes": round(avg, 1) if avg is not None else None,
        "investigations": {
            "open": db.val("SELECT COUNT(*) FROM investigations WHERE status NOT IN ('RESOLVED', 'CLOSED')", (), 0),
            "closed": db.val("SELECT COUNT(*) FROM investigations WHERE status IN ('RESOLVED', 'CLOSED')", (), 0),
        },
        "trend": trend,
        "recent_alerts": db.all("SELECT alert_id, title, severity, host, username, source_ip, status, timestamp FROM alerts "
                                "ORDER BY timestamp DESC LIMIT 8"),
    }


def admin_stats(db):
    by_analyst = db.all(
        f"SELECT an.username, an.full_name, an.role, "
        f"SUM(CASE WHEN i.status NOT IN ('RESOLVED', 'CLOSED') THEN 1 ELSE 0 END) AS open_cases, "
        f"SUM(CASE WHEN i.status IN ('RESOLVED', 'CLOSED') THEN 1 ELSE 0 END) AS closed_cases, "
        f"COUNT(i.id) AS total_cases, {AVG_MIN.format(p='i.')} AS avg_minutes "
        f"FROM analysts an LEFT JOIN investigations i ON i.analyst_id = an.id WHERE an.active = 1 "
        f"GROUP BY an.id ORDER BY total_cases DESC, an.username")
    for r in by_analyst:
        r["open_cases"], r["closed_cases"] = r["open_cases"] or 0, r["closed_cases"] or 0
        r["avg_minutes"] = round(r["avg_minutes"], 1) if r["avg_minutes"] is not None else None
    status_counts = {r["status"]: r["c"] for r in db.all("SELECT status, COUNT(*) AS c FROM investigations GROUP BY status")}
    d = dashboard(db)
    return {
        "by_analyst": by_analyst,
        "case_status": status_counts,
        "verdicts": d["verdicts"],
        "avg_investigation_minutes": d["avg_investigation_minutes"],
        "alerts_total": db.val("SELECT COUNT(*) FROM alerts", (), 0),
        "alerts_unassigned": db.val(f"SELECT COUNT(*) FROM alerts WHERE assigned_analyst_id IS NULL AND {OPEN_SQL}", (), 0),
        "audit_events": db.val("SELECT COUNT(*) FROM audit_log", (), 0),
        "done_statuses": DONE_STATUSES,
    }
