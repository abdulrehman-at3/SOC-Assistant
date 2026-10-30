"""Alert queries. Filters are whitelisted and every value is a bound parameter (no SQL injection)."""
from ..errors import bad_request
from ..utils import like_escape, parse_ts
from .constants import SEVERITIES, STATUSES, VERDICTS

SORTS = {
    "timestamp": "a.timestamp",
    "severity": "CASE a.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END",
    "status": "a.status", "host": "a.host", "username": "a.username", "title": "a.title", "alert_id": "a.alert_id",
}
SEARCH_COLS = ["a.alert_id", "a.title", "a.description", "a.host", "a.username", "a.source_ip", "a.destination_ip",
               "a.process", "a.command_line", "a.detection_rule", "a.category", "a.log_source"]
BASE = ("SELECT a.*, i.case_id AS case_id, i.verdict AS verdict, i.status AS case_status, "
        "COALESCE(c.full_name, aa.full_name) AS analyst_name, COALESCE(c.username, aa.username) AS analyst_username "
        "FROM alerts a "
        "LEFT JOIN investigations i ON i.id = (SELECT MAX(id) FROM investigations WHERE alert_id = a.alert_id) "
        "LEFT JOIN analysts aa ON aa.id = a.assigned_analyst_id LEFT JOIN analysts c ON c.id = i.analyst_id")


def csv_values(value, allowed=None, name="value"):
    items = [v.strip().upper() for v in str(value).split(",") if v.strip()]
    if allowed:
        bad = [i for i in items if i not in allowed]
        if bad:
            raise bad_request(f"Invalid {name}", {name: "Allowed: " + ", ".join(allowed)})
    return items


def _date(value, name, end=False):
    try:
        text = str(value).strip()
        dt = parse_ts(text)
    except ValueError:
        raise bad_request("Invalid date", {name: "Use YYYY-MM-DD or ISO-8601"})
    if end and len(text) <= 10:
        return dt.strftime("%Y-%m-%dT23:59:59")
    return dt.isoformat(timespec="seconds")


def page_args(args, default=25, maximum=100):
    try:
        page = max(1, int(args.get("page", 1)))
        per = min(maximum, max(1, int(args.get("per_page", default))))
    except (TypeError, ValueError):
        raise bad_request("page and per_page must be integers")
    return page, per


def list_alerts(db, args):
    where, params = [], []
    q = (args.get("q") or "").strip()
    if q:
        like = "%" + like_escape(q[:100]) + "%"
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in SEARCH_COLS) + ")")
        params += [like] * len(SEARCH_COLS)
    for key, allowed, col in (("severity", SEVERITIES, "a.severity"), ("status", STATUSES, "a.status")):
        if args.get(key):
            vals = csv_values(args[key], allowed, key)
            where.append(f"{col} IN ({','.join('?' * len(vals))})")
            params += vals
    for key, col in (("host", "a.host"), ("user", "a.username"), ("alert_type", "a.detection_rule"), ("category", "a.category"),
                     ("log_source", "a.log_source")):
        if args.get(key):
            where.append(f"{col} = ?")
            params.append(args[key].strip()[:120])
    if args.get("ip"):
        where.append("(a.source_ip = ? OR a.destination_ip = ?)")
        params += [args["ip"].strip()[:64]] * 2
    if args.get("analyst"):
        where.append("(aa.username = ? OR c.username = ?)")
        params += [args["analyst"].strip()[:40]] * 2
    if args.get("unassigned") in ("1", "true"):
        where.append("a.assigned_analyst_id IS NULL AND i.id IS NULL")
    if args.get("verdict"):
        vals = csv_values(args["verdict"], VERDICTS, "verdict")
        where.append(f"i.verdict IN ({','.join('?' * len(vals))})")
        params += vals
    if args.get("date_from"):
        where.append("a.timestamp >= ?")
        params.append(_date(args["date_from"], "date_from"))
    if args.get("date_to"):
        where.append("a.timestamp <= ?")
        params.append(_date(args["date_to"], "date_to", end=True))
    sort = SORTS.get(args.get("sort") or "timestamp")
    if sort is None:
        raise bad_request("Unknown sort field", {"sort": "Allowed: " + ", ".join(SORTS)})
    direction = "ASC" if (args.get("order") or "desc").lower() == "asc" else "DESC"
    page, per = page_args(args)
    wsql = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.val("SELECT COUNT(*) FROM alerts a LEFT JOIN investigations i ON i.id = "
                   "(SELECT MAX(id) FROM investigations WHERE alert_id = a.alert_id) "
                   "LEFT JOIN analysts aa ON aa.id = a.assigned_analyst_id LEFT JOIN analysts c ON c.id = i.analyst_id" + wsql,
                   params, 0)
    items = db.all(f"{BASE}{wsql} ORDER BY {sort} {direction}, a.id DESC LIMIT ? OFFSET ?", params + [per, (page - 1) * per])
    return {"items": items, "total": total, "page": page, "per_page": per, "pages": max(1, -(-total // per))}


def get_alert(db, alert_id):
    return db.one(BASE + " WHERE a.alert_id = ?", (alert_id,))


def facets(db):
    col = lambda sql: [r["v"] for r in db.all(sql)]  # noqa: E731 (static SQL only)
    return {
        "detection_rules": col("SELECT DISTINCT detection_rule AS v FROM alerts WHERE detection_rule IS NOT NULL ORDER BY 1"),
        "hosts": col("SELECT DISTINCT host AS v FROM alerts WHERE host IS NOT NULL ORDER BY 1"),
        "users": col("SELECT DISTINCT username AS v FROM alerts WHERE username IS NOT NULL ORDER BY 1"),
        "categories": col("SELECT DISTINCT category AS v FROM alerts WHERE category IS NOT NULL ORDER BY 1"),
        "log_sources": col("SELECT DISTINCT log_source AS v FROM alerts WHERE log_source IS NOT NULL ORDER BY 1"),
        "analysts": db.all("SELECT username, full_name FROM analysts WHERE active = 1 ORDER BY full_name"),
    }
