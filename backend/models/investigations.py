"""Investigation (case) queries."""
from ..utils import json_loads, like_escape, now_utc
from .alerts import _date, csv_values, page_args
from .constants import SEVERITIES, STATUSES, VERDICTS
from ..errors import bad_request

SELECT = ("SELECT i.*, a.title AS alert_title, a.host AS host, a.username AS alert_user, a.source_ip AS source_ip, "
          "a.destination_ip AS destination_ip, a.timestamp AS alert_time, a.description AS alert_description, "
          "an.full_name AS analyst_name, an.username AS analyst_username "
          "FROM investigations i JOIN alerts a ON a.alert_id = i.alert_id JOIN analysts an ON an.id = i.analyst_id")
SORTS = {"updated_at": "i.updated_at", "created_at": "i.created_at", "case_id": "i.case_id", "status": "i.status",
         "severity": "CASE i.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END"}


def decode(row):
    if row:
        row["recommended_actions"] = json_loads(row.get("recommended_actions"), [])
    return row


def get_case(db, case_id):
    return decode(db.one(SELECT + " WHERE i.case_id = ?", (case_id,)))


def latest_for_alert(db, alert_id):
    return decode(db.one(SELECT + " WHERE i.alert_id = ? ORDER BY i.id DESC LIMIT 1", (alert_id,)))


def next_case_id(db):
    year = now_utc().year
    prefix = f"INV-{year}-"
    n = db.val("SELECT MAX(CAST(SUBSTR(case_id, 10) AS INTEGER)) FROM investigations WHERE case_id LIKE ?", (prefix + "%",), 0)
    return f"{prefix}{int(n) + 1:06d}"


def list_cases(db, args, me=None):
    where, params = [], []
    q = (args.get("q") or "").strip()
    if q:
        like = "%" + like_escape(q[:100]) + "%"
        cols = ["i.case_id", "i.alert_id", "a.title", "a.host", "a.username", "a.source_ip", "i.findings"]
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
        params += [like] * len(cols)
    for key, allowed, col in (("status", STATUSES, "i.status"), ("severity", SEVERITIES, "i.severity"),
                              ("verdict", VERDICTS, "i.verdict")):
        if args.get(key):
            vals = csv_values(args[key], allowed, key)
            where.append(f"{col} IN ({','.join('?' * len(vals))})")
            params += vals
    if args.get("analyst"):
        where.append("an.username = ?")
        params.append(args["analyst"].strip()[:40])
    if args.get("mine") in ("1", "true") and me:
        where.append("i.analyst_id = ?")
        params.append(me["id"])
    if args.get("open") in ("1", "true"):
        where.append("i.status NOT IN ('RESOLVED', 'CLOSED')")
    for key, col, end in (("date_from", "i.created_at >= ?", False), ("date_to", "i.created_at <= ?", True)):
        if args.get(key):
            where.append(col)
            params.append(_date(args[key], key, end))
    sort = SORTS.get(args.get("sort") or "updated_at")
    if sort is None:
        raise bad_request("Unknown sort field", {"sort": "Allowed: " + ", ".join(SORTS)})
    direction = "ASC" if (args.get("order") or "desc").lower() == "asc" else "DESC"
    page, per = page_args(args)
    wsql = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.val("SELECT COUNT(*) FROM investigations i JOIN alerts a ON a.alert_id = i.alert_id "
                   "JOIN analysts an ON an.id = i.analyst_id" + wsql, params, 0)
    items = [decode(r) for r in db.all(f"{SELECT}{wsql} ORDER BY {sort} {direction}, i.id DESC LIMIT ? OFFSET ?",
                                       params + [per, (page - 1) * per])]
    return {"items": items, "total": total, "page": page, "per_page": per, "pages": max(1, -(-total // per))}
