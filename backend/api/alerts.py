"""/api/alerts - alert management (spec sections 6, 7, 29)."""
from flask import Blueprint, jsonify, request

from ..authentication.security import current_user, login_required, role_required
from ..database import get_db
from ..errors import bad_request, conflict, forbidden, not_found
from ..models import alerts as alerts_model
from ..models import investigations as inv_model
from ..services.alert_parser import next_alert_id, normalize_alert
from ..services.ingest import insert_alert
from ..utils import now_iso
from .common import ALERT_ID_RE, audit, check_path, json_body

bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")
EDITABLE = ("title", "description", "severity", "detection_rule", "category", "mitre_technique")


def _prepare(db, raw, taken):
    alert, warnings = normalize_alert(raw, db)
    if alert.get("alert_id"):
        if not ALERT_ID_RE.match(alert["alert_id"]):
            raise bad_request("Alert validation failed", {"alert_id": "Letters, digits, '-' and '_' only (max 40)"})
        if alert["alert_id"] in taken or db.one("SELECT 1 FROM alerts WHERE alert_id = ?", (alert["alert_id"],)):
            raise conflict(f"Alert {alert['alert_id']} already exists")
    else:
        alert["alert_id"] = next_alert_id(db)
        while alert["alert_id"] in taken:
            alert["alert_id"] = "ALT-%d" % (int(alert["alert_id"][4:]) + 1)
    alert["status"], alert["assigned_analyst_id"] = "NEW", None      # ingestion always starts at NEW
    taken.add(alert["alert_id"])
    return alert, warnings


@bp.get("")
@login_required
def list_alerts():
    return jsonify(alerts_model.list_alerts(get_db(), request.args))


@bp.get("/facets")
@login_required
def facets():
    return jsonify(alerts_model.facets(get_db()))


@bp.get("/<alert_id>")
@login_required
def get_alert(alert_id):
    db = get_db()
    alert = alerts_model.get_alert(db, check_path(alert_id, ALERT_ID_RE, "Alert"))
    if not alert:
        raise not_found("Alert")
    return jsonify({"alert": alert, "investigation": inv_model.latest_for_alert(db, alert_id)})


@bp.post("")
@role_required("admin")
def create_alert():
    db = get_db()
    alert, warnings = _prepare(db, json_body(), set())
    insert_alert(db, alert)
    db.commit()
    audit("alert.create", "alert", alert["alert_id"], {"severity": alert["severity"], "title": alert["title"]})
    return jsonify({"alert": alerts_model.get_alert(db, alert["alert_id"]), "warnings": warnings}), 201


@bp.post("/bulk")
@role_required("admin")
def bulk_import():
    db, data = get_db(), json_body()
    items = data.get("alerts")
    if not isinstance(items, list) or not items or len(items) > 500:
        raise bad_request("Provide 'alerts': a list of 1-500 alert objects")
    taken, prepared, errors = set(), [], {}
    for idx, raw in enumerate(items):
        try:
            prepared.append(_prepare(db, raw, taken)[0])
        except Exception as exc:                       # collect every problem, import nothing if any fail
            msg = getattr(exc, "message", None) or "Invalid alert"
            errors[f"alerts[{idx}]"] = msg + (": " + ", ".join(f"{k} - {v}" for k, v in exc.fields.items()) if getattr(exc, "fields", None) else "")
    if errors:
        raise bad_request("No alerts were imported - fix the errors and retry", dict(list(errors.items())[:20]))
    for a in prepared:
        insert_alert(db, a)
    db.commit()
    audit("alert.import", "alert", None, {"count": len(prepared)})
    return jsonify({"imported": len(prepared), "alert_ids": [a["alert_id"] for a in prepared]}), 201


@bp.put("/<alert_id>")
@login_required
def update_alert(alert_id):
    db, user, data = get_db(), current_user(), json_body()
    alert = alerts_model.get_alert(db, check_path(alert_id, ALERT_ID_RE, "Alert"))
    if not alert:
        raise not_found("Alert")
    sets, params, changed = [], [], []
    if any(k in data for k in EDITABLE):
        if user["role"] != "admin":
            raise forbidden("Only an admin can edit alert details")
        merged, _ = normalize_alert({**alert, **{k: data[k] for k in EDITABLE if k in data}, "status": alert["status"]},
                                    db, apply_rules=False)
        for k in EDITABLE:
            if k in data:
                sets.append(f"{k} = ?")
                params.append(merged[k])
                changed.append(k)
    case = inv_model.latest_for_alert(db, alert_id)
    if "status" in data:
        if case:
            raise conflict(f"Status is managed by the investigation workflow (case {case['case_id']})")
        if data["status"] not in ("NEW", "ASSIGNED"):
            raise conflict("Without an investigation an alert can only be NEW or ASSIGNED - click Investigate to open a case")
        sets.append("status = ?")
        params.append(data["status"])
        changed.append("status")
        if data["status"] == "NEW":
            sets.append("assigned_analyst_id = NULL")
        elif "assigned_analyst_id" not in data and not alert["assigned_analyst_id"]:
            data["assigned_analyst_id"] = user["id"]
    if "assigned_analyst_id" in data:
        target = data["assigned_analyst_id"]
        if target is not None:
            row = db.one("SELECT id FROM analysts WHERE id = ? AND active = 1", (target,))
            if not row:
                raise bad_request("Validation failed", {"assigned_analyst_id": "Unknown or inactive analyst"})
            if user["role"] != "admin" and target != user["id"]:
                raise forbidden("Analysts can only assign alerts to themselves")
        elif user["role"] != "admin" and alert["assigned_analyst_id"] not in (None, user["id"]):
            raise forbidden("This alert is assigned to another analyst")
        if case and target != case["analyst_id"]:
            raise conflict("Reassign the investigation instead - this alert already has a case")
        sets.append("assigned_analyst_id = ?")
        params.append(target)
        changed.append("assigned_analyst_id")
    if not sets:
        raise bad_request("Nothing to update")
    db.run(f"UPDATE alerts SET {', '.join(sets)}, updated_at = ? WHERE alert_id = ?", params + [now_iso(), alert_id])
    db.commit()
    audit("alert.update", "alert", alert_id, {"fields": changed})
    return jsonify({"alert": alerts_model.get_alert(db, alert_id)})


@bp.delete("/<alert_id>")
@role_required("admin")
def delete_alert(alert_id):
    db = get_db()
    if not alerts_model.get_alert(db, check_path(alert_id, ALERT_ID_RE, "Alert")):
        raise not_found("Alert")
    if inv_model.latest_for_alert(db, alert_id):
        raise conflict("This alert has an investigation and cannot be deleted")
    db.run("DELETE FROM alerts WHERE alert_id = ?", (alert_id,))
    db.commit()
    audit("alert.delete", "alert", alert_id)
    return jsonify({"ok": True})
