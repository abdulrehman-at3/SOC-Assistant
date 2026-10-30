"""/api/admin/* - analysts, severity rules, threat-intel sources, settings, audit log, statistics (admin only)."""
import re

from flask import Blueprint, current_app, jsonify, request

from ..authentication.security import current_user, role_required
from ..database import get_db
from ..errors import bad_request, conflict, not_found
from ..models.alerts import _date, page_args
from ..models.constants import SEVERITIES
from ..services import accounts, stats_service
from ..services.alert_parser import RULE_FIELDS
from ..services.settings import describe_settings, update_settings
from ..threat_intel.service import ThreatIntel
from ..utils import like_escape, now_iso
from ..validation import get_enum, get_str
from .common import audit, json_body

bp = Blueprint("admin", __name__, url_prefix="/api/admin")
OPERATORS = ["contains", "equals", "regex"]
TI_TYPES = ["local", "abuseipdb"]
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")


# ---- analysts ---------------------------------------------------------------------------------------
@bp.get("/analysts")
@role_required("admin")
def list_analysts():
    rows = get_db().all("SELECT * FROM analysts ORDER BY role, username")
    return jsonify({"items": [accounts.public(r) for r in rows]})


@bp.post("/analysts")
@role_required("admin")
def create_analyst():
    row = accounts.create_analyst(get_db(), json_body(), current_app.config["PASSWORD_HASH_METHOD"])
    audit("analyst.create", "analyst", row["username"], {"role": row["role"]})
    return jsonify({"analyst": row}), 201


@bp.put("/analysts/<int:analyst_id>")
@role_required("admin")
def update_analyst(analyst_id):
    data = json_body()
    row = accounts.update_analyst(get_db(), analyst_id, data, current_user(), current_app.config["PASSWORD_HASH_METHOD"])
    audit("analyst.update", "analyst", row["username"], {"fields": sorted(k for k in data if k != "password"),
                                                          "password_reset": bool(data.get("password"))})
    return jsonify({"analyst": row})


@bp.delete("/analysts/<int:analyst_id>")
@role_required("admin")
def deactivate_analyst(analyst_id):
    row = accounts.update_analyst(get_db(), analyst_id, {"active": False}, current_user(), current_app.config["PASSWORD_HASH_METHOD"])
    audit("analyst.deactivate", "analyst", row["username"])
    return jsonify({"analyst": row})


# ---- severity rules -----------------------------------------------------------------------------------
def _rule_payload(data):
    name = get_str(data, "name", 80, required=True, min_len=3)
    field = get_enum(data, "field", RULE_FIELDS, required=True)
    op = get_enum(data, "operator", OPERATORS, required=True)
    value = get_str(data, "value", 200, required=True)
    sev = get_enum(data, "severity", SEVERITIES, required=True)
    if op == "regex":
        try:
            re.compile(value)
        except re.error as exc:
            raise bad_request("Validation failed", {"value": f"Invalid regular expression: {exc}"})
    return name, field, op, value, sev, 1 if data.get("enabled", True) else 0


@bp.get("/severity-rules")
@role_required("admin")
def list_rules():
    return jsonify({"items": get_db().all("SELECT * FROM severity_rules ORDER BY id"),
                    "fields": RULE_FIELDS, "operators": OPERATORS})


@bp.post("/severity-rules")
@role_required("admin")
def create_rule():
    db, p = get_db(), _rule_payload(json_body())
    cur = db.run("INSERT INTO severity_rules (name, field, operator, value, severity, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                 p + (now_iso(),))
    db.commit()
    audit("severity_rule.create", "severity_rule", cur.lastrowid, {"name": p[0], "severity": p[4]})
    return jsonify({"rule": db.one("SELECT * FROM severity_rules WHERE id = ?", (cur.lastrowid,))}), 201


@bp.put("/severity-rules/<int:rule_id>")
@role_required("admin")
def update_rule(rule_id):
    db = get_db()
    old = db.one("SELECT * FROM severity_rules WHERE id = ?", (rule_id,))
    if not old:
        raise not_found("Rule")
    p = _rule_payload({**old, **json_body()})
    db.run("UPDATE severity_rules SET name = ?, field = ?, operator = ?, value = ?, severity = ?, enabled = ? WHERE id = ?", p + (rule_id,))
    db.commit()
    audit("severity_rule.update", "severity_rule", rule_id, {"name": p[0], "enabled": p[5]})
    return jsonify({"rule": db.one("SELECT * FROM severity_rules WHERE id = ?", (rule_id,))})


@bp.delete("/severity-rules/<int:rule_id>")
@role_required("admin")
def delete_rule(rule_id):
    db = get_db()
    if not db.one("SELECT id FROM severity_rules WHERE id = ?", (rule_id,)):
        raise not_found("Rule")
    db.run("DELETE FROM severity_rules WHERE id = ?", (rule_id,))
    db.commit()
    audit("severity_rule.delete", "severity_rule", rule_id)
    return jsonify({"ok": True})


# ---- threat-intelligence sources ---------------------------------------------------------------------
def _ti_payload(data, old=None):
    old = old or {}
    name = get_str({**old, **data}, "name", 80, required=True, min_len=3)
    typ = get_enum({**old, **data}, "type", TI_TYPES, required=True)
    env = get_str({**old, **data}, "api_key_env", 64)
    if env and not ENV_NAME.match(env):
        raise bad_request("Validation failed", {"api_key_env": "Name of an environment variable, e.g. ABUSEIPDB_API_KEY (never the key itself)"})
    timeout = {**old, **data}.get("timeout_sec", 3)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 10:
        raise bad_request("Validation failed", {"timeout_sec": "Integer between 1 and 10"})
    return name, typ, 1 if {**old, **data}.get("enabled", True) else 0, env, timeout


@bp.get("/ti-sources")
@role_required("admin")
def list_ti():
    return jsonify({"items": ThreatIntel(get_db()).sources()})


@bp.post("/ti-sources")
@role_required("admin")
def create_ti():
    db, p = get_db(), _ti_payload(json_body())
    if db.one("SELECT id FROM ti_sources WHERE name = ?", (p[0],)):
        raise conflict("A source with that name already exists")
    cur = db.run("INSERT INTO ti_sources (name, type, enabled, api_key_env, timeout_sec, created_at) VALUES (?, ?, ?, ?, ?, ?)", p + (now_iso(),))
    db.commit()
    audit("ti_source.create", "ti_source", cur.lastrowid, {"name": p[0], "type": p[1]})
    return jsonify({"items": ThreatIntel(db).sources()}), 201


@bp.put("/ti-sources/<int:source_id>")
@role_required("admin")
def update_ti(source_id):
    db = get_db()
    old = db.one("SELECT * FROM ti_sources WHERE id = ?", (source_id,))
    if not old:
        raise not_found("Source")
    p = _ti_payload(json_body(), old)
    db.run("UPDATE ti_sources SET name = ?, type = ?, enabled = ?, api_key_env = ?, timeout_sec = ? WHERE id = ?", p + (source_id,))
    db.commit()
    audit("ti_source.update", "ti_source", source_id, {"name": p[0], "enabled": p[2]})
    return jsonify({"items": ThreatIntel(db).sources()})


@bp.delete("/ti-sources/<int:source_id>")
@role_required("admin")
def delete_ti(source_id):
    db = get_db()
    row = db.one("SELECT * FROM ti_sources WHERE id = ?", (source_id,))
    if not row:
        raise not_found("Source")
    if row["type"] == "local":
        raise conflict("The local dataset source cannot be removed (you can disable it instead)")
    db.run("DELETE FROM ti_sources WHERE id = ?", (source_id,))
    db.commit()
    audit("ti_source.delete", "ti_source", source_id)
    return jsonify({"items": ThreatIntel(db).sources()})


# ---- settings, audit, stats ---------------------------------------------------------------------------
@bp.get("/settings")
@role_required("admin")
def get_settings_view():
    return jsonify({"items": describe_settings(get_db())})


@bp.put("/settings")
@role_required("admin")
def put_settings():
    db = get_db()
    changed = update_settings(db, json_body())
    audit("settings.update", "settings", None, changed)
    return jsonify({"items": describe_settings(db)})


@bp.get("/audit")
@role_required("admin")
def audit_log():
    db, where, params = get_db(), [], []
    a = request.args
    if a.get("actor"):
        where.append("actor = ?")
        params.append(a["actor"][:64])
    if a.get("action"):
        where.append("action LIKE ? ESCAPE '\\'")
        params.append(like_escape(a["action"][:64]) + "%")
    if a.get("q"):
        like = "%" + like_escape(a["q"][:100]) + "%"
        where.append("(target_id LIKE ? ESCAPE '\\' OR details LIKE ? ESCAPE '\\')")
        params += [like, like]
    if a.get("date_from"):
        where.append("ts >= ?")
        params.append(_date(a["date_from"], "date_from"))
    if a.get("date_to"):
        where.append("ts <= ?")
        params.append(_date(a["date_to"], "date_to", True))
    page, per = page_args(a, default=50, maximum=200)
    wsql = (" WHERE " + " AND ".join(where)) if where else ""
    total = db.val("SELECT COUNT(*) FROM audit_log" + wsql, params, 0)
    items = db.all("SELECT * FROM audit_log" + wsql + " ORDER BY id DESC LIMIT ? OFFSET ?", params + [per, (page - 1) * per])
    return jsonify({"items": items, "total": total, "page": page, "per_page": per, "pages": max(1, -(-total // per))})


@bp.get("/stats")
@role_required("admin")
def stats():
    return jsonify(stats_service.admin_stats(get_db()))
