"""/api/investigations - cases, workspace, evidence, notes, timeline, verdict, reports (spec sections 8, 22-30, 35)."""
from flask import Blueprint, Response, current_app, jsonify, request

from ..authentication.security import current_user, login_required
from ..correlation.engine import build_workspace
from ..database import get_db
from ..errors import bad_request, not_found
from ..models import investigations as inv_model
from ..models.constants import RECOMMENDED_ACTIONS, STATUSES, VERDICT_LABELS, VERDICTS
from ..services import investigation_service as svc
from ..services import report_service
from ..services.settings import get_settings
from ..threat_intel.service import ThreatIntel
from .common import CASE_ID_RE, audit, check_path, int_arg, json_body

bp = Blueprint("investigations", __name__, url_prefix="/api/investigations")


def _case(case_id):
    case = inv_model.get_case(get_db(), check_path(case_id, CASE_ID_RE, "Investigation"))
    if not case:
        raise not_found("Investigation")
    return case


def _workspace(case, settings=None):
    db = get_db()
    alert = db.one("SELECT * FROM alerts WHERE alert_id = ?", (case["alert_id"],))
    return alert, build_workspace(db, alert, settings or get_settings(db), ThreatIntel(db))


def _mark_selected(db, case, workspace):
    selected = {e["indicator_key"] for e in svc.list_evidence(db, case["id"]) if e["indicator_key"]}
    for i in workspace["indicators"]:
        i["selected"] = i["key"] in selected
    return workspace


@bp.get("")
@login_required
def list_cases():
    return jsonify(inv_model.list_cases(get_db(), request.args, current_user()))


@bp.get("/meta")
@login_required
def meta():
    return jsonify({"statuses": STATUSES, "verdicts": [{"value": v, "label": VERDICT_LABELS[v]} for v in VERDICTS],
                    "recommended_actions": RECOMMENDED_ACTIONS})


@bp.post("")
@login_required
def create_case():
    alert_id = json_body().get("alert_id")
    if not isinstance(alert_id, str) or not alert_id.strip():
        raise bad_request("Validation failed", {"alert_id": "Required"})
    case, created = svc.create_case(get_db(), alert_id.strip(), current_user(), request.remote_addr)
    return jsonify({"created": created, "investigation": case}), (201 if created else 200)


@bp.get("/<case_id>")
@login_required
def get_case(case_id):
    db, user = get_db(), current_user()
    case = _case(case_id)
    alert, ws = _workspace(case)
    _mark_selected(db, case, ws)
    return jsonify({"investigation": svc.case_detail(db, case, user), "alert": alert, "workspace": ws})


@bp.put("/<case_id>")
@login_required
def update_case(case_id):
    db, user = get_db(), current_user()
    updated = svc.update_case(db, _case(case_id), json_body(), user, request.remote_addr)
    return jsonify({"investigation": svc.case_detail(db, updated, user)})


@bp.post("/<case_id>/verdict")
@login_required
def set_verdict(case_id):
    db, user = get_db(), current_user()
    updated = svc.set_verdict(db, _case(case_id), json_body(), user, request.remote_addr)
    return jsonify({"investigation": svc.case_detail(db, updated, user)})


# ---- evidence -----------------------------------------------------------------------------------------
@bp.get("/<case_id>/evidence")
@login_required
def get_evidence(case_id):
    db, case = get_db(), _case(case_id)
    _, ws = _workspace(case)
    _mark_selected(db, case, ws)
    return jsonify({"evidence": svc.list_evidence(db, case["id"]), "candidates": ws["indicators"]})


@bp.post("/<case_id>/evidence")
@login_required
def add_evidence(case_id):
    db, user, case, data = get_db(), current_user(), _case(case_id), json_body()
    if "indicator_keys" in data:
        _, ws = _workspace(case)
        added = svc.add_evidence_from_indicators(db, case, data["indicator_keys"], ws["indicators"], user, request.remote_addr)
        return jsonify({"added": added, "evidence": svc.list_evidence(db, case["id"])}), 201
    svc.add_manual_evidence(db, case, data, user, request.remote_addr)
    return jsonify({"evidence": svc.list_evidence(db, case["id"])}), 201


@bp.delete("/<case_id>/evidence/<int:evidence_id>")
@login_required
def remove_evidence(case_id, evidence_id):
    db, case = get_db(), _case(case_id)
    svc.remove_evidence(db, case, evidence_id, current_user(), request.remote_addr)
    return jsonify({"evidence": svc.list_evidence(db, case["id"])})


# ---- notes --------------------------------------------------------------------------------------------
@bp.get("/<case_id>/notes")
@login_required
def get_notes(case_id):
    return jsonify({"notes": svc.list_notes(get_db(), _case(case_id)["id"])})


@bp.post("/<case_id>/notes")
@login_required
def add_note(case_id):
    db, case = get_db(), _case(case_id)
    svc.add_note(db, case, json_body(), current_user(), request.remote_addr)
    return jsonify({"notes": svc.list_notes(db, case["id"])}), 201


@bp.put("/<case_id>/notes/<int:note_id>")
@login_required
def edit_note(case_id, note_id):
    db, case = get_db(), _case(case_id)
    svc.edit_note(db, case, note_id, json_body(), current_user(), request.remote_addr)
    return jsonify({"notes": svc.list_notes(db, case["id"])})


# ---- timeline + report --------------------------------------------------------------------------------
@bp.get("/<case_id>/timeline")
@login_required
def timeline(case_id):
    db, case = get_db(), _case(case_id)
    settings = dict(get_settings(db))
    settings["window_before_min"] = int_arg("before", settings["window_before_min"], 1, 720)
    settings["window_after_min"] = int_arg("after", settings["window_after_min"], 1, 240)
    _, ws = _workspace(case, settings)
    return jsonify({"window": ws["window"], "timeline": ws["timeline"]})


@bp.get("/<case_id>/report")
@login_required
def report(case_id):
    db, user, case = get_db(), current_user(), _case(case_id)
    fmt = (request.args.get("format") or "json").lower()
    if fmt not in ("json", "csv", "pdf"):
        raise bad_request("Unsupported format", {"format": "Use json, csv or pdf"})
    _, ws = _workspace(case)
    rep = report_service.build_report(db, case, ws, user)
    audit("report.export", "investigation", case["case_id"], {"format": fmt})
    if fmt == "json" and request.args.get("download") != "1":
        return jsonify(rep)
    body, mime = {"json": (report_service.json_text(rep), "application/json"),
                  "csv": (report_service.csv_text(rep), "text/csv; charset=utf-8"),
                  "pdf": (None, "application/pdf")}[fmt]
    if fmt == "pdf":
        body = report_service.pdf_bytes(rep)
    resp = Response(body, mimetype=mime.split(";")[0])
    resp.headers["Content-Type"] = mime
    resp.headers["Content-Disposition"] = f'attachment; filename="{case["case_id"]}_report.{fmt}"'
    resp.headers["Cache-Control"] = "no-store"
    return resp
