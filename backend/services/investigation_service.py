"""Investigation workflow (spec sections 22-28): cases, evidence, notes, findings, verdict, status.

Rules enforced here (never in the UI only):
* the verdict is always chosen by an analyst - the engine never sets it;
* a case cannot be resolved/closed without a final verdict and recorded findings;
* only the owning analyst (or an admin) can modify a case; CLOSED cases are read-only until an admin reopens them.
"""
import json
import sqlite3

from ..errors import bad_request, conflict, forbidden, not_found
from ..models import investigations as inv
from ..models.constants import (DONE_STATUSES, EVIDENCE_TYPES, RECOMMENDED_ACTIONS, SEVERITIES, STATUSES,
                                TRANSITIONS, VERDICTS)
from ..utils import iso, now_iso, parse_ts
from ..validation import get_enum, get_str, require_dict
from . import audit


def can_edit(case, user):
    return user["role"] == "admin" or case["analyst_id"] == user["id"]


def require_edit(case, user):
    if not can_edit(case, user):
        raise forbidden(f"This case is assigned to {case['analyst_name']}. Only the owner or an admin can change it.")
    if case["status"] == "CLOSED":
        raise conflict("This case is closed and read-only. An admin can reopen it.")


def allowed_transitions(case, user):
    if not can_edit(case, user):
        return []
    if case["status"] == "CLOSED":
        return ["INVESTIGATING"] if user["role"] == "admin" else []
    return list(TRANSITIONS[case["status"]])


def _touch(db, case_id_int):
    db.run("UPDATE investigations SET updated_at = ? WHERE id = ?", (now_iso(), case_id_int))


# ---- create ------------------------------------------------------------------------------------
def create_case(db, alert_id, user, ip=None):
    alert = db.one("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
    if not alert:
        raise not_found("Alert")
    existing = inv.latest_for_alert(db, alert_id)
    if existing:
        return existing, False
    now = now_iso()
    for _ in range(5):                       # retry on the (unlikely) case-id race
        case_id = inv.next_case_id(db)
        try:
            db.run("INSERT INTO investigations (case_id, alert_id, analyst_id, status, severity, created_at, updated_at) "
                   "VALUES (?, ?, ?, 'INVESTIGATING', ?, ?, ?)", (case_id, alert_id, user["id"], alert["severity"], now, now))
            break
        except sqlite3.IntegrityError:
            db.rollback()
    else:
        raise conflict("Could not allocate a case id, please retry")
    db.run("UPDATE alerts SET status = 'INVESTIGATING', assigned_analyst_id = ?, updated_at = ? WHERE alert_id = ?",
           (user["id"], now, alert_id))
    db.commit()
    audit.log(db, user, "investigation.create", "investigation", case_id, {"alert_id": alert_id}, ip)
    return inv.get_case(db, case_id), True


# ---- update / status / verdict -----------------------------------------------------------------
def set_status(db, case, new_status, user, ip=None):
    if new_status not in STATUSES:
        raise bad_request("Validation failed", {"status": "Must be one of: " + ", ".join(STATUSES)})
    cur = case["status"]
    if new_status == cur:
        return case
    if not can_edit(case, user):
        raise forbidden("Only the case owner or an admin can change the status")
    allowed = allowed_transitions(case, user)
    if new_status not in allowed:
        raise conflict(f"A case cannot move from {cur} to {new_status}. Allowed next steps: "
                       + (", ".join(allowed) or "none"))
    if new_status in DONE_STATUSES:
        if not case["verdict"] or case["verdict"] == "NEEDS_INVESTIGATION":
            raise bad_request("Choose a final verdict before resolving or closing this case",
                              {"verdict": "True Positive, False Positive or Benign is required"})
        if len((case["findings"] or "").strip()) < 20:
            raise bad_request("Record your findings before resolving or closing this case",
                              {"findings": "At least 20 characters are required"})
    now = now_iso()
    closed_at = (case["closed_at"] or now) if new_status in DONE_STATUSES else None
    db.run("UPDATE investigations SET status = ?, closed_at = ?, updated_at = ? WHERE id = ?",
           (new_status, closed_at, now, case["id"]))
    db.run("UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?", (new_status, now, case["alert_id"]))
    db.commit()
    audit.log(db, user, "investigation.status", "investigation", case["case_id"], {"from": cur, "to": new_status}, ip)
    return inv.get_case(db, case["case_id"])


def update_case(db, case, data, user, ip=None):
    require_dict(data)
    fields = {"findings", "recommended_actions", "action_notes", "analyst_id"} & set(data)
    status = data.get("status")
    if not fields and status is None:
        raise bad_request("Nothing to update")
    if fields:
        require_edit(case, user)
        sets, params = [], []
        if "findings" in data:
            sets.append("findings = ?")
            params.append(get_str(data, "findings", 8000) or "")
        if "recommended_actions" in data:
            acts = data["recommended_actions"]
            if not isinstance(acts, list) or any(a not in RECOMMENDED_ACTIONS for a in acts):
                raise bad_request("Validation failed", {"recommended_actions": "Choose from the predefined actions"})
            sets.append("recommended_actions = ?")
            params.append(json.dumps(list(dict.fromkeys(acts))))
        if "action_notes" in data:
            sets.append("action_notes = ?")
            params.append(get_str(data, "action_notes", 2000) or "")
        reassign = None
        if "analyst_id" in data:
            if user["role"] != "admin":
                raise forbidden("Only an admin can reassign a case")
            reassign = db.one("SELECT id FROM analysts WHERE id = ? AND active = 1", (data["analyst_id"],))
            if not reassign:
                raise bad_request("Validation failed", {"analyst_id": "Unknown or inactive analyst"})
            sets.append("analyst_id = ?")
            params.append(reassign["id"])
        db.run(f"UPDATE investigations SET {', '.join(sets)}, updated_at = ? WHERE id = ?", params + [now_iso(), case["id"]])
        if reassign:
            db.run("UPDATE alerts SET assigned_analyst_id = ? WHERE alert_id = ?", (reassign["id"], case["alert_id"]))
        db.commit()
        audit.log(db, user, "investigation.update", "investigation", case["case_id"], {"fields": sorted(fields)}, ip)
        case = inv.get_case(db, case["case_id"])
    if status is not None and status != case["status"]:
        case = set_status(db, case, status, user, ip)   # workflow rules: transitions, verdict + findings before close
    return case


def set_verdict(db, case, data, user, ip=None):
    require_dict(data)
    require_edit(case, user)
    verdict = get_enum(data, "verdict", VERDICTS, required=True)
    note = get_str(data, "note", 1000)
    now = now_iso()
    db.run("UPDATE investigations SET verdict = ?, verdict_note = ?, verdict_by = ?, verdict_at = ?, updated_at = ? WHERE id = ?",
           (verdict, note, user["id"], now, now, case["id"]))
    db.commit()
    audit.log(db, user, "investigation.verdict", "investigation", case["case_id"],
              {"from": case["verdict"], "to": verdict}, ip)
    return inv.get_case(db, case["case_id"])


# ---- evidence ----------------------------------------------------------------------------------
def list_evidence(db, inv_id):
    return db.all("SELECT e.*, a.full_name AS added_by_name FROM evidence e LEFT JOIN analysts a ON a.id = e.added_by "
                  "WHERE e.investigation_id = ? ORDER BY e.id", (inv_id,))


def add_evidence_from_indicators(db, case, keys, indicators, user, ip=None):
    require_edit(case, user)
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) for k in keys):
        raise bad_request("Validation failed", {"indicator_keys": "Provide a non-empty list of indicator keys"})
    by_key = {i["key"]: i for i in indicators}
    unknown = [k for k in keys if k not in by_key]
    if unknown:
        raise bad_request("Unknown indicators", {"indicator_keys": unknown})
    have = {e["indicator_key"] for e in list_evidence(db, case["id"]) if e["indicator_key"]}
    added = []
    for key in dict.fromkeys(keys):
        if key in have:
            continue
        i = by_key[key]
        db.run("INSERT INTO evidence (investigation_id, evidence_type, description, source, timestamp, severity, indicator_key, "
               "added_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
               (case["id"], i["evidence_type"], f"{i['title']}: {i['description']}"[:1000], i["source"], i["timestamp"],
                i["severity"], key, user["id"], now_iso()))
        added.append(key)
    _touch(db, case["id"])
    db.commit()
    if added:
        audit.log(db, user, "evidence.add", "investigation", case["case_id"], {"indicator_keys": added}, ip)
    return added


def add_manual_evidence(db, case, data, user, ip=None):
    require_edit(case, user)
    require_dict(data)
    etype = get_enum(data, "evidence_type", EVIDENCE_TYPES) or "Manual"
    desc = get_str(data, "description", 1000, required=True, min_len=3)
    source = get_str(data, "source", 120) or "Analyst"
    sev = get_enum(data, "severity", SEVERITIES)
    ts = None
    if data.get("timestamp"):
        try:
            ts = iso(parse_ts(data["timestamp"]))
        except (ValueError, TypeError):
            raise bad_request("Validation failed", {"timestamp": "Use ISO-8601, e.g. 2026-10-02T00:31:22"})
    cur = db.run("INSERT INTO evidence (investigation_id, evidence_type, description, source, timestamp, severity, "
                 "indicator_key, added_by, created_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)",
                 (case["id"], etype, desc, source, ts, sev, user["id"], now_iso()))
    _touch(db, case["id"])
    db.commit()
    audit.log(db, user, "evidence.add", "investigation", case["case_id"], {"manual": True}, ip)
    return cur.lastrowid


def remove_evidence(db, case, evidence_id, user, ip=None):
    require_edit(case, user)
    row = db.one("SELECT id FROM evidence WHERE id = ? AND investigation_id = ?", (evidence_id, case["id"]))
    if not row:
        raise not_found("Evidence")
    db.run("DELETE FROM evidence WHERE id = ?", (evidence_id,))
    _touch(db, case["id"])
    db.commit()
    audit.log(db, user, "evidence.remove", "investigation", case["case_id"], {"evidence_id": evidence_id}, ip)


# ---- notes -------------------------------------------------------------------------------------
def list_notes(db, inv_id):
    notes = db.all("SELECT n.*, a.full_name AS author_name, a.username AS author_username FROM notes n "
                   "JOIN analysts a ON a.id = n.analyst_id WHERE n.investigation_id = ? ORDER BY n.id", (inv_id,))
    for n in notes:
        n["history"] = db.all("SELECT h.previous_text, h.edited_at, a.full_name AS editor_name FROM note_history h "
                              "LEFT JOIN analysts a ON a.id = h.edited_by WHERE h.note_id = ? ORDER BY h.id", (n["id"],))
        n["edited"] = bool(n["history"])
    return notes


def add_note(db, case, data, user, ip=None):
    require_edit(case, user)
    text = get_str(require_dict(data), "note", 4000, required=True)
    now = now_iso()
    cur = db.run("INSERT INTO notes (investigation_id, analyst_id, note, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                 (case["id"], user["id"], text, now, now))
    _touch(db, case["id"])
    db.commit()
    audit.log(db, user, "note.add", "investigation", case["case_id"], {"note_id": cur.lastrowid}, ip)
    return cur.lastrowid


def edit_note(db, case, note_id, data, user, ip=None):
    require_edit(case, user)
    note = db.one("SELECT * FROM notes WHERE id = ? AND investigation_id = ?", (note_id, case["id"]))
    if not note:
        raise not_found("Note")
    if note["analyst_id"] != user["id"] and user["role"] != "admin":
        raise forbidden("You can only edit your own notes")
    text = get_str(require_dict(data), "note", 4000, required=True)
    if text == note["note"]:
        return note_id
    now = now_iso()
    db.run("INSERT INTO note_history (note_id, previous_text, edited_by, edited_at) VALUES (?, ?, ?, ?)",
           (note_id, note["note"], user["id"], now))
    db.run("UPDATE notes SET note = ?, updated_at = ? WHERE id = ?", (text, now, note_id))
    _touch(db, case["id"])
    db.commit()
    audit.log(db, user, "note.edit", "investigation", case["case_id"], {"note_id": note_id}, ip)
    return note_id


def case_detail(db, case, user):
    out = dict(case)
    out["can_edit"] = can_edit(case, user) and case["status"] != "CLOSED"
    out["allowed_transitions"] = allowed_transitions(case, user)
    out["evidence"] = list_evidence(db, case["id"])
    out["notes"] = list_notes(db, case["id"])
    return out
