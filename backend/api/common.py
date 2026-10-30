"""Helpers shared by the API blueprints."""
import re

from flask import request

from ..authentication.security import current_user
from ..database import get_db
from ..errors import bad_request, not_found
from ..services import audit as audit_service
from ..validation import require_dict

ALERT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
CASE_ID_RE = re.compile(r"^INV-\d{4}-\d{6}$")
USERNAME_PATH_RE = re.compile(r"^[A-Za-z0-9._@$\\-]{1,100}$")
HOST_PATH_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def json_body():
    data = request.get_json(silent=True)
    if data is None:
        raise bad_request("A JSON request body is required")
    return require_dict(data)


def audit(action, target_type=None, target_id=None, details=None):
    audit_service.log(get_db(), current_user(), action, target_type, target_id, details, request.remote_addr)


def check_path(value, pattern, what):
    if not pattern.match(value or ""):
        raise not_found(what)
    return value


def int_arg(name, default, low, high):
    raw = request.args.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(raw)
    except ValueError:
        raise bad_request(f"{name} must be an integer", {name: "Integer required"})
    if not low <= value <= high:
        raise bad_request(f"{name} out of range", {name: f"Between {low} and {high}"})
    return value
