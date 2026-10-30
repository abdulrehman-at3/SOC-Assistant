"""Input validation helpers (all API input is validated server-side, regardless of the UI)."""
import re

from .errors import bad_request

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value):
    return _CTRL.sub("", value).replace("\r\n", "\n").strip()


def get_str(data, key, max_len, required=False, min_len=0):
    value = data.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise bad_request("Validation failed", {key: "Required"})
        return None
    if not isinstance(value, str):
        raise bad_request("Validation failed", {key: "Must be text"})
    value = clean_text(value)
    if len(value) > max_len:
        raise bad_request("Validation failed", {key: f"Maximum {max_len} characters"})
    if len(value) < min_len:
        raise bad_request("Validation failed", {key: f"Minimum {min_len} characters"})
    return value


def get_enum(data, key, allowed, required=False):
    value = data.get(key)
    if value is None or value == "":
        if required:
            raise bad_request("Validation failed", {key: "Required"})
        return None
    if value not in allowed:
        raise bad_request("Validation failed", {key: "Must be one of: " + ", ".join(allowed)})
    return value


def require_dict(data):
    if not isinstance(data, dict):
        raise bad_request("Request body must be a JSON object")
    return data
