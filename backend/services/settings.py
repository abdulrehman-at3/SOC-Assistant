"""Admin-tunable settings stored in the DB with validated ranges (key -> default, min, max, help)."""
import json

from ..errors import bad_request
from ..utils import json_loads, now_iso

SPEC = {
    "window_before_min": (60, 5, 720, "Minutes of evidence collected before the alert"),
    "window_after_min": (15, 1, 240, "Minutes of evidence collected after the alert"),
    "related_alert_days": (7, 1, 90, "Look-back period for related alerts (days)"),
    "failed_logon_threshold": (3, 2, 50, "Failed logons that count as an authentication anomaly (rule R3)"),
    "bruteforce_threshold": (5, 3, 200, "Failed logons from one IP that count as brute force (rule R11)"),
    "bruteforce_window_min": (10, 1, 120, "Brute-force detection window (minutes)"),
    "business_hours_start": (7, 0, 23, "Business hours start (hour, UTC)"),
    "business_hours_end": (19, 1, 24, "Business hours end (hour, UTC)"),
    "ti_malicious_min_confidence": (50, 1, 100, "Minimum confidence for 'known malicious' threat intel"),
    "priority_very_high": (75, 10, 100, "Priority score threshold: VERY HIGH"),
    "priority_high": (50, 5, 99, "Priority score threshold: HIGH"),
    "priority_medium": (25, 1, 98, "Priority score threshold: MEDIUM"),
}
DEFAULTS = {k: v[0] for k, v in SPEC.items()}


def get_settings(db):
    out = dict(DEFAULTS)
    for row in db.all("SELECT key, value FROM settings"):
        if row["key"] in SPEC:
            val = json_loads(row["value"], None)
            if isinstance(val, int):
                out[row["key"]] = val
    return out


def describe_settings(db):
    cur = get_settings(db)
    return [{"key": k, "value": cur[k], "default": v[0], "min": v[1], "max": v[2], "help": v[3]}
            for k, v in SPEC.items()]


def update_settings(db, data):
    if not isinstance(data, dict) or not data:
        raise bad_request("Provide a JSON object of settings")
    errors, clean = {}, {}
    for key, val in data.items():
        if key not in SPEC:
            errors[key] = "Unknown setting"
        elif isinstance(val, bool) or not isinstance(val, int) or not SPEC[key][1] <= val <= SPEC[key][2]:
            errors[key] = f"Must be an integer between {SPEC[key][1]} and {SPEC[key][2]}"
        else:
            clean[key] = val
    if errors:
        raise bad_request("Invalid settings", errors)
    for key, val in clean.items():
        db.run("INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
               "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
               (key, json.dumps(val), now_iso()))
    db.commit()
    return clean
