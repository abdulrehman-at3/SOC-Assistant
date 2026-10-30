"""Alert parsing: normalise raw SIEM/EDR JSON into the SOCAssist alert schema, validate it and apply
admin-configured severity rules ("severity floor": a rule can raise severity, never lower it)."""
import ntpath
import re

from ..errors import bad_request
from ..models.constants import SEV_RANK, SEVERITIES, STATUSES
from ..utils import classify_ip, iso, now_iso, parse_ts

ALIASES = {
    "alert_id": ("alert_id", "id"),
    "title": ("title", "name", "alert", "alert_name", "rule_name"),
    "description": ("description", "message", "summary"),
    "severity": ("severity", "level", "priority"),
    "detection_rule": ("detection_rule", "rule", "rule_id"),
    "category": ("category", "type"),
    "timestamp": ("timestamp", "time", "@timestamp", "event_time", "datetime"),
    "source_ip": ("source_ip", "src_ip", "sourceip", "src"),
    "destination_ip": ("destination_ip", "dest_ip", "dst_ip", "destinationip", "dst"),
    "host": ("host", "hostname", "computer", "computer_name", "device"),
    "username": ("username", "user", "account", "user_name"),
    "process": ("process", "process_name", "image"),
    "command_line": ("command_line", "commandline", "cmdline", "command"),
    "event_id": ("event_id", "eventid", "event_code"),
    "log_source": ("log_source", "provider", "sensor", "source"),
    "mitre_technique": ("mitre_technique", "mitre", "technique", "attack_technique"),
    "status": ("status",),
    "assigned_analyst_id": ("assigned_analyst_id",),
    "created_at": ("created_at",),
}
SEV_WORDS = {"critical": "CRITICAL", "crit": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "med": "MEDIUM",
             "moderate": "MEDIUM", "low": "LOW", "info": "LOW", "informational": "LOW"}
CATEGORY_KEYWORDS = [
    (r"malware|trojan|ransomware detected|virus", "Malware"),
    (r"shadow|ransom|encrypt|recovery", "Impact"),
    (r"credential|lsass|mimikatz|dump", "Credential Access"),
    (r"login|logon|authentication|brute|rdp|password", "Authentication"),
    (r"scheduled task|registry run|persistence|startup", "Persistence"),
    (r"powershell|script|macro|encoded|office application|cmd\.exe|wscript", "Execution"),
    (r"tamper|disable.*(defender|antivirus)|masquerad|rundll32", "Defense Evasion"),
    (r"dns|outbound|connection|network|firewall|port", "Network"),
    (r"discovery|enumerat|whoami|scan", "Discovery"),
]
RULE_FIELDS = ["title", "description", "detection_rule", "process", "command_line", "host", "username",
               "log_source", "category", "source_ip", "destination_ip"]
LIMITS = {"title": 200, "description": 2000, "detection_rule": 120, "category": 60, "host": 100, "username": 100,
          "process": 120, "command_line": 8000, "log_source": 80, "mitre_technique": 80}
HOST_RE = re.compile(r"^[A-Za-z0-9._\-]{1,100}$")
USER_RE = re.compile(r"^[A-Za-z0-9._\-@$\\]{1,100}$")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def derive_category(*texts):
    blob = " ".join(t or "" for t in texts).lower()
    for pattern, cat in CATEGORY_KEYWORDS:
        if re.search(pattern, blob):
            return cat
    return "Other"


def next_alert_id(db):
    n = db.val("SELECT MAX(CAST(SUBSTR(alert_id, 5) AS INTEGER)) FROM alerts WHERE alert_id LIKE 'ALT-%'", (), 1000)
    return f"ALT-{int(n) + 1}"


def _pick(raw, field):
    for key in ALIASES[field]:
        if key in raw and raw[key] not in (None, ""):
            return raw[key]
    return None


def normalize_alert(raw, db=None, apply_rules=True):
    """Return (alert_dict, warnings). Raises ApiError(400) with per-field messages."""
    if not isinstance(raw, dict):
        raise bad_request("Alert must be a JSON object")
    errors, warnings, a = {}, [], {}
    for field in ALIASES:
        a[field] = _pick(raw, field)
    for field, limit in LIMITS.items():
        v = a.get(field)
        if v is not None:
            if not isinstance(v, (str, int, float)):
                errors[field] = "Must be text"
                continue
            v = _CTRL.sub("", str(v)).strip()
            if len(v) > limit:
                errors[field] = f"Maximum {limit} characters"
            a[field] = v or None
    if not a.get("title"):
        errors.setdefault("title", "Title is required")
    # timestamp
    try:
        a["timestamp"] = iso(parse_ts(a["timestamp"])) if a.get("timestamp") else None
        if not a["timestamp"]:
            a["timestamp"] = now_iso()
            warnings.append("timestamp missing - used current time")
    except (ValueError, TypeError):
        errors["timestamp"] = "Use ISO-8601, e.g. 2026-10-02T00:31:22"
    # network / identity fields
    for f in ("source_ip", "destination_ip"):
        if a.get(f):
            a[f] = str(a[f]).strip()
            if not classify_ip(a[f])["valid"]:
                errors[f] = "Not a valid IP address"
    if a.get("host") and not HOST_RE.match(a["host"]):
        errors["host"] = "Hostnames may contain letters, digits, '.', '-' and '_'"
    if a.get("username") and not USER_RE.match(a["username"]):
        errors["username"] = "Usernames may contain letters, digits and . _ - @ $ \\"
    if a.get("event_id") is not None:
        try:
            a["event_id"] = int(a["event_id"])
            if not 0 <= a["event_id"] <= 999999:
                raise ValueError
        except (TypeError, ValueError):
            errors["event_id"] = "Must be an integer"
    # severity
    sev = a.get("severity")
    if sev is not None:
        norm = SEV_WORDS.get(str(sev).strip().lower())
        if norm:
            a["severity"] = norm
        else:
            errors["severity"] = "Use one of " + ", ".join(SEVERITIES)
    status = (a.get("status") or "NEW")
    a["status"] = str(status).upper()
    if a["status"] not in STATUSES:
        errors["status"] = "Use one of " + ", ".join(STATUSES)
    if errors:
        raise bad_request("Alert validation failed", errors)
    # derived fields
    if not a.get("process") and a.get("command_line"):
        token = re.match(r'\s*"?([^"\s]+)', a["command_line"])
        a["process"] = ntpath.basename(token.group(1)) if token else None
    if not a.get("category"):
        a["category"] = derive_category(a["title"], a.get("detection_rule"), a.get("description"), a.get("command_line"))
    if not a.get("severity"):
        a["severity"] = "MEDIUM"
        warnings.append("severity missing - defaulted to MEDIUM")
    if apply_rules and db is not None:
        a["severity"] = apply_severity_rules(a, db.all("SELECT * FROM severity_rules WHERE enabled = 1"))
    a["created_at"] = a.get("created_at") or now_iso()
    a["updated_at"] = a["created_at"]
    return a, warnings


def rule_matches(rule, alert):
    value = str(alert.get(rule["field"]) or "")[:2000]
    pattern = rule["value"]
    if rule["operator"] == "equals":
        return value.lower() == pattern.lower()
    if rule["operator"] == "contains":
        return pattern.lower() in value.lower()
    try:
        return re.search(pattern, value) is not None
    except re.error:
        return False


def apply_severity_rules(alert, rules):
    """Highest of the provided severity and every matching rule (rules only raise severity)."""
    best = alert.get("severity") or "LOW"
    for rule in rules:
        if rule_matches(rule, alert) and SEV_RANK[rule["severity"]] > SEV_RANK[best]:
            best = rule["severity"]
    return best
