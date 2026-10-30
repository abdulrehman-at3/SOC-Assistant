"""Shared helpers: timestamps (naive UTC), IP classification, LIKE escaping, JSON."""
import ipaddress
import json
from datetime import datetime, timezone


def now_utc():
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def now_iso():
    return now_utc().isoformat(timespec="seconds")


def iso(dt):
    return dt.isoformat(timespec="seconds")


def parse_ts(value):
    """Parse an ISO-8601 style timestamp into a naive UTC datetime. Raises ValueError."""
    if isinstance(value, datetime):
        dt = value
    else:
        s = str(value or "").strip()
        if not s:
            raise ValueError("empty timestamp")
        if s[-1] in "Zz":
            s = s[:-1] + "+00:00"
        if len(s) > 10 and s[10] == " ":
            s = s[:10] + "T" + s[11:]
        dt = datetime.fromisoformat(s)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.replace(microsecond=0)


_PRIVATE = [ipaddress.ip_network(n) for n in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def classify_ip(value):
    """Classify an address as private/public/etc. Documentation ranges (TEST-NET) are treated as
    public/external so simulated attacker infrastructure never accuses a real network."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return {"valid": False, "ip": str(value), "scope": "invalid", "internal": False,
                "external": False, "tags": ["Invalid"]}
    if ip.is_loopback:
        scope = "loopback"
    elif ip.is_link_local:
        scope = "link-local"
    elif ip.is_multicast:
        scope = "multicast"
    elif any(ip in n for n in _PRIVATE):
        scope = "private"
    elif ip.is_unspecified:
        scope = "unspecified"
    else:
        scope = "public"
    internal = scope in ("private", "loopback", "link-local")
    external = scope == "public"
    tags = ["Private", "Internal"] if internal else (["Public", "External"] if external else [scope.title()])
    return {"valid": True, "ip": str(ip), "version": ip.version, "scope": scope,
            "internal": internal, "external": external, "tags": tags}


def is_ip(value):
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def like_escape(text):
    """Escape LIKE wildcards; use with  LIKE ? ESCAPE '\\'."""
    return str(text).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def json_loads(value, default=None):
    if value in (None, ""):
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def clamp(value, low, high):
    return max(low, min(high, value))
