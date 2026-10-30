"""Threat-intelligence lookups.

Design rules (spec section 37):
* Threat intel is *supporting* evidence only - the correlation engine caps its weight.
* Optional: if a provider is disabled, unreachable or has no API key, the app keeps working.
* API keys are read from environment variables (named in ti_sources.api_key_env), never stored.
"""
import json
import os
import urllib.parse
import urllib.request

from ..utils import classify_ip, is_ip, json_loads, now_iso


def abuseipdb_lookup(ip, api_key, timeout=3):
    """Query AbuseIPDB (v2 /check). Returns a normalised dict or raises on any failure."""
    url = "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(url, headers={"Key": api_key, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL)
        data = json.loads(resp.read(200_000).decode("utf-8"))["data"]
    score = int(data.get("abuseConfidenceScore") or 0)
    reports = int(data.get("totalReports") or 0)
    return {
        "reputation": "malicious" if score >= 75 else "suspicious" if score >= 25 else ("benign" if reports == 0 else "unknown"),
        "confidence": score, "country": data.get("countryCode"), "asn": None, "isp": data.get("isp"),
        "abuse_reports": reports, "malware_reports": 0, "last_reported": data.get("lastReportedAt"),
        "labels": [x for x in [data.get("usageType"), data.get("domain")] if x],
    }


def _unknown(indicator, kind, note, available=True, error=None):
    return {"indicator": indicator, "type": kind, "scope": None, "tags": [], "reputation": "unknown",
            "confidence": None, "country": None, "asn": None, "isp": None, "abuse_reports": 0,
            "malware_reports": 0, "last_reported": None, "labels": [], "source": "none",
            "available": available, "error": error, "note": note}


class ThreatIntel:
    def __init__(self, db, remote_lookup=None):
        self.db = db
        self.remote_lookup = remote_lookup or abuseipdb_lookup
        self._cache = {}

    # -- provider status ------------------------------------------------------------------
    def sources(self):
        rows = self.db.all("SELECT * FROM ti_sources ORDER BY id")
        for r in rows:
            r["api_key_configured"] = bool(r["api_key_env"] and os.environ.get(r["api_key_env"]))
        return rows

    def _remote_source(self):
        for s in self.sources():
            if s["type"] == "abuseipdb" and s["enabled"] and s["api_key_configured"]:
                return s
        return None

    # -- lookup ---------------------------------------------------------------------------
    def lookup(self, indicator):
        key = str(indicator or "").strip().lower()
        if not key:
            return _unknown("", "ip", "No indicator supplied")
        if key in self._cache:
            return self._cache[key]
        kind = "ip" if is_ip(key) else "domain"
        res = None
        if kind == "ip":
            cls = classify_ip(key)
            if cls["internal"]:
                res = _unknown(key, "ip", "Private address - external reputation not applicable")
                res.update(scope="internal", tags=cls["tags"], reputation="internal", source="internal")
            else:
                res = None
        if res is None:
            row = self.db.one("SELECT * FROM threat_intelligence WHERE indicator = ?", (key,))
            if row:
                res = self._from_row(row, kind)
        if res is None and kind == "ip":
            res = self._remote(key)
        if res is None:
            res = _unknown(key, kind, "No reputation data available")
        if kind == "ip" and res.get("scope") is None:
            cls = classify_ip(key)
            res["scope"], res["tags"] = ("external" if cls["external"] else cls["scope"]), cls["tags"]
        self._cache[key] = res
        return res

    def _from_row(self, row, kind):
        return {"indicator": row["indicator"], "type": row["indicator_type"] or kind, "scope": None, "tags": [],
                "reputation": row["reputation"], "confidence": row["confidence"], "country": row["country"],
                "asn": row["asn"], "isp": row["isp"], "abuse_reports": row["abuse_reports"] or 0,
                "malware_reports": row["malware_reports"] or 0, "last_reported": row["last_reported"],
                "labels": json_loads(row["labels"], []), "source": row["source"], "available": True,
                "error": None, "note": "Supporting evidence only - confirm with local telemetry"}

    def _remote(self, ip):
        src = self._remote_source()
        if not src:
            return None
        try:
            data = self.remote_lookup(ip, os.environ[src["api_key_env"]], timeout=src["timeout_sec"])
        except Exception as exc:  # network down, quota, bad key ... never break the investigation
            return _unknown(ip, "ip", "Threat-intel provider unavailable; using local evidence only",
                            available=False, error=type(exc).__name__)
        self.db.run(
            "INSERT OR REPLACE INTO threat_intelligence (indicator, indicator_type, reputation, confidence, country, "
            "asn, isp, abuse_reports, malware_reports, last_reported, labels, source, updated_at) "
            "VALUES (?, 'ip', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ip, data["reputation"], data["confidence"], data["country"], data["asn"], data["isp"],
             data["abuse_reports"], data["malware_reports"], data["last_reported"],
             json.dumps(data["labels"]), src["name"], now_iso()))
        self.db.commit()
        row = self.db.one("SELECT * FROM threat_intelligence WHERE indicator = ?", (ip,))
        return self._from_row(row, "ip")
