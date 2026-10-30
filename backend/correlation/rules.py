"""Evidence correlation rules (spec sections 20 and 36).

Each rule inspects the collected evidence context and returns *indicators*. Indicators are facts
for the analyst - the engine never produces a verdict. "context" indicators are mitigating factors
that lower the heuristic priority score.
"""
import re
from collections import defaultdict
from datetime import timedelta

from ..models.constants import SEV_RANK
from ..utils import classify_ip
from .process_tree import SCRIPT_HOSTS, USER_PATH, exe_path

RULES_INFO = {
    "R1": "PowerShell + encoded command -> suspicious indicator",
    "R2": "PowerShell + ExecutionPolicy Bypass + external connection -> raise investigation priority",
    "R3": "Multiple failed logons + successful logon + suspicious process -> authentication correlation",
    "R4": "Same IP in multiple alerts -> related-activity indicator",
    "R5": "Unusual parent/child process relationship",
    "R6": "External network connection from the alerting process/host",
    "R7": "Threat-intelligence reputation (supporting evidence only)",
    "R8": "Related alerts on the same host/user",
    "R9": "First occurrence of this process for the user",
    "R10": "Activity outside business hours",
    "R11": "Brute-force pattern / success after repeated failures",
    "R12": "Endpoint-protection malware detection / execution from user-writable path",
    "R13": "Remote logon from a host that has other alerts (lateral movement)",
    "C1": "Mitigating: launched by a known software-deployment agent",
    "C2": "Mitigating: script runs from a managed deployment path",
    "C3": "Mitigating: only internal network activity observed",
    "C4": "Mitigating: account belongs to IT operations (with C1/C2)",
    "C5": "Mitigating: user regularly logs on to this host",
}

WEIGHT = {"CRITICAL": 0.50, "HIGH": 0.35, "MEDIUM": 0.18, "LOW": 0.06}
PRIOR = {"CRITICAL": 0.55, "HIGH": 0.35, "MEDIUM": 0.15, "LOW": 0.05}
TYPE_OF = {"process": "Process", "authentication": "Authentication", "network": "Network",
           "correlation": "Correlation", "threat_intel": "Threat Intelligence", "context": "Context"}
MGMT_PARENTS = {"ccmexec.exe", "intunemanagementextension.exe", "pdqdeployrunner.exe", "tanium client.exe"}
MANAGED_PATH = re.compile(r"(?i)\b[a-z]:\\(?:deploy|softwaredeploy)\\")
REMOTE_TYPES = ("Network", "RemoteInteractive")


def ind(key, title, severity, category, description, rule=None, techniques=(), timestamp=None,
        source="Correlation engine", weight=None, kind="risk", supporting=False, refs=None):
    return {"key": key, "title": title, "severity": severity, "kind": kind, "category": category,
            "evidence_type": TYPE_OF.get(category, "Correlation"), "description": description, "rule": rule,
            "techniques": list(techniques), "timestamp": timestamp, "source": source,
            "weight": WEIGHT[severity] if weight is None else weight, "supporting": supporting,
            "refs": refs or {}}


def _proc_ts(c):
    return (c["proc"] or {}).get("timestamp") or c["alert"]["timestamp"]


# ---- risk rules ------------------------------------------------------------------------------
def rule_command_flags(c):                                   # R1 + flag indicators
    out = []
    for f in c["cmd"]["flags"]:
        decoded = f["source"] == "decoded payload"
        rule = "R1" if f["key"] == "ps.encoded" and c["cmd"]["is_powershell"] else None
        out.append(ind("cmd." + f["key"] + (".decoded" if decoded else ""), f["title"], f["severity"], "process",
                       f"{f['description']} Matched: {f['matched']}", rule=rule, techniques=f["techniques"],
                       timestamp=_proc_ts(c), source="Command-line analysis"))
    return out


def rule_ps_bypass_external(c):                              # R2
    keys = {f["key"] for f in c["cmd"]["flags"]}
    if c["cmd"]["is_powershell"] and "ps.bypass" in keys and c["external_conns"]:
        e = c["external_conns"][0]
        return [ind("corr.ps_bypass_external", "PowerShell policy bypass followed by external connection", "HIGH",
                    "correlation", f"PowerShell ran with ExecutionPolicy Bypass and then connected to "
                    f"{len(c['external_conns'])} external destination(s); first {e['destination_ip']}:{e['port']} at "
                    f"{e['timestamp']}. Priority raised.", rule="R2", techniques=["T1059.001", "T1071.001"],
                    timestamp=e["timestamp"])]
    return []


def rule_auth_then_process(c):                               # R3
    a = c["alert"]
    if not a.get("process"):
        return []
    mine = [e for e in c["auth"] if (a.get("username") and e["username"] == a["username"])
            or (a.get("source_ip") and e["source_ip"] == a["source_ip"])]
    fails = [e for e in mine if e["status"] == "FAILURE" and e["_dt"] <= c["ts"]]
    if len(fails) < c["settings"]["failed_logon_threshold"]:
        return []
    succ = [e for e in mine if e["status"] == "SUCCESS" and fails[0]["_dt"] < e["_dt"] <= c["ts"]]
    if not succ:
        return []
    sev = "HIGH" if (c["cmd"]["flags"] or c["external_conns"]) else "MEDIUM"
    return [ind("corr.auth_anomaly", "Authentication anomaly before suspicious activity", sev, "authentication",
                f"{len(fails)} failed logons ({fails[0]['timestamp'][11:]}-{fails[-1]['timestamp'][11:]}) were followed by a "
                f"successful logon at {succ[0]['timestamp'][11:]}, before the process activity that raised this alert.",
                rule="R3", techniques=["T1078", "T1110"], timestamp=fails[0]["timestamp"], source="Authentication logs")]


def rule_same_ip(c):                                         # R4
    others = c["ip_alerts"]
    if not others:
        return []
    hosts = {o["host"] for o in others if o["host"]} - {c["alert"].get("host")}
    sev = "MEDIUM" if (len(others) >= 2 or hosts) else "LOW"
    spread = f" across {len(hosts)} other host(s)" if hosts else ""
    return [ind("corr.same_ip_alerts", "Same IP appears in multiple alerts", sev, "correlation",
                f"{', '.join(c['ip_keys'])} also appears in {len(others)} other alert(s): "
                f"{', '.join(o['alert_id'] for o in others[:5])}{spread}.", rule="R4",
                refs={"alert_ids": [o["alert_id"] for o in others]})]


def rule_parent_anomaly(c):                                  # R5
    an, node = c.get("anomaly"), c.get("alert_node")
    if not an or not node:
        return []
    desc, sev, techs = an
    return [ind("proc.parent_anomaly", "Unusual parent process", sev, "process",
                f"{desc}: {node.get('parent')} -> {node['name']} (PID {node['pid']}).", rule="R5",
                techniques=techs, timestamp=node["timestamp"], source="Process telemetry")]


def rule_external_connection(c):                             # R6
    conns = c["external_conns"]
    if not conns:
        return []
    dests = list(dict.fromkeys(f"{e['destination_ip']}:{e['port']}" for e in conns))
    web = any(e["port"] in (80, 443, 8080, 8443) for e in conns)
    return [ind("net.external_connection", "External network connection", "MEDIUM", "network",
                f"{len(conns)} connection(s) to {len(dests)} external destination(s): {', '.join(dests[:4])}; "
                f"first at {conns[0]['timestamp']}.", rule="R6", techniques=["T1071.001"] if web else [],
                timestamp=conns[0]["timestamp"], source="Network telemetry")]


def rule_threat_intel(c):                                    # R7 (supporting evidence, capped weight)
    out, thr = [], c["settings"]["ti_malicious_min_confidence"]
    for key, res in c["ti"].items():
        conf = res.get("confidence") or 0
        if res["reputation"] == "malicious" and conf >= thr:
            out.append(ind(f"ti.malicious.{key}", f"Known malicious indicator: {key}", "HIGH" if conf >= 80 else "MEDIUM",
                           "threat_intel", f"Reputation 'malicious' ({conf}% confidence, {res['abuse_reports']} abuse reports). "
                           "Supporting evidence only - confirm with local telemetry.", rule="R7",
                           source="Threat intelligence", supporting=True, weight=0.20 if conf >= 80 else 0.10))
        elif res["reputation"] == "suspicious":
            out.append(ind(f"ti.suspicious.{key}", f"Suspicious indicator: {key}", "LOW", "threat_intel",
                           f"Reputation 'suspicious' ({conf}% confidence). Supporting evidence only.", rule="R7",
                           source="Threat intelligence", supporting=True, weight=0.05))
    return out


def rule_related_alerts(c):                                  # R8
    seen = {o["alert_id"] for o in c["ip_alerts"]}
    rel = [r for r in c["related"] if r["alert_id"] not in seen and ({"host", "user"} & set(r["matched_on"]))]
    if not rel:
        return []
    sev = "MEDIUM" if (len(rel) >= 2 or any(SEV_RANK[r["severity"]] >= 3 for r in rel)) else "LOW"
    return [ind("corr.related_alerts", "Related alerts on the same host/user", sev, "correlation",
                f"{len(rel)} other alert(s) involve the same host or user: "
                f"{', '.join(r['alert_id'] + ' [' + r['severity'] + ']' for r in rel[:5])}.", rule="R8",
                refs={"alert_ids": [r["alert_id"] for r in rel]})]


def rule_first_occurrence(c):                                # R9
    a = c["alert"]
    if a.get("process") and a.get("username") and c["first_for_user"]:
        return [ind("ctx.first_occurrence", "First occurrence for this user", "LOW", "correlation",
                    f"No earlier execution of {a['process']} by {a['username']} exists in the recorded history.", rule="R9")]
    return []


def rule_off_hours(c):                                       # R10
    h, s = c["ts"].hour, c["settings"]
    if h < s["business_hours_start"] or h >= s["business_hours_end"]:
        return [ind("ctx.off_hours", "Activity outside business hours", "LOW", "correlation",
                    f"Alert time {c['ts'].strftime('%H:%M')} UTC is outside {s['business_hours_start']:02d}:00-"
                    f"{s['business_hours_end']:02d}:00.", rule="R10")]
    return []


def rule_brute_force(c):                                     # R11
    thr, win = c["settings"]["bruteforce_threshold"], timedelta(minutes=c["settings"]["bruteforce_window_min"])
    by_ip = defaultdict(list)
    for e in c["auth"]:
        if e["status"] == "FAILURE" and e["source_ip"]:
            by_ip[e["source_ip"]].append(e)
    out = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e["_dt"])
        best, start, j = 0, 0, 0
        for i in range(len(evs)):
            while evs[i]["_dt"] - evs[j]["_dt"] > win:
                j += 1
            if i - j + 1 > best:
                best, start = i - j + 1, j
        if best < thr:
            continue
        window = evs[start:start + best]
        ext = classify_ip(ip)["external"]
        users = {e["username"] for e in window if e["username"]}
        out.append(ind(f"auth.bruteforce.{ip}", f"Possible brute force from {ip}", "HIGH" if ext else "MEDIUM",
                       "authentication", f"{best} failed logons from {ip} within {c['settings']['bruteforce_window_min']} "
                       f"minutes targeting {len(users)} account(s).", rule="R11", techniques=["T1110"],
                       timestamp=window[0]["timestamp"], source="Authentication logs"))
        win_ok = [e for e in c["auth"] if e["status"] == "SUCCESS" and e["source_ip"] == ip and e["_dt"] >= window[-1]["_dt"]]
        if win_ok:
            out.append(ind(f"auth.success_after_failures.{ip}", "Successful logon after repeated failures",
                           "HIGH" if ext else "MEDIUM", "authentication",
                           f"{win_ok[0]['username']} logged on successfully from {ip} at {win_ok[0]['timestamp'][11:]} "
                           f"right after {best} failures.", rule="R11", techniques=["T1078", "T1110"],
                           timestamp=win_ok[0]["timestamp"], source="Authentication logs"))
    return out


def rule_malware(c):                                         # R12
    a, out = c["alert"], []
    if a.get("category") == "Malware" or str(a.get("detection_rule") or "").upper().startswith("AV-") \
            or a.get("log_source") == "Endpoint Protection":
        out.append(ind("av.detection", "Endpoint protection reported malware", "CRITICAL" if a["severity"] == "CRITICAL" else "HIGH",
                       "process", (a.get("description") or "Antivirus detection")[:240], rule="R12",
                       techniques=["T1204.002"], timestamp=a["timestamp"], source="Endpoint protection"))
    path = exe_path(a.get("command_line"))
    if (a.get("process") or "").lower() not in SCRIPT_HOSTS and USER_PATH.search(path) and not c.get("anomaly"):
        out.append(ind("proc.user_path_exec", "Executable launched from a user-writable path", "MEDIUM", "process",
                       f"{a.get('process')} ran from {path[:120]}", rule="R12", techniques=["T1204.002"],
                       timestamp=_proc_ts(c), source="Process telemetry"))
    return out


def rule_lateral_logon(c):                                   # R13
    for item in c["remote_logons"]:
        e, others = item["event"], item["alerts"]
        rdp = e["auth_type"] == "RemoteInteractive"
        return [ind("auth.lateral_logon", "Remote logon from a host that has other alerts", "HIGH", "authentication",
                    f"{e['auth_type']} logon as {e['username']} from {e['source_ip']} at {e['timestamp'][11:]}; that address "
                    f"is tied to {len(others)} other alert(s): {', '.join(o['alert_id'] for o in others[:4])}. "
                    "Possible lateral movement.", rule="R13", techniques=["T1021.001" if rdp else "T1021.002", "T1078"],
                    timestamp=e["timestamp"], source="Authentication logs")]
    return []


# ---- mitigating context rules ------------------------------------------------------------------
def rule_context(c):
    out, node, a = [], c.get("alert_node"), c["alert"]
    if not c["cmd"]["flags"] or not node:
        return out
    if (node.get("parent") or "").lower() in MGMT_PARENTS:
        out.append(ind("ctx.mgmt_parent", "Launched by a known software-deployment agent", "LOW", "context",
                       f"Parent process {node['parent']} is an enterprise management agent.", rule="C1",
                       kind="context", weight=0.45))
    if MANAGED_PATH.search(a.get("command_line") or ""):
        out.append(ind("ctx.managed_path", "Script runs from a managed deployment path", "LOW", "context",
                       "The script path is inside the organisation's deployment directory.", rule="C2",
                       kind="context", weight=0.20))
    internal = [e for e in c["network"] if not e["external"] and e.get("pid") == node["pid"]]
    if internal and not c["external_conns"]:
        out.append(ind("ctx.internal_only", "Only internal network activity observed", "LOW", "context",
                       f"{len(internal)} connection(s) by this process, all to internal addresses.", rule="C3",
                       kind="context", weight=0.25))
    dept = ((c["user"] or {}).get("department") or "").lower()
    if out and dept in ("it operations", "it", "security"):
        out.append(ind("ctx.it_account", "Account belongs to IT operations", "LOW", "context",
                       f"{a.get('username')} is in {c['user']['department']}.", rule="C4", kind="context", weight=0.15))
    return out


def rule_usual_host(c):                                      # C5
    if c["usual_host"] and any(i["key"].startswith("auth.bruteforce.") and "HIGH" != i["severity"] for i in c["found"]):
        return [ind("ctx.usual_host", "User regularly logs on to this host", "LOW", "context",
                    f"{c['alert'].get('username')} has {c['usual_host']} earlier successful logons on {c['alert'].get('host')}.",
                    rule="C5", kind="context", weight=0.25)]
    return []


RULES = [rule_command_flags, rule_ps_bypass_external, rule_auth_then_process, rule_same_ip, rule_parent_anomaly,
         rule_external_connection, rule_threat_intel, rule_related_alerts, rule_first_occurrence, rule_off_hours,
         rule_brute_force, rule_malware, rule_lateral_logon, rule_context, rule_usual_host]


def run_rules(c):
    c["found"] = []
    for rule in RULES:
        c["found"].extend(rule(c))
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return sorted(c["found"], key=lambda i: (i["kind"] == "context", order[i["severity"]]))


def compute_priority(alert_severity, indicators, settings):
    """Noisy-OR heuristic: independent risk indicators accumulate, threat intel is capped, context mitigates."""
    keep = 1 - PRIOR[alert_severity]
    breakdown = [{"title": f"Detection severity {alert_severity}", "effect": f"+{PRIOR[alert_severity]:.2f}"}]
    ti_keep = 1.0
    for i in indicators:
        if i["kind"] != "risk":
            continue
        if i["supporting"]:
            ti_keep *= 1 - i["weight"]
            continue
        keep *= 1 - i["weight"]
        breakdown.append({"title": i["title"], "effect": f"+{i['weight']:.2f}"})
    cap = min(0.30, 1 - ti_keep)
    if cap:
        keep *= 1 - cap
        breakdown.append({"title": "Threat intelligence (supporting, capped)", "effect": f"+{cap:.2f}"})
    risk = 1 - keep
    for i in indicators:
        if i["kind"] == "context":
            risk *= 1 - i["weight"]
            breakdown.append({"title": i["title"], "effect": f"-{i['weight']:.2f}"})
    score = int(round(risk * 100))
    label = ("VERY HIGH" if score >= settings["priority_very_high"] else "HIGH" if score >= settings["priority_high"]
             else "MEDIUM" if score >= settings["priority_medium"] else "LOW")
    return {"score": score, "label": label, "method": "noisy-OR heuristic over rule indicators",
            "note": "Heuristic aid for ordering work - NOT a verdict. The analyst decides.", "breakdown": breakdown}
