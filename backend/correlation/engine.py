"""Evidence correlation engine - the core of SOCAssist.

Alert -> entity extraction -> evidence collection -> correlation rules -> timeline / indicators /
MITRE mapping / graph. Everything is recomputed from raw telemetry so the workspace is always fresh.
The engine produces *indicators and a heuristic priority*, never a verdict.
"""
from datetime import timedelta

from ..models.constants import SEV_RANK
from ..utils import classify_ip, iso, parse_ts
from .command_analysis import analyze
from .entities import extract_entities
from .graph import build_graph
from .mitre import split_ids, technique
from .process_tree import build_tree, find_alert_process, flatten, parent_child_anomaly
from .profiles import host_profile, ip_profile, user_profile
from .rules import REMOTE_TYPES, RULES_INFO, compute_priority, run_rules
from .timeline import build_timeline

TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion",
           "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
           "Exfiltration", "Impact", "Unknown"]


def _clean(events):
    return [{k: v for k, v in e.items() if k != "_dt"} for e in events]


def _load_auth(db, a, w0, w1):
    conds, params = [], [iso(w0), iso(w1)]
    for col, key in (("username", "username"), ("host", "host"), ("source_ip", "source_ip")):
        if a.get(key):
            conds.append(f"{col} = ?")
            params.append(a[key])
    if not conds:
        return []
    rows = db.all("SELECT * FROM authentication_events WHERE timestamp BETWEEN ? AND ? AND (" + " OR ".join(conds) +
                  ") ORDER BY timestamp", params)
    for e in rows:
        e["_dt"] = parse_ts(e["timestamp"])
        e["matched_on"] = [n for n, col, key in (("user", "username", "username"), ("host", "host", "host"),
                                                 ("ip", "source_ip", "source_ip")) if a.get(key) and e[col] == a[key]]
        e["external_source"] = classify_ip(e["source_ip"])["external"] if e["source_ip"] else False
    return rows


def _load_network(db, a, w0, w1):
    conds, params = [], [iso(w0), iso(w1)]
    for key in ("host", "username"):
        if a.get(key):
            conds.append(f"{key} = ?")
            params.append(a[key])
    if a.get("source_ip"):
        conds.append("source_ip = ?")
        params.append(a["source_ip"])
    if not conds:
        return []
    rows = db.all("SELECT * FROM network_events WHERE timestamp BETWEEN ? AND ? AND (" + " OR ".join(conds) +
                  ") ORDER BY timestamp", params)
    for e in rows:
        e["external"] = classify_ip(e["destination_ip"])["external"] if e["destination_ip"] else False
        e["direction"] = "inbound" if (e["source_ip"] and classify_ip(e["source_ip"])["external"]) else "outbound"
    return rows


def _related_alerts(db, a, ip_keys, days):
    ts = parse_ts(a["timestamp"])
    conds, params = [], [a["alert_id"], iso(ts - timedelta(days=days)), iso(ts + timedelta(days=days))]
    for col, key in (("host", "host"), ("username", "username")):
        if a.get(key):
            conds.append(f"{col} = ?")
            params.append(a[key])
    if ip_keys:
        marks = ",".join("?" * len(ip_keys))
        conds.append(f"source_ip IN ({marks}) OR destination_ip IN ({marks})")
        params += ip_keys + ip_keys
    if not conds:
        return []
    rows = db.all(
        "SELECT a.alert_id, a.title, a.severity, a.status, a.timestamp, a.host, a.username, a.source_ip, "
        "a.destination_ip, a.detection_rule, (SELECT case_id FROM investigations i WHERE i.alert_id = a.alert_id "
        "ORDER BY i.id DESC LIMIT 1) AS case_id FROM alerts a WHERE a.alert_id != ? AND a.timestamp BETWEEN ? AND ? "
        "AND (" + " OR ".join(conds) + ") ORDER BY a.timestamp", params)
    t0 = ts
    for r in rows:
        r["matched_on"] = [n for n, ok in (("host", a.get("host") and r["host"] == a["host"]),
                                           ("user", a.get("username") and r["username"] == a["username"]),
                                           ("ip", r["source_ip"] in ip_keys or r["destination_ip"] in ip_keys)) if ok]
        r["delta_minutes"] = round((parse_ts(r["timestamp"]) - t0).total_seconds() / 60, 1)
    rows.sort(key=lambda r: abs(r["delta_minutes"]))
    return rows[:50]


def _map_mitre(alert, cmd, indicators):
    found = {}

    def add(tid, why):
        d = found.setdefault(tid, {**technique(tid), "because": []})
        if why not in d["because"]:
            d["because"].append(why)

    for tid in split_ids(alert.get("mitre_technique")):
        add(tid, "Mapped by the detection rule that raised the alert")
    for f in cmd["flags"]:
        for tid in f["techniques"]:
            add(tid, f["title"])
    for i in indicators:
        if i["kind"] == "risk":
            for tid in i["techniques"]:
                add(tid, i["title"])
    return sorted(found.values(), key=lambda d: (TACTICS.index(d["tactic"]) if d["tactic"] in TACTICS else 99, d["id"]))


def build_workspace(db, alert, settings, ti):
    ts = parse_ts(alert["timestamp"])
    w0 = ts - timedelta(minutes=settings["window_before_min"])
    w1 = ts + timedelta(minutes=settings["window_after_min"])
    ent = extract_entities(alert)

    # ---- evidence collection -------------------------------------------------------------
    proc = find_alert_process(db, alert)
    cmd = analyze(alert.get("command_line") or (proc or {}).get("command_line") or "",
                  alert.get("process") or (proc or {}).get("process_name"))
    auth = _load_auth(db, alert, w0, w1)
    network = _load_network(db, alert, w0, w1)
    tree = build_tree(db, proc, network) if proc else None
    nodes = flatten(tree["root"]) if tree else []
    alert_node = next((n for n in nodes if n["is_alert"]), None)
    anomaly = (parent_child_anomaly(alert_node.get("parent"), alert_node["name"], alert_node.get("command_line"))
               if alert_node else None)

    tree_pids = {n["pid"] for n in nodes}
    tree_names = {n["name"].lower() for n in nodes}
    attributed = []
    for e in network:
        if nodes:
            ok = (e.get("pid") in tree_pids) or (not e.get("pid") and (e.get("process") or "").lower() in tree_names)
        else:
            ok = bool(alert.get("process")) and (e.get("process") or "").lower() == alert["process"].lower()
        if ok:
            attributed.append(e)
    external_conns = [e for e in attributed if e["external"] and e["timestamp"] >= iso(ts - timedelta(minutes=1))]

    src, dst = alert.get("source_ip"), alert.get("destination_ip")
    ip_keys = [ip for ip in (src,) if ip]
    if dst and classify_ip(dst)["external"]:
        ip_keys.append(dst)
    related = _related_alerts(db, alert, ip_keys, settings["related_alert_days"])
    ip_alerts = [r for r in related if "ip" in r["matched_on"]]

    # threat intelligence (supporting evidence only)
    ti_targets = [ip for ip in (src, dst) if ip and classify_ip(ip)["external"]]
    ti_targets += [e["destination_ip"] for e in network if e["external"]][:8]
    ti_targets += [e["source_ip"] for e in auth if e["external_source"]][:4]
    ti_targets += [e["domain"] for e in attributed if e.get("domain")][:6] + ent["iocs"]["domains"]
    ti_results = {}
    for target in dict.fromkeys(t for t in ti_targets if t):
        ti_results[target] = ti.lookup(target)

    host_ip = (db.one("SELECT ip_address FROM hosts WHERE hostname = ?", (alert.get("host"),)) or {}).get("ip_address")
    remote_logons = []
    for e in auth:
        if (e["status"] == "SUCCESS" and e["host"] == alert.get("host") and e["auth_type"] in REMOTE_TYPES
                and e["source_ip"] and e["source_ip"] != host_ip and classify_ip(e["source_ip"])["internal"]
                and e["_dt"] <= ts):
            others = db.all("SELECT alert_id, title, severity, host FROM alerts WHERE (source_ip = ? OR destination_ip = ?) "
                            "AND alert_id != ?", (e["source_ip"], e["source_ip"], alert["alert_id"]))
            if others:
                remote_logons.append({"event": e, "alerts": others})

    first_for_user = False
    if alert.get("process") and alert.get("username"):
        first_for_user = db.val("SELECT COUNT(*) FROM processes WHERE user = ? AND lower(process_name) = lower(?) "
                                "AND timestamp < ? AND id != ?",
                                (alert["username"], alert["process"], iso(ts), (proc or {}).get("id", 0)), 0) == 0
    usual_host = db.val("SELECT COUNT(*) FROM authentication_events WHERE username = ? AND host = ? AND status = 'SUCCESS' "
                        "AND timestamp < ?", (alert.get("username"), alert.get("host"), iso(w0)), 0) if alert.get("username") else 0

    user = user_profile(db, alert.get("username"), settings, alert["timestamp"])
    host = host_profile(db, alert.get("host"), settings, alert["timestamp"])

    # ---- correlation ---------------------------------------------------------------------
    ctx = {"alert": alert, "settings": settings, "ts": ts, "cmd": cmd, "proc": proc, "alert_node": alert_node,
           "anomaly": anomaly, "user": user, "host": host, "auth": auth, "network": network,
           "external_conns": external_conns, "related": related, "ip_alerts": ip_alerts, "ip_keys": ip_keys,
           "ti": ti_results, "first_for_user": first_for_user, "usual_host": usual_host,
           "remote_logons": remote_logons}
    indicators = run_rules(ctx)
    priority = compute_priority(alert["severity"], indicators, settings)
    mitre = _map_mitre(alert, cmd, indicators)

    # ---- presentation structures -----------------------------------------------------------
    timeline_net = [e for e in network if e in attributed or e["external"]][:30]
    timeline = build_timeline(alert, auth, nodes, timeline_net, related, (w0, w1))
    logged_on = any(e["status"] == "SUCCESS" and e["username"] == alert.get("username") for e in auth)
    graph = build_graph(alert, nodes, ti_results, related, logged_on)
    src_profile = ip_profile(db, src, ti, alert["timestamp"]) if src else None
    dst_profile = ip_profile(db, dst, ti, alert["timestamp"]) if dst and classify_ip(dst)["external"] else None
    if host:
        host["suspicious_activity"] = [i["title"] for i in indicators if i["kind"] == "risk" and
                                       SEV_RANK[i["severity"]] >= 2 and i["category"] in ("process", "network")][:8] \
            or host["suspicious_activity"]
    process_info = None
    if proc or alert.get("process"):
        p = proc or {}
        process_info = {"found": bool(proc), "name": p.get("process_name") or alert.get("process"), "pid": p.get("pid"),
                        "parent_name": p.get("parent_process"), "parent_pid": p.get("parent_pid"),
                        "command_line": p.get("command_line") or alert.get("command_line"),
                        "user": p.get("user") or alert.get("username"), "start_time": p.get("timestamp") or alert["timestamp"],
                        "host": alert.get("host")}
    triggered = sorted({i["rule"] for i in indicators if i["rule"]})
    return {
        "window": {"from": iso(w0), "to": iso(w1)},
        "entities": ent,
        "user": user, "host": host, "source_ip": src_profile, "destination_ip": dst_profile,
        "process": process_info, "command_analysis": cmd,
        "process_tree": tree, "authentication": _clean(auth), "network": _clean(network),
        "related_alerts": related, "timeline": timeline, "indicators": indicators, "priority": priority,
        "rules_triggered": [{"id": r, "name": RULES_INFO[r]} for r in triggered],
        "mitre": mitre, "threat_intel": list(ti_results.values()), "graph": graph,
    }
