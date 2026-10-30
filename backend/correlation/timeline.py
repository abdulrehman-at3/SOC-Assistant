"""Investigation timeline: merge authentication, process, network and alert events chronologically."""
from ..utils import parse_ts

TYPE_ORDER = {"authentication": 0, "process": 1, "network": 2, "alert": 3, "alert_generated": 4}


def build_timeline(alert, auth, nodes, network, related, window):
    t0 = parse_ts(alert["timestamp"])
    w0, w1 = window
    events = []

    def add(ts, etype, title, detail="", severity=None, key=False, suspicious=False, refs=None):
        events.append({"timestamp": ts, "type": etype, "title": title, "detail": detail, "severity": severity,
                       "key": key, "suspicious": suspicious, "refs": refs or {},
                       "offset_seconds": int((parse_ts(ts) - t0).total_seconds())})

    for e in auth:
        ok = e["status"] == "SUCCESS"
        add(e["timestamp"], "authentication",
            f"{'Successful' if ok else 'Failed'} logon ({e['auth_type'] or 'unknown type'})",
            f"{e['username'] or '?'} from {e['source_ip'] or '?'} on {e['host'] or '?'}"
            + (f" - {e['failure_reason']}" if e.get("failure_reason") else "") + f" [event {e['event_id']}]",
            suspicious=not ok, refs={"user": e["username"], "ip": e["source_ip"]})
    for n in nodes:
        if w0 <= parse_ts(n["timestamp"]) <= w1:
            add(n["timestamp"], "process", f"{n['name']} started (PID {n['pid']})",
                f"Parent {n.get('parent') or n.get('parent_name') or '?'} | user {n.get('user') or '?'} | "
                f"{(n.get('command_line') or '')[:160]}",
                key=n["is_alert"], suspicious=bool(n["suspicious"]), refs={"pid": n["pid"]})
    for e in network:
        ext = e["external"]
        add(e["timestamp"], "network", f"{'External' if ext else 'Internal'} connection ({e['status'] or 'seen'})",
            f"{e['process'] or 'unknown process'} -> {e['destination_ip']}:{e['port']}"
            + (f" ({e['domain']})" if e.get("domain") else ""), suspicious=ext,
            refs={"ip": e["destination_ip"], "pid": e.get("pid")})
    for r in related:
        if w0 <= parse_ts(r["timestamp"]) <= w1:
            add(r["timestamp"], "alert", f"Related alert: {r['title']}", f"{r['alert_id']} on {r['host'] or '?'}",
                severity=r["severity"], refs={"alert_id": r["alert_id"]})
    add(alert.get("created_at") or alert["timestamp"], "alert_generated", f"Security alert generated: {alert['title']}",
        f"{alert['alert_id']} | {alert.get('detection_rule') or 'detection rule n/a'}", severity=alert["severity"],
        key=True, refs={"alert_id": alert["alert_id"]})
    events.sort(key=lambda e: (e["timestamp"], TYPE_ORDER.get(e["type"], 9)))
    return events
