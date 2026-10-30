"""Process investigation: locate the alerting process and build its parent/child tree."""
import re
from datetime import timedelta

from ..utils import iso, parse_ts
from .command_analysis import analyze

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "visio.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe"}
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                "rundll32.exe", "regsvr32.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe"}
REMOTE_EXEC = {"psexesvc.exe", "wmiprvse.exe", "winrshost.exe"}
PROXY_EXEC = {"rundll32.exe", "regsvr32.exe", "mshta.exe"}
USER_PATH = re.compile(r"(?i)\\(?:downloads|temp|appdata|users\\public)\\")


def exe_path(command_line):
    """Executable path = first token of the command line (quoted or not)."""
    m = re.match(r'\s*"([^"]+)"|\s*(\S+)', command_line or "")
    return (m.group(1) or m.group(2)) if m else ""


def parent_child_anomaly(parent, child, child_cmd=""):
    """Return (description, severity, techniques) when the pair is unusual, else None."""
    p, c = (parent or "").lower(), (child or "").lower()
    if p in OFFICE and c in SCRIPT_HOSTS:
        return ("Office application spawned a script interpreter", "MEDIUM", ["T1204.002", "T1566.001"])
    if (p in OFFICE or p in BROWSERS) and c not in SCRIPT_HOSTS and USER_PATH.search(exe_path(child_cmd)):
        return ("Mail/Office/browser process launched an executable from a user-writable path",
                "MEDIUM", ["T1204.002"])
    if p in REMOTE_EXEC and (c in SCRIPT_HOSTS or c.startswith("procdump")):
        return ("Remote-execution service spawned a shell or tool", "MEDIUM", ["T1021.002"])
    if p in {"powershell.exe", "pwsh.exe"} and c in PROXY_EXEC:
        return ("Script interpreter spawned a proxy-execution binary", "MEDIUM", ["T1218.011"])
    return None


def find_alert_process(db, alert):
    """Find the process record that triggered the alert (same host/name, closest in time)."""
    if not (alert.get("host") and alert.get("process")):
        return None
    ts = parse_ts(alert["timestamp"])
    rows = db.all(
        "SELECT * FROM processes WHERE host = ? AND lower(process_name) = lower(?) "
        "AND timestamp BETWEEN ? AND ? ORDER BY timestamp",
        (alert["host"], alert["process"], iso(ts - timedelta(minutes=5)), iso(ts + timedelta(minutes=2))))
    if not rows:
        return None
    cl = alert.get("command_line")
    return min(rows, key=lambda r: (0 if cl and r["command_line"] == cl else 1,
                                    abs((parse_ts(r["timestamp"]) - ts).total_seconds())))


def _ancestors(db, proc):
    chain, seen, cur = [proc], {proc["id"]}, proc
    for _ in range(12):
        if not cur.get("parent_pid"):
            break
        parent = db.one("SELECT * FROM processes WHERE host = ? AND pid = ? AND timestamp <= ? "
                        "ORDER BY timestamp DESC LIMIT 1", (cur["host"], cur["parent_pid"], cur["timestamp"]))
        if not parent or parent["id"] in seen:
            break
        chain.insert(0, parent)
        seen.add(parent["id"])
        cur = parent
    return chain


def _node(db, p, alert_id, net, on_path, depth=0):
    cmd = analyze(p.get("command_line") or "", p["process_name"])
    conns = [{"timestamp": n["timestamp"], "destination_ip": n["destination_ip"], "port": n["port"],
              "domain": n.get("domain"), "status": n.get("status"), "external": n.get("external", False)}
             for n in net if n.get("host") == p["host"] and
             ((n.get("pid") and n["pid"] == p["pid"]) or
              (not n.get("pid") and (n.get("process") or "").lower() == p["process_name"].lower()))]
    kids = []
    if depth < 8:
        if on_path:       # ancestors: keep only the branch that leads to the alerting process
            kids = [on_path[0]] if on_path else []
        else:
            kids = db.all("SELECT * FROM processes WHERE host = ? AND parent_pid = ? AND timestamp >= ? "
                          "AND id != ? ORDER BY timestamp", (p["host"], p["pid"], p["timestamp"], p["id"]))
    return {"id": p["id"], "pid": p["pid"], "ppid": p.get("parent_pid"), "name": p["process_name"],
            "parent_name": p.get("parent_process"), "command_line": p.get("command_line"), "user": p.get("user"),
            "timestamp": p["timestamp"], "is_alert": p["id"] == alert_id,
            "flags": [f["title"] for f in cmd["flags"]],
            "suspicious": any(f["severity"] in ("HIGH", "CRITICAL") for f in cmd["flags"]),
            "anomaly": None, "network": conns[:6], "network_count": len(conns), "_kids": kids}


def build_tree(db, proc, net):
    """Return {root, path, alert_pid}. Ancestors show only the path to the alert; descendants are complete."""
    chain = _ancestors(db, proc)
    root_proc = chain[0]
    cache = {}

    def build(p, depth, path_rest):
        n = _node(db, p, proc["id"], net, path_rest, depth)
        kids = n.pop("_kids")
        out = []
        if path_rest:                       # still walking down the ancestor chain
            nxt = path_rest[0]
            out = [build(nxt, depth + 1, path_rest[1:])]
        else:
            for k in kids:
                if k["id"] in cache:
                    continue
                cache[k["id"]] = True
                out.append(build(k, depth + 1, []))
        n["children"] = out
        for c in out:
            c["anomaly"] = parent_child_anomaly(n["name"], c["name"], c.get("command_line"))
            if c["anomaly"]:
                c["suspicious"] = True
        return n

    root = build(root_proc, 0, chain[1:])
    return {"root": root, "path": [c["process_name"] for c in chain], "alert_pid": proc["pid"]}


def flatten(node, out=None, parent=None):
    out = [] if out is None else out
    out.append({**{k: v for k, v in node.items() if k != "children"}, "parent": parent})
    for c in node["children"]:
        flatten(c, out, node["name"])
    return out
