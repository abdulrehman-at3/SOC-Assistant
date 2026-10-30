"""Evidence graph (spec section 40): entities as nodes, relationships as edges."""


def build_graph(alert, nodes, ti, related, user_logged_on):
    g_nodes, g_edges, ids = [], [], set()

    def node(nid, ntype, label, sub=None, risk=None):
        if nid not in ids:
            ids.add(nid)
            g_nodes.append({"id": nid, "type": ntype, "label": label, "sub": sub, "risk": risk})
        return nid

    def edge(a, b, label):
        if a in ids and b in ids and not any(e["from"] == a and e["to"] == b for e in g_edges):
            g_edges.append({"from": a, "to": b, "label": label})

    aid = node("alert:" + alert["alert_id"], "alert", alert["alert_id"], alert["title"], alert["severity"].lower())
    uid = node("user:" + alert["username"], "user", alert["username"]) if alert.get("username") else None
    hid = node("host:" + alert["host"], "host", alert["host"]) if alert.get("host") else None
    if uid:
        edge(uid, aid, "involved in")
    if hid:
        edge(hid, aid, "raised on")
    if uid and hid and user_logged_on:
        edge(uid, hid, "logged on")
    for ip, label in ((alert.get("source_ip"), "source"), (alert.get("destination_ip"), "destination")):
        if ip:
            rep = (ti.get(ip) or {}).get("reputation")
            ext = (ti.get(ip) or {}).get("scope") == "external"
            nid = node("ip:" + ip, "ext_ip" if ext else "ip", ip, rep if ext else None, "malicious" if rep == "malicious" else None)
            edge(nid, aid, label) if label == "source" else edge(aid, nid, label)
    for n in nodes[:12]:
        pid = node(f"proc:{n['pid']}", "process", n["name"], f"PID {n['pid']}", "suspicious" if n["suspicious"] else None)
        if n.get("parent"):
            parent = next((p for p in nodes if p["name"] == n["parent"] and p["pid"] == n.get("ppid")), None)
            if parent:
                edge(f"proc:{parent['pid']}", pid, "spawned")
        if n["is_alert"]:
            edge(aid, pid, "triggered by")
        for c in n["network"]:
            if c["external"]:
                rep = (ti.get(c["destination_ip"]) or {}).get("reputation")
                cid = node("ip:" + c["destination_ip"], "ext_ip", c["destination_ip"], rep,
                           "malicious" if rep == "malicious" else None)
                edge(pid, cid, f"connected :{c['port']}")
                if c.get("domain"):
                    did = node("dom:" + c["domain"], "domain", c["domain"])
                    edge(cid, did, "domain")
    for r in related[:4]:
        rid = node("alert:" + r["alert_id"], "related", r["alert_id"], r["title"], r["severity"].lower())
        edge(rid, aid, "shares " + "/".join(r["matched_on"]))
    return {"nodes": g_nodes, "edges": g_edges}
