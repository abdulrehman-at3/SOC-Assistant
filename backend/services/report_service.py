"""Investigation reports (spec section 30): structured report + PDF / JSON / CSV export."""
import csv
import io
import json
from xml.sax.saxutils import escape

from ..config import VERSION
from ..models.constants import VERDICT_LABELS
from ..utils import now_iso
from .investigation_service import list_evidence, list_notes

SEV_HEX = {"CRITICAL": "#C62840", "HIGH": "#D9661F", "MEDIUM": "#B58A00", "LOW": "#2E8B57"}


def build_report(db, case, workspace, user):
    alert = db.one("SELECT * FROM alerts WHERE alert_id = ?", (case["alert_id"],))
    verdict_by = db.one("SELECT full_name FROM analysts WHERE id = ?", (case["verdict_by"],)) if case.get("verdict_by") else None
    cmd = workspace["command_analysis"]
    return {
        "report": {"title": "SOCAssist Investigation Report", "generated_at": now_iso(), "generated_by": user["full_name"],
                   "version": VERSION, "timezone": "UTC"},
        "case": {"case_id": case["case_id"], "status": case["status"], "severity": case["severity"],
                 "analyst": case["analyst_name"], "created_at": case["created_at"], "updated_at": case["updated_at"],
                 "closed_at": case["closed_at"]},
        "summary": {"alert_title": alert["title"], "severity": alert["severity"], "host": alert["host"],
                    "user": alert["username"], "source_ip": alert["source_ip"], "destination_ip": alert["destination_ip"]},
        "alert": {k: alert[k] for k in ("alert_id", "title", "description", "severity", "detection_rule", "category",
                                        "timestamp", "source_ip", "destination_ip", "host", "username", "process",
                                        "command_line", "event_id", "log_source", "mitre_technique")},
        "priority": workspace["priority"],
        "rules_triggered": workspace["rules_triggered"],
        "indicators": [{k: i[k] for k in ("key", "title", "severity", "kind", "description", "rule", "source", "timestamp")}
                       for i in workspace["indicators"]],
        "process": workspace["process"],
        "command_analysis": {"flags": [{k: f[k] for k in ("title", "severity", "matched", "source")} for f in cmd["flags"]],
                             "decoded_command": cmd["decoded"], "urls": cmd["urls"]},
        "evidence": [{k: e[k] for k in ("evidence_type", "severity", "description", "source", "timestamp", "added_by_name", "created_at")}
                     for e in list_evidence(db, case["id"])],
        "timeline": [{k: t[k] for k in ("timestamp", "type", "title", "detail", "severity", "key")} for t in workspace["timeline"]],
        "related": {
            "alerts": [{k: r[k] for k in ("alert_id", "title", "severity", "status", "timestamp", "host", "matched_on")}
                       for r in workspace["related_alerts"][:25]],
            "authentication": [{k: e[k] for k in ("timestamp", "username", "source_ip", "host", "auth_type", "status", "event_id")}
                               for e in workspace["authentication"][:40]],
            "network": [{k: e[k] for k in ("timestamp", "source_ip", "destination_ip", "port", "protocol", "domain", "process", "status")}
                        for e in workspace["network"][:40]],
        },
        "threat_intelligence": [{k: t[k] for k in ("indicator", "type", "reputation", "confidence", "abuse_reports", "labels", "source", "note")}
                                for t in workspace["threat_intel"]],
        "mitre": [{"id": m["id"], "name": m["name"], "tactic": m["tactic"], "because": m["because"]} for m in workspace["mitre"]],
        "findings": case["findings"],
        "notes": [{"author": n["author_name"], "created_at": n["created_at"], "note": n["note"], "edited": n["edited"]}
                  for n in list_notes(db, case["id"])],
        "recommended_actions": case["recommended_actions"],
        "action_notes": case["action_notes"],
        "verdict": {"value": case["verdict"], "label": VERDICT_LABELS.get(case["verdict"], "Not yet assigned by the analyst"),
                    "note": case["verdict_note"], "set_by": (verdict_by or {}).get("full_name"), "set_at": case["verdict_at"]},
        "analyst": case["analyst_name"],
        "investigation_date": (case["created_at"] or "")[:10],
    }


def json_text(report):
    return json.dumps(report, indent=2, default=str)


def _csv_safe(value):
    """Neutralise spreadsheet formula injection (=, +, -, @ at the start of a cell)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def csv_text(report):
    out = io.StringIO()
    w = csv.writer(out, quoting=csv.QUOTE_ALL)
    w.writerow(["section", "timestamp", "type", "severity", "source", "description"])

    def row(section, ts="", typ="", sev="", src="", desc=""):
        w.writerow([_csv_safe(x) for x in (section, ts, typ, sev, src, desc)])

    c, s = report["case"], report["summary"]
    for label, val in (("Case ID", c["case_id"]), ("Alert", s["alert_title"]), ("Severity", s["severity"]), ("Host", s["host"]),
                       ("User", s["user"]), ("Source IP", s["source_ip"]), ("Status", c["status"]), ("Analyst", c["analyst"]),
                       ("Priority score (heuristic)", f"{report['priority']['score']} {report['priority']['label']}")):
        row("summary", typ=label, desc=val)
    for e in report["evidence"]:
        row("evidence", e["timestamp"] or "", e["evidence_type"], e["severity"] or "", e["source"] or "", e["description"])
    for i in report["indicators"]:
        row("indicator", i["timestamp"] or "", i["kind"], i["severity"], i["source"], f"{i['title']} - {i['description']}")
    for t in report["timeline"]:
        row("timeline", t["timestamp"], t["type"], t["severity"] or "", "", f"{t['title']} - {t['detail']}")
    for m in report["mitre"]:
        row("mitre", typ=m["tactic"], desc=f"{m['id']} {m['name']} ({'; '.join(m['because'])})")
    for n in report["notes"]:
        row("note", n["created_at"], "note", "", n["author"], n["note"])
    row("findings", desc=report["findings"])
    row("recommended_action", desc="; ".join(report["recommended_actions"]) + (" | " + report["action_notes"] if report["action_notes"] else ""))
    row("verdict", report["verdict"]["set_at"] or "", report["verdict"]["value"] or "UNASSIGNED", "", report["verdict"]["set_by"] or "",
        report["verdict"]["note"] or report["verdict"]["label"])
    return out.getvalue()


# ---- PDF ------------------------------------------------------------------------------------------
def pdf_bytes(report):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    base = getSampleStyleSheet()
    st = {
        "title": ParagraphStyle("t", parent=base["Title"], fontName="Helvetica-Bold", fontSize=20, alignment=0, textColor=colors.HexColor("#0F1B2D"), spaceAfter=2),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=colors.HexColor("#0F1B2D"), spaceBefore=10, spaceAfter=2),
        "body": ParagraphStyle("b", parent=base["BodyText"], fontName="Helvetica", fontSize=9, leading=12),
        "cell": ParagraphStyle("c", parent=base["BodyText"], fontName="Helvetica", fontSize=8, leading=10),
        "th": ParagraphStyle("th", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.white),
        "mono": ParagraphStyle("m", parent=base["BodyText"], fontName="Courier", fontSize=7.5, leading=9.5, wordWrap="CJK", backColor=colors.HexColor("#F1F4F8"), borderPadding=3),
        "muted": ParagraphStyle("mu", parent=base["BodyText"], fontName="Helvetica-Oblique", fontSize=8, textColor=colors.HexColor("#5B6B7F")),
    }

    def p(text, style="cell"):
        return Paragraph(escape("-" if text in (None, "") else str(text)), st[style])

    def sev(text):
        text = text or ""
        return Paragraph(f'<font color="{SEV_HEX.get(text, "#44546A")}"><b>{escape(text or "-")}</b></font>', st["cell"])

    def section(title):
        return [Paragraph(escape(title), st["h2"]), HRFlowable(width="100%", thickness=0.8, color=colors.HexColor("#3EA6FF"), spaceAfter=4)]

    def table(header, rows, widths):
        data = [[Paragraph(escape(h), st["th"]) for h in header]] + rows
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2A3A")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#C5CDD8")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F6F8FB")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        return t

    def kv(pairs):
        t = Table([[p(k), p(v)] for k, v in pairs], colWidths=[38 * mm, 136 * mm])
        t.setStyle(TableStyle([("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#DDE3EA")),
                               ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        return t

    c, s, a = report["case"], report["summary"], report["alert"]
    story = [Paragraph("SOCAssist Investigation Report", st["title"]),
             Paragraph(f'Case <b>{escape(c["case_id"])}</b> &nbsp;|&nbsp; Status {escape(c["status"])} &nbsp;|&nbsp; Severity '
                       f'<font color="{SEV_HEX.get(c["severity"], "#333")}"><b>{escape(c["severity"])}</b></font>', st["body"]), Spacer(1, 4)]
    story.append(kv([("Alert", s["alert_title"]), ("Host", s["host"]), ("User", s["user"]), ("Source IP", s["source_ip"]),
                     ("Destination IP", s["destination_ip"]), ("Analyst", c["analyst"]), ("Investigation date", report["investigation_date"])]))

    story += section("Alert Summary")
    story.append(kv([("Alert ID", a["alert_id"]), ("Detection rule", a["detection_rule"]), ("Category", a["category"]),
                     ("Event time (UTC)", a["timestamp"]), ("Log source", a["log_source"]), ("Event ID", a["event_id"]),
                     ("Process", a["process"]), ("MITRE (rule)", a["mitre_technique"]), ("Description", a["description"])]))
    if a["command_line"]:
        story += [Spacer(1, 3), Paragraph("Command line", st["muted"]), Paragraph(escape(a["command_line"]), st["mono"])]
    dec = report["command_analysis"]["decoded_command"]
    if dec:
        story += [Spacer(1, 3), Paragraph("Decoded -EncodedCommand payload (static decode - never executed)", st["muted"]),
                  Paragraph(escape(dec), st["mono"])]

    pr = report["priority"]
    story += section("Risk Indicators")
    story.append(Paragraph(f"Investigation priority score: <b>{pr['score']}/100 ({escape(pr['label'])})</b> - heuristic aid for ordering "
                           "work, not a verdict. The final decision belongs to the analyst.", st["body"]))
    story.append(Spacer(1, 3))
    story.append(table(["Severity", "Indicator", "Detail", "Rule"],
                       [[sev(i["severity"] if i["kind"] == "risk" else "LOW"),
                         p(("(mitigating) " if i["kind"] == "context" else "") + i["title"]), p(i["description"]), p(i["rule"])]
                        for i in report["indicators"]] or [[p("-")] * 4], [20, 46, 92, 16]))

    story += section("Evidence")
    story.append(table(["Type", "Severity", "Evidence", "Source", "Added by"],
                       [[p(e["evidence_type"]), sev(e["severity"]), p(e["description"]), p(e["source"]), p(e["added_by_name"])]
                        for e in report["evidence"]] or [[p("No evidence has been selected yet."), p(""), p(""), p(""), p("")]],
                       [24, 18, 84, 26, 22]))

    story += section("Timeline (UTC)")
    story.append(table(["Time", "Type", "Event"],
                       [[p(t["timestamp"].replace("T", " ")), p(t["type"]), p(f"{t['title']} - {t['detail']}" if t["detail"] else t["title"])]
                        for t in report["timeline"]], [34, 26, 114]))

    story += section("Related Events")
    story.append(table(["Alert", "Severity", "Title", "Host", "Matched on"],
                       [[p(r["alert_id"]), sev(r["severity"]), p(r["title"]), p(r["host"]), p(", ".join(r["matched_on"]))]
                        for r in report["related"]["alerts"]] or [[p("No related alerts found."), p(""), p(""), p(""), p("")]],
                       [22, 20, 72, 34, 26]))
    story.append(Spacer(1, 4))
    story.append(Paragraph(f"Authentication events in scope: {len(report['related']['authentication'])} &nbsp;|&nbsp; "
                           f"Network events in scope: {len(report['related']['network'])} (full detail in the JSON export).", st["muted"]))

    story += section("Threat Intelligence (supporting evidence only)")
    story.append(table(["Indicator", "Reputation", "Confidence", "Reports", "Source"],
                       [[p(t["indicator"]), p(t["reputation"]), p(t["confidence"]), p(t["abuse_reports"]), p(t["source"])]
                        for t in report["threat_intelligence"]] or [[p("No external indicators."), p(""), p(""), p(""), p("")]],
                       [60, 30, 26, 22, 36]))

    story += section("MITRE ATT&CK Mapping")
    story.append(table(["Technique", "Tactic", "Based on"],
                       [[p(f"{m['id']} {m['name']}"), p(m["tactic"]), p("; ".join(m["because"]))] for m in report["mitre"]]
                       or [[p("No techniques mapped."), p(""), p("")]], [66, 32, 76]))

    story += section("Analyst Findings")
    story.append(Paragraph(escape(report["findings"] or "No findings recorded yet.").replace("\n", "<br/>"), st["body"]))
    story += section("Analyst Notes")
    if report["notes"]:
        for n in report["notes"]:
            story.append(Paragraph(f"<b>{escape(n['author'])}</b> - {escape(n['created_at'].replace('T', ' '))}"
                                   f"{' (edited)' if n['edited'] else ''}<br/>{escape(n['note']).replace(chr(10), '<br/>')}", st["body"]))
            story.append(Spacer(1, 3))
    else:
        story.append(Paragraph("No notes recorded.", st["body"]))
    story += section("Recommended Action")
    acts = report["recommended_actions"]
    story.append(Paragraph(escape("; ".join(acts)) if acts else "No action recorded yet.", st["body"]))
    if report["action_notes"]:
        story.append(Paragraph(escape(report["action_notes"]), st["body"]))
    v = report["verdict"]
    story += section("Final Verdict")
    story.append(Paragraph(f"<b>{escape(v['label'])}</b>" + (f" - set by {escape(v['set_by'])} on {escape((v['set_at'] or '').replace('T', ' '))}" if v["set_by"] else ""), st["body"]))
    if v["note"]:
        story.append(Paragraph(escape(v["note"]), st["body"]))
    story += [Spacer(1, 10), HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#C5CDD8")),
              kv([("Analyst", report["analyst"]), ("Investigation date", report["investigation_date"]),
                  ("Report generated", report["report"]["generated_at"].replace("T", " ") + " UTC by " + report["report"]["generated_by"])])]

    def decorate(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#5B6B7F"))
        canvas.drawString(18 * mm, 10 * mm, f"SOCAssist v{report['report']['version']}  |  CONFIDENTIAL - SOC INVESTIGATION RECORD  |  {c['case_id']}")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                      title=f"{c['case_id']} - SOCAssist Investigation Report", author="SOCAssist").build(
        story, onFirstPage=decorate, onLaterPages=decorate)
    return buf.getvalue()
