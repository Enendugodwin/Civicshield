"""PDF report rendering for CivicShield posture, threat exposure and incidents."""
from __future__ import annotations

import io
import time
from typing import Any, Dict, List
from xml.sax.saxutils import escape


def _safe(value: Any, limit: int = 0) -> str:
    text = "" if value is None else str(value)
    text = text.encode("latin-1", "replace").decode("latin-1")
    text = "".join(ch if ch >= " " or ch in "\n\t" else " " for ch in text)
    return text[:limit] if limit else text


def _styles():
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib import colors
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("CsTitle", parent=base["Title"], fontName="Helvetica-Bold",
                                fontSize=17, leading=21, textColor=colors.HexColor("#0f172a"),
                                alignment=0, spaceAfter=4),
        "sub": ParagraphStyle("CsSub", parent=base["Normal"], fontName="Helvetica",
                              fontSize=8.5, leading=11, textColor=colors.HexColor("#475569"),
                              spaceAfter=10),
        "h2": ParagraphStyle("CsH2", parent=base["Heading2"], fontName="Helvetica-Bold",
                             fontSize=11.5, leading=14, textColor=colors.HexColor("#0f172a"),
                             spaceBefore=10, spaceAfter=5),
        "body": ParagraphStyle("CsBody", parent=base["Normal"], fontName="Helvetica",
                               fontSize=9, leading=12, textColor=colors.HexColor("#1e293b")),
        "small": ParagraphStyle("CsSmall", parent=base["Normal"], fontName="Helvetica",
                                fontSize=7.5, leading=9.5, textColor=colors.HexColor("#475569")),
        "cell": ParagraphStyle("CsCell", parent=base["Normal"], fontName="Helvetica",
                               fontSize=7.5, leading=9.5, textColor=colors.HexColor("#1e293b")),
        "cellb": ParagraphStyle("CsCellB", parent=base["Normal"], fontName="Helvetica-Bold",
                                fontSize=7.5, leading=9.5, textColor=colors.HexColor("#0f172a")),
    }


def _table(data: List[List[Any]], col_widths: List[int], styles):
    from reportlab.lib import colors
    from reportlab.platypus import Paragraph, Table, TableStyle
    rows = []
    for ri, row in enumerate(data):
        cells = []
        for cell in row:
            style = styles["cellb"] if ri == 0 else styles["cell"]
            cells.append(Paragraph(escape(_safe(cell)), style))
        rows.append(cells)
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    return table


def _render(title: str, subtitle: str, story: List[Any]) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    styles = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm,
                            title=_safe(title), author="CivicShield")
    flow: List[Any] = [Paragraph(escape(_safe(title)), styles["title"]),
                       Paragraph(escape(_safe(subtitle)), styles["sub"])]
    flow.extend(story)
    flow.append(Spacer(1, 8))
    flow.append(Paragraph(escape(_safe(
        f"Generated {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())} by CivicShield. "
        "Reports reflect recorded backend evidence; validate before operational use.")), styles["small"]))
    doc.build(flow)
    return buf.getvalue()


def posture_pdf(payload: Dict[str, Any]) -> bytes:
    from reportlab.platypus import Paragraph, Spacer
    styles = _styles()
    story: List[Any] = []
    story.append(Paragraph("Summary", styles["h2"]))
    metrics = [
        ["Metric", "Value"],
        ["Assets", payload.get("assets", 0)],
        ["Findings total", payload.get("findings_total", 0)],
        ["Findings open", payload.get("findings_open", 0)],
        ["Source", payload.get("source", "")],
        ["Simulated", "yes" if payload.get("simulated") else "no"],
    ]
    story.append(_table(metrics, [150, 250], styles))
    services = payload.get("services") or []
    if services:
        story.append(Paragraph("Services", styles["h2"]))
        rows = [["Service", "Zone", "Population served"]]
        for s in services:
            rows.append([s.get("service"), s.get("zone"), s.get("population_served")])
        story.append(_table(rows, [190, 120, 120], styles))
    story.append(Paragraph("Top risks (open findings)", styles["h2"]))
    risks = payload.get("top_risks") or []
    if risks:
        rows = [["Rule / CVE", "Asset", "Priority", "Score", "Workflow"]]
        for r in risks:
            rows.append([r.get("rule_id"), r.get("asset_id"), r.get("priority"),
                         f"{float(r.get('score') or 0):.1f}", r.get("workflow")])
        story.append(_table(rows, [170, 55, 90, 45, 70], styles))
    else:
        story.append(Paragraph("No open findings.", styles["body"]))
    ready = payload.get("recovery_readiness") or []
    if ready:
        story.append(Paragraph("Recovery readiness", styles["h2"]))
        rows = [["Service", "Ready", "Failed criteria"]]
        for s in ready:
            rows.append([s.get("service"), "yes" if s.get("ready") else "no",
                         ", ".join(str(x) for x in (s.get("failed_criteria") or [])) or "—"])
        story.append(_table(rows, [150, 45, 230], styles))
    if payload.get("limitations"):
        story.append(Spacer(1, 6))
        story.append(Paragraph("Limitations: " + _safe(payload["limitations"]), styles["small"]))
    subtitle = (f"Executive posture report · source {payload.get('source', '')} · "
                f"generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(float(payload.get('generated_at') or time.time())))}")
    return _render("CivicShield Executive Posture Report", subtitle, story)


def threats_pdf(payload: Dict[str, Any]) -> bytes:
    from reportlab.platypus import Paragraph
    styles = _styles()
    story: List[Any] = []
    counts = payload.get("counts") or {}
    story.append(Paragraph("Exposure summary", styles["h2"]))
    rows = [["Metric", "Value"]]
    for label, key in (("Total advisories", "total_advisories"),
                       ("Affecting advisories", "affecting_advisories"),
                       ("Critical / high affecting", "crit_high_affecting"),
                       ("Known exploited affecting", "kev_affecting"),
                       ("EPSS >= 10% affecting", "epss_ge_10pct_affecting"),
                       ("EPSS scores cached", "epss_scored"),
                       ("Confirmed assets", "confirmed_assets"),
                       ("Potential assets", "potential_assets")):
        rows.append([label, counts.get(key, 0)])
    story.append(_table(rows, [160, 120], styles))
    story.append(Paragraph("Advisories affecting assets", styles["h2"]))
    advisories = [a for a in (payload.get("advisories") or [])
                  if (a.get("confirmed") or a.get("potential"))]
    advisories.sort(key=lambda a: (0 if str(a.get("severity")).lower() == "critical" else 1,
                                   -len(a.get("confirmed") or []) - len(a.get("potential") or [])))
    if advisories:
        rows = [["Advisory", "Severity", "EPSS", "KEV", "Source", "Title", "Matched assets"]]
        for a in advisories[:120]:
            matches = []
            for m in (a.get("confirmed") or []):
                matches.append(f"{m.get('asset_name') or m.get('asset_id')}:{m.get('package')}")
            for m in (a.get("potential") or []):
                matches.append(f"{m.get('asset_name') or m.get('asset_id')}:{m.get('package')} (potential)")
            epss = f"{float(a.get('epss') or 0) * 100:.1f}%" if a.get("epss") is not None else "—"
            rows.append([a.get("id"), a.get("severity"), epss, "yes" if a.get("known_exploited") else "no",
                         a.get("source") or a.get("source_also") or "",
                         _safe(a.get("title"), 110), _safe("; ".join(matches), 160)])
        story.append(_table(rows, [58, 34, 30, 20, 40, 152, 176], styles))
        if len(advisories) > 120:
            story.append(Paragraph(_safe(f"Showing first 120 of {len(advisories)} affecting advisories."), styles["small"]))
    else:
        story.append(Paragraph("No advisories currently match collected asset software.", styles["body"]))
    subtitle = (f"Threat exposure · snapshot {payload.get('snapshot', '')} · source {payload.get('source', '')} · "
                f"EPSS {payload.get('sync', {}).get('epss_date', '') if isinstance(payload.get('sync'), dict) else ''}")
    return _render("CivicShield Threat Exposure Report", subtitle, story)


def incident_pdf(detail: Dict[str, Any]) -> bytes:
    from reportlab.platypus import Paragraph
    styles = _styles()
    story: List[Any] = []
    story.append(Paragraph("Incident overview", styles["h2"]))
    meta = [["Field", "Value"],
            ["Incident", f"#{detail.get('id')} {detail.get('title', '')}"],
            ["Status", detail.get("status", "")],
            ["Severity", detail.get("severity", "")],
            ["Source / category", f"{detail.get('source', '')} / {detail.get('category', '')}"],
            ["Commander / assignee", f"{detail.get('commander', '') or 'unassigned'} / {detail.get('assignee', '') or '—'}"],
            ["Linked events", detail.get("event_count", len(detail.get("ai_events") or []))],
            ["AI review status", detail.get("ai_status", "") or "none"]]
    story.append(_table(meta, [120, 320], styles))
    if detail.get("ai_summary"):
        story.append(Paragraph("AI triage summary", styles["h2"]))
        story.append(Paragraph(escape(_safe(detail.get("ai_summary"))), styles["body"]))
    actions = detail.get("actions") or []
    if actions:
        story.append(Paragraph("Response actions", styles["h2"]))
        rows = [["#", "Action", "Target", "Status", "Mode", "Result / error"]]
        for a in actions:
            rows.append([a.get("id"), a.get("action_type"), _safe(a.get("target"), 90),
                         a.get("status"), a.get("mode"),
                         _safe(a.get("error") or f"job {a.get('job_id') or '—'} {a.get('job_status') or ''}", 80)])
        story.append(_table(rows, [24, 68, 120, 54, 42, 202], styles))
    events = detail.get("ai_events") or []
    if events:
        story.append(Paragraph("Correlated security events", styles["h2"]))
        rows = [["Time (UTC)", "Severity", "Source", "Action", "Host/user", "Message"]]
        for e in events[:70]:
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(float(e.get("ts") or 0)))
            rows.append([when, e.get("severity"), e.get("source"), e.get("action"),
                         f"{e.get('hostname') or ''} {('@' + e.get('username')) if e.get('username') else ''}".strip(),
                         _safe(e.get("message"), 150)])
        story.append(_table(rows, [62, 38, 58, 62, 80, 210], styles))
    timeline = detail.get("events") or []
    if timeline:
        story.append(Paragraph("Analyst timeline", styles["h2"]))
        rows = [["Time (UTC)", "Kind", "Detail"]]
        for e in timeline[-60:]:
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(float(e.get("ts") or 0)))
            rows.append([when, e.get("kind"), _safe(e.get("detail"), 240)])
        story.append(_table(rows, [70, 45, 395], styles))
    subtitle = (f"Incident report · severity {detail.get('severity', '')} · status {detail.get('status', '')} · "
                f"created {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(float(detail.get('created_at') or time.time())))}")
    return _render(f"CivicShield Incident Report #{detail.get('id')}", subtitle, story)
