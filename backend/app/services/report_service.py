"""Enterprise PDF compliance report generator powered by ReportLab."""

import uuid
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.ai_recommendation import AIRecommendation
from app.models.audit import AuditSession
from app.models.device import Device
from app.models.finding import SecurityFinding
from app.models.report import GeneratedReport
from app.utils.sanitization import ensure_safe_path

NAVY = colors.HexColor("#0F172A")
SLATE = colors.HexColor("#1E293B")
ACCENT_BLUE = colors.HexColor("#2563EB")
ACCENT_VIOLET = colors.HexColor("#6D28D9")
LIGHT_BG = colors.HexColor("#F1F5F9")
BORDER_GRAY = colors.HexColor("#CBD5E1")
MUTED = colors.HexColor("#64748B")

STATUS_COLORS = {
    "PASS": colors.HexColor("#059669"),
    "FAIL": colors.HexColor("#DC2626"),
    "WARNING": colors.HexColor("#D97706"),
    "UNKNOWN": colors.HexColor("#7C3AED"),
    "NOT_APPLICABLE": colors.HexColor("#64748B"),
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _vendor_label(vendor: str) -> str:
    return "Cisco IOS" if vendor == "cisco_ios" else "Fortinet FortiGate"


def _draw_header_footer(canvas, doc) -> None:
    canvas.saveState()
    w, h = letter
    canvas.setFillColor(NAVY)
    canvas.rect(0, h - 0.55 * inch, w, 0.55 * inch, fill=1, stroke=0)
    canvas.setFillColor(ACCENT_BLUE)
    canvas.rect(0, h - 0.59 * inch, w, 0.04 * inch, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(0.6 * inch, h - 0.35 * inch, "AI-Driven Multi-Vendor Network Security Compliance Auditor")
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(w - 0.6 * inch, h - 0.35 * inch, "CONFIDENTIAL SECURITY ASSESSMENT")

    canvas.setStrokeColor(BORDER_GRAY)
    canvas.line(0.6 * inch, 0.55 * inch, w - 0.6 * inch, 0.55 * inch)
    canvas.setFillColor(MUTED)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(
        0.6 * inch,
        0.38 * inch,
        "Read-only configuration audit. Reference benchmarks: CIS & NIST SP 800-53 (partial subset; not formal certification).",
    )
    canvas.drawRightString(w - 0.6 * inch, 0.38 * inch, f"Page {doc.page}")
    canvas.restoreState()


def generate_pdf_report(db: Session, audit: AuditSession) -> GeneratedReport:
    """Render a comprehensive PDF compliance report for an audit session and record it in DB."""
    settings = get_settings()
    report_id = str(uuid.uuid4())
    host_slug = (audit.hostname or "device").replace(" ", "_")[:32]
    filename = f"compliance_report_{host_slug}_{audit.id[:8]}.pdf"
    pdf_path: Path = ensure_safe_path(settings.report_path, settings.report_path / filename)

    device = db.query(Device).filter(Device.id == audit.device_id).first() if audit.device_id else None
    findings = db.query(SecurityFinding).filter(SecurityFinding.audit_id == audit.id).all()
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.status != "FAIL", f.rule_id))
    ai_recs = db.query(AIRecommendation).filter(AIRecommendation.audit_id == audit.id).all()
    ai_by_finding = {r.finding_id: r for r in ai_recs if r.finding_id}

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ReportTitle", parent=styles["Title"], fontSize=20, textColor=NAVY, alignment=0, spaceAfter=6)
    subtitle_style = ParagraphStyle("Subtitle", parent=styles["Normal"], fontSize=10, textColor=MUTED, spaceAfter=14)
    h2_style = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=14, spaceAfter=6)
    body_style = ParagraphStyle("Body", parent=styles["Normal"], fontSize=9, leading=13, textColor=SLATE, spaceAfter=4)
    small_style = ParagraphStyle("Small", parent=styles["Normal"], fontSize=8, leading=10.5, textColor=SLATE)
    small_bold = ParagraphStyle("SmallBold", parent=small_style, fontName="Helvetica-Bold", textColor=NAVY)

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.85 * inch,
        bottomMargin=0.75 * inch,
    )

    story = []
    story.append(Paragraph("Network Security Compliance Audit Report", title_style))
    story.append(
        Paragraph(
            f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} &bull; Audit ID: {escape(audit.id)}",
            subtitle_style,
        )
    )
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER_GRAY, spaceAfter=10))

    # Device & Audit metadata table
    meta_data = [
        [Paragraph("<b>Hostname</b>", small_style), Paragraph(escape(audit.hostname or "Unknown"), small_style),
         Paragraph("<b>Vendor</b>", small_style), Paragraph(escape(_vendor_label(audit.vendor)), small_style)],
        [Paragraph("<b>Device Name</b>", small_style), Paragraph(escape(device.name if device else "Unlinked Upload"), small_style),
         Paragraph("<b>Management IP</b>", small_style), Paragraph(escape(device.management_ip if device else "N/A"), small_style)],
        [Paragraph("<b>Location</b>", small_style), Paragraph(escape(device.location if device else "N/A"), small_style),
         Paragraph("<b>Audit Timestamp</b>", small_style), Paragraph(audit.created_at.strftime("%Y-%m-%d %H:%M UTC"), small_style)],
    ]
    meta_table = Table(meta_data, colWidths=[1.35 * inch, 2.25 * inch, 1.35 * inch, 2.25 * inch])
    meta_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BG),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    story.append(meta_table)
    story.append(Spacer(1, 14))

    # KPI Summary cards
    kpi_table = Table(
        [
            ["COMPLIANCE SCORE", "RISK SCORE", "RISK RATING", "PASS / FAIL / WARN / UNK"],
            [
                f"{audit.compliance_percentage:.1f}%",
                f"{audit.risk_score:.1f} / 100",
                audit.risk_rating,
                f"{audit.passed_count} / {audit.failed_count} / {audit.warning_count} / {audit.unknown_count}",
            ],
        ],
        colWidths=[1.8 * inch, 1.8 * inch, 1.6 * inch, 2.0 * inch],
    )
    kpi_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 7.5),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("BACKGROUND", (0, 1), (-1, 1), colors.white),
            ("TEXTCOLOR", (0, 1), (0, 1), ACCENT_BLUE),
            ("TEXTCOLOR", (1, 1), (1, 1), ACCENT_VIOLET),
            ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 1), (-1, 1), 13),
            ("TOPPADDING", (0, 1), (-1, 1), 10),
            ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
            ("BOX", (0, 0), (-1, -1), 0.75, BORDER_GRAY),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
        ])
    )
    story.append(kpi_table)
    story.append(Spacer(1, 10))

    # Executive AI summary
    story.append(Paragraph("Executive Security Summary", h2_style))
    summary_text = audit.ai_summary or (
        f"This deterministic compliance assessment evaluated {audit.total_rules} technical checks against "
        f"{_vendor_label(audit.vendor)} host {audit.hostname or 'unknown'}. "
        f"Result: {audit.compliance_percentage:.1f}% compliance with {audit.critical_findings} critical and "
        f"{audit.high_findings} high severity findings requiring attention."
    )
    source_tag = f" (Source: {audit.ai_summary_source or 'deterministic summary'})"
    story.append(Paragraph(escape(summary_text) + f" <i>{escape(source_tag)}</i>", body_style))

    # Risk scoring transparency note
    if audit.risk_breakdown and audit.risk_breakdown.get("formula"):
        story.append(Paragraph("Risk Scoring Methodology", h2_style))
        story.append(Paragraph(escape(audit.risk_breakdown["formula"]), small_style))

    # Findings table grouped by severity
    story.append(Paragraph("Detailed Findings by Severity", h2_style))
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        story.append(Paragraph(f"{sev} Severity Checks ({len(group)})", small_bold))
        story.append(Spacer(1, 3))
        rows = [[
            Paragraph("<b>Rule</b>", small_style),
            Paragraph("<b>Finding &amp; Evidence</b>", small_style),
            Paragraph("<b>Status</b>", small_style),
            Paragraph("<b>Line</b>", small_style),
            Paragraph("<b>Remediation Guidance</b>", small_style),
        ]]
        for f in group:
            st_color = STATUS_COLORS.get(f.status, MUTED)
            ev_html = f"<b>{escape(f.title)}</b><br/>{escape(f.evidence[:260])}"
            ai_rec = ai_by_finding.get(f.id)
            rem_text = f.recommended_remediation[:260]
            if ai_rec:
                rem_text += f" [AI Analysis: {ai_rec.business_impact[:160]}]"
            rows.append([
                Paragraph(escape(f.rule_id), small_bold),
                Paragraph(ev_html, small_style),
                Paragraph(f"<font color='{st_color.hexval()}'><b>{escape(f.status)}</b></font>", small_style),
                Paragraph(str(f.source_line) if f.source_line else "—", small_style),
                Paragraph(escape(rem_text), small_style),
            ])
        tbl = Table(rows, colWidths=[0.65 * inch, 2.55 * inch, 0.85 * inch, 0.45 * inch, 2.7 * inch], repeatRows=1)
        tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), LIGHT_BG),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER_GRAY),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ])
        )
        story.append(tbl)
        story.append(Spacer(1, 8))

    # AI recommendations appendix if any exist
    if ai_recs:
        story.append(Paragraph("AI Security Analyst Recommendations", h2_style))
        for rec in ai_recs[:10]:
            story.append(
                Paragraph(
                    f"<b>[{escape(rec.source.upper())}]</b> {escape(rec.explanation[:420])}",
                    body_style,
                )
            )
            if rec.business_impact:
                story.append(Paragraph(f"<i>Business Impact:</i> {escape(rec.business_impact[:280])}", small_style))
            story.append(Spacer(1, 4))

    doc.build(story, onFirstPage=_draw_header_footer, onLaterPages=_draw_header_footer)

    report = GeneratedReport(
        id=report_id,
        audit_id=audit.id,
        title=f"{audit.hostname or 'Device'} Compliance Report ({_vendor_label(audit.vendor)})",
        filename=filename,
        file_path=str(pdf_path),
        file_size_bytes=pdf_path.stat().st_size,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
