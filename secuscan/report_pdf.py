"""Export PDF des rapports de sécurité SecuScan."""
from __future__ import annotations

from html import escape
import os
from pathlib import Path
import tempfile
from typing import Any, Dict

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .i18n import translate


def export_pdf(report: Dict[str, Any], destination: str) -> Path:
    """Write a localized JSON SecuScan report to a readable PDF."""
    output = Path(destination)
    if output.suffix.lower() != ".pdf":
        output = output.with_suffix(".pdf")
    output.parent.mkdir(parents=True, exist_ok=True)
    # Build beside the destination, then atomically replace it. This avoids
    # following a destination symlink and preserves an existing report if
    # PDF generation fails part-way through.
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=str(output.parent)
    )
    os.close(descriptor)

    language = report.get("language", "en")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle", parent=styles["Title"], fontSize=21,
        leading=26, alignment=TA_CENTER, textColor=colors.HexColor("#17365D"),
        spaceAfter=5 * mm,
    ))
    styles.add(ParagraphStyle(
        name="SectionTitle", parent=styles["Heading2"], fontSize=13,
        leading=16, textColor=colors.HexColor("#17365D"),
        spaceBefore=5 * mm, spaceAfter=2 * mm,
    ))
    styles.add(ParagraphStyle(
        name="SmallText", parent=styles["BodyText"], fontSize=8,
        leading=11, textColor=colors.HexColor("#555555"),
    ))
    styles.add(ParagraphStyle(
        name="CellText", parent=styles["BodyText"], fontSize=8,
        leading=11, wordWrap="CJK",
    ))
    styles.add(ParagraphStyle(
        name="FindingTitle", parent=styles["Heading3"], fontSize=9,
        leading=12, textColor=colors.white, spaceAfter=0,
    ))

    def para(value: Any, style: str = "CellText") -> Paragraph:
        return Paragraph(escape(str(value if value is not None else "-")), styles[style])

    summary = report.get("summary", {})
    story = [
        Paragraph(translate("report.title", language), styles["ReportTitle"]),
        para(translate("report.subtitle", language, date=report.get("generated_at", "-")), "SmallText"),
        Spacer(1, 3 * mm),
    ]

    metadata = [
        [para(translate("report.target", language)), para(report.get("target", "-"))],
        [para(translate("report.version", language)), para(report.get("version", "-"))],
        [para(translate("report.schema_version", language)), para(report.get("schema_version", "-"))],
    ]
    engagement = report.get("engagement") or {}
    if engagement.get("client"):
        metadata.append([para(translate("report.client", language)), para(engagement["client"])])
    if engagement.get("reference"):
        metadata.append([para(translate("report.engagement", language)), para(engagement["reference"])])
    metadata_table = Table(metadata, colWidths=[48 * mm, 112 * mm], hAlign="LEFT")
    metadata_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF0F6")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C7D2DE")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([metadata_table, Paragraph(translate("report.summary", language), styles["SectionTitle"])])

    severity_counts = summary.get("by_severity", {})
    severity_order = ["critique", "haute", "moyenne", "faible", "info"]
    summary_data = [[para(translate("report.indicator", language)), para(translate("report.result", language))]]
    summary_data.extend([
        [para(translate("report.total_findings", language)), para(summary.get("total_findings", 0))],
        [para(translate("report.risk_level", language)),
         para(translate("risk.none", language) if summary.get("risk_level", "aucun") == "aucun"
              else translate("severity." + str(summary.get("risk_level")), language))],
    ])
    summary_data.extend([
        [para(translate("report.findings", language) + " — " + translate("severity." + severity, language)),
         para(severity_counts.get(severity, 0))]
        for severity in severity_order
    ])
    summary_table = Table(summary_data, colWidths=[80 * mm, 80 * mm], hAlign="LEFT")
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C7D2DE")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FA")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([summary_table, Paragraph(translate("report.findings", language), styles["SectionTitle"])])

    findings = report.get("findings", [])
    if not findings:
        story.append(para(translate("report.none", language)))
    else:
        for index, finding in enumerate(findings, start=1):
            severity = translate("severity." + str(finding.get("severity", "")), language)
            details = [
                [Paragraph(
                    f"{index}. {escape(str(finding.get('rule', 'Unknown rule')))}"
                    f" — {escape(severity.upper())}",
                    styles["FindingTitle"],
                ), ""],
                [para(translate("report.file_line", language)),
                 para(str(finding.get("file", "-")) + ":" + str(finding.get("line", "-")))],
                [para(translate("report.description", language)), para(finding.get("message", "-"))],
                [para(translate("report.recommendation", language)), para(finding.get("fix", "-"))],
            ]
            # Keep each finding's title attached to its details. Long descriptions
            # may span pages instead of making ReportLab fail on an oversized row.
            detail_table = Table(
                details, colWidths=[43 * mm, 117 * mm],
                hAlign="LEFT", repeatRows=1, splitInRow=1,
            )
            detail_table.setStyle(TableStyle([
                ("SPAN", (0, 0), (-1, 0)),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
                ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#EAF0F6")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C7D2DE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, 0), 7),
                ("RIGHTPADDING", (0, 0), (-1, 0), 7),
                ("TOPPADDING", (0, 0), (-1, 0), 6),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.extend([detail_table, Spacer(1, 3 * mm)])

    def footer(canvas, document) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawString(20 * mm, 12 * mm, "SecuScan • " + translate("report.title", language))
        canvas.drawRightString(A4[0] - 20 * mm, 12 * mm, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        temporary_name, pagesize=A4,
        rightMargin=20 * mm, leftMargin=20 * mm,
        topMargin=18 * mm, bottomMargin=20 * mm,
        title=translate("report.title", language),
        author="SecuScan",
    )
    try:
        document.build(story, onFirstPage=footer, onLaterPages=footer)
        os.replace(temporary_name, output)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    return output
