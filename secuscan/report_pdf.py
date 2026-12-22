"""Export PDF des rapports de sécurité SecuScan."""
from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any, Dict

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def export_pdf(report: Dict[str, Any], destination: str) -> Path:
    """Écrit un rapport JSON SecuScan dans un document PDF lisible."""
    output = Path(destination)
    if output.suffix.lower() != ".pdf":
        output = output.with_suffix(".pdf")
    output.parent.mkdir(parents=True, exist_ok=True)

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

    def para(value: Any, style: str = "CellText") -> Paragraph:
        return Paragraph(escape(str(value if value is not None else "-")), styles[style])

    summary = report.get("summary", {})
    story = [
        Paragraph("SecuScan — Rapport de sécurité", styles["ReportTitle"]),
        para("Rapport d'analyse statique • Généré le : " + str(report.get("generated_at", "-")), "SmallText"),
        Spacer(1, 3 * mm),
    ]

    metadata = [
        [para("Cible"), para(report.get("target", "-"))],
        [para("Version de SecuScan"), para(report.get("version", "-"))],
        [para("Version du format"), para(report.get("schema_version", "-"))],
    ]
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
    story.extend([metadata_table, Paragraph("Synthèse", styles["SectionTitle"])])

    severity_counts = summary.get("by_severity", {})
    severity_order = ["critique", "haute", "moyenne", "faible", "info"]
    summary_data = [[para("Indicateur"), para("Résultat")]]
    summary_data.extend([
        [para("Nombre total de constats"), para(summary.get("total_findings", 0))],
        [para("Niveau de risque"), para(summary.get("risk_level", "aucun"))],
    ])
    summary_data.extend([[para("Constats — " + severity), para(severity_counts.get(severity, 0))]
                         for severity in severity_order])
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
    story.extend([summary_table, Paragraph("Détail des constats", styles["SectionTitle"])])

    findings = report.get("findings", [])
    if not findings:
        story.append(para("Aucun constat n'a été détecté."))
    else:
        for index, finding in enumerate(findings, start=1):
            story.append(Paragraph(
                f"{index}. {escape(str(finding.get('rule', 'Règle inconnue')))}"
                f" — {escape(str(finding.get('severity', 'non précisée')).upper())}",
                styles["Heading3"],
            ))
            details = [
                [para("Fichier / ligne"), para(
                    str(finding.get("file", "-")) + ":" + str(finding.get("line", "-"))
                )],
                [para("Description"), para(finding.get("message", "-"))],
                [para("Correction recommandée"), para(finding.get("fix", "-"))],
            ]
            detail_table = Table(details, colWidths=[43 * mm, 117 * mm], hAlign="LEFT")
            detail_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EAF0F6")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C7D2DE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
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
        canvas.drawString(20 * mm, 12 * mm, "SecuScan • Rapport de sécurité")
        canvas.drawRightString(A4[0] - 20 * mm, 12 * mm, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(output), pagesize=A4,
        rightMargin=20 * mm, leftMargin=20 * mm,
        topMargin=18 * mm, bottomMargin=20 * mm,
        title="Rapport de sécurité SecuScan",
        author="SecuScan",
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return output
