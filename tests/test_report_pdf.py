"""Tests de l'export PDF."""
from pathlib import Path

from secuscan.report_pdf import export_pdf


def test_export_pdf_creates_a_readable_file(tmp_path):
    report = {
        "schema_version": "1.0",
        "tool": "secuscan",
        "version": "0.1.0",
        "target": "demo",
        "generated_at": "2026-12-22T12:00:00+00:00",
        "summary": {
            "total_findings": 1,
            "by_severity": {
                "critique": 1, "haute": 0, "moyenne": 0, "faible": 0, "info": 0
            },
            "risk_level": "critique",
        },
        "findings": [{
            "file": "app.py", "line": 8, "rule": "SQLI-001",
            "severity": "critique", "message": "Requête SQL dynamique.",
            "fix": "Utiliser une requête paramétrée.",
        }],
    }

    output = export_pdf(report, str(tmp_path / "rapport.pdf"))

    assert output.exists()
    assert output.suffix == ".pdf"
    assert output.read_bytes().startswith(b"%PDF")
    assert output.stat().st_size > 500


def test_export_pdf_adds_extension_when_missing(tmp_path):
    output = export_pdf(
        {"summary": {"by_severity": {}}, "findings": []},
        str(tmp_path / "rapport"),
    )

    assert output == Path(tmp_path / "rapport.pdf")
    assert output.exists()
