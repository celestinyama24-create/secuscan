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


def test_export_pdf_includes_client_and_engagement_metadata(tmp_path, monkeypatch):
    from secuscan import report_pdf

    captured_text = []

    def capture_build(self, story, **kwargs):
        def collect(item):
            if hasattr(item, "getPlainText"):
                captured_text.append(item.getPlainText())
            for row in getattr(item, "_cellvalues", []):
                for cell in row:
                    collect(cell)

        for element in story:
            collect(element)

    monkeypatch.setattr(report_pdf.SimpleDocTemplate, "build", capture_build)
    export_pdf(
        {
            "language": "en",
            "target": "demo",
            "engagement": {"client": "ACME Client", "reference": "AUD-2026-014"},
            "summary": {"by_severity": {}},
            "findings": [],
        },
        str(tmp_path / "engagement.pdf"),
    )

    assert "Client" in captured_text
    assert "ACME Client" in captured_text
    assert "Engagement reference" in captured_text
    assert "AUD-2026-014" in captured_text


def test_export_pdf_splits_very_long_finding_across_pages(tmp_path):
    import re

    report = {
        "language": "en",
        "tool": "secuscan",
        "target": "large-report",
        "summary": {
            "total_findings": 1,
            "by_severity": {
                "critique": 1, "haute": 0, "moyenne": 0, "faible": 0, "info": 0
            },
            "risk_level": "critique",
        },
        "findings": [{
            "file": "app.py",
            "line": 42,
            "rule": "SQLI-001",
            "severity": "critique",
            "message": "Long diagnostic. " * 1800,
            "fix": "Use a parameterized query. " * 300,
        }],
    }

    output = export_pdf(report, str(tmp_path / "long-report.pdf"))
    pdf_bytes = output.read_bytes()

    assert pdf_bytes.startswith(b"%PDF")
    assert len(re.findall(rb"/Type\\s*/Page\\b", pdf_bytes)) >= 2
