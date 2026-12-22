"""Tests du format de rapport SecuScan."""
from datetime import datetime

from secuscan.report import build_report
from secuscan.scanner import ScanResult, SEV_CRITICAL, SEV_MEDIUM


def test_report_contains_metadata_summary_and_findings():
    result = ScanResult()
    result.add(
        "app.py", 12, "SQLI-001", SEV_CRITICAL,
        "Requête SQL dynamique.", "Utiliser une requête paramétrée.",
    )
    result.add(
        "page.html", 4, "XSS-010", SEV_MEDIUM,
        "Filtre safe détecté.", "Retirer le filtre safe.",
    )

    report = build_report(result, "project")

    assert report["schema_version"] == "1.0"
    assert report["tool"] == "secuscan"
    assert report["target"] == "project"
    assert datetime.fromisoformat(report["generated_at"]).utcoffset().total_seconds() == 0
    assert report["summary"]["total_findings"] == 2
    assert report["summary"]["by_severity"] == {
        "critique": 1, "haute": 0, "moyenne": 1, "faible": 0, "info": 0,
    }
    assert report["summary"]["risk_level"] == "critique"
    assert report["findings"][0]["rule"] == "SQLI-001"


def test_empty_report_has_zero_counts_and_no_risk():
    report = build_report(ScanResult())

    assert report["summary"]["total_findings"] == 0
    assert all(count == 0 for count in report["summary"]["by_severity"].values())
    assert report["summary"]["risk_level"] == "aucun"
    assert report["findings"] == []


def test_report_uses_highest_present_severity():
    result = ScanResult()
    result.add("template.html", 2, "XSS-010", SEV_MEDIUM, "Message", "Correctif")

    report = build_report(result)

    assert report["summary"]["risk_level"] == "moyenne"
