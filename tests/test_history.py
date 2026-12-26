"""Tests du stockage et de la consultation de l'historique."""
import json
import os
import stat
from pathlib import Path

import pytest

from secuscan.history import default_history_dir, list_history, load_history, save_report


def sample_report(target="demo"):
    return {
        "schema_version": "1.0",
        "tool": "secuscan",
        "version": "0.1.0",
        "target": target,
        "generated_at": "2026-12-22T12:00:00+00:00",
        "summary": {
            "total_findings": 2,
            "by_severity": {"critique": 1, "haute": 1},
            "risk_level": "critique",
        },
        "findings": [
            {
                "file": "app.py", "line": 3, "rule": "SQLI-001",
                "severity": "critique", "message": "SQL injection",
                "fix": "Use parameterized queries.",
            },
            {
                "file": "views.py", "line": 8, "rule": "XSS-001",
                "severity": "haute", "message": "Unsafe HTML",
                "fix": "Escape untrusted output.",
            },
        ],
    }


def test_save_report_rejects_symlink_history_directory(tmp_path):
    import pytest

    real_directory = tmp_path / "real-history"
    real_directory.mkdir()
    linked_directory = tmp_path / "linked-history"
    try:
        linked_directory.symlink_to(real_directory, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Les liens symboliques ne sont pas disponibles sur cette plateforme.")

    with pytest.raises(ValueError, match="lien symbolique"):
        save_report(sample_report(), linked_directory)

    assert list(real_directory.iterdir()) == []


def test_save_report_rejects_non_directory_history_path(tmp_path):
    import pytest

    history_file = tmp_path / "not-a-directory"
    history_file.write_text("not a directory", encoding="utf-8")

    with pytest.raises((NotADirectoryError, ValueError)):
        save_report(sample_report(), history_file)


def test_save_list_and_load_history(tmp_path):
    scan_id = save_report(sample_report(), tmp_path)

    entries = list_history(tmp_path)
    assert len(entries) == 1
    assert entries[0]["id"] == scan_id
    assert entries[0]["target"] == "demo"
    assert entries[0]["total_findings"] == 2
    assert load_history(scan_id, tmp_path)["tool"] == "secuscan"


def test_history_ignores_invalid_json_files(tmp_path):
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    save_report(sample_report(), tmp_path)

    assert len(list_history(tmp_path)) == 1


def test_load_history_rejects_path_traversal(tmp_path):
    with pytest.raises(ValueError, match="invalide"):
        load_history("../outside", tmp_path)


def test_load_history_reports_missing_id(tmp_path):
    with pytest.raises(FileNotFoundError, match="introuvable"):
        load_history("missing", tmp_path)


@pytest.mark.skipif(os.name != "posix", reason="Les permissions POSIX ne sont pas disponibles sur cette plateforme")
def test_default_history_and_reports_are_private(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    history_dir = default_history_dir()
    scan_id = save_report(sample_report(), history_dir)

    assert stat.S_IMODE(history_dir.stat().st_mode) == 0o700
    report_path = history_dir / f"{scan_id}.json"
    assert stat.S_IMODE(report_path.stat().st_mode) == 0o600



def test_history_ignores_foreign_and_malformed_reports(tmp_path):
    (tmp_path / "foreign.json").write_text(
        json.dumps({"tool": "other-tool", "summary": {}, "findings": []}),
        encoding="utf-8",
    )
    (tmp_path / "bad-summary.json").write_text(
        json.dumps({
            "tool": "secuscan", "summary": [], "findings": [],
        }),
        encoding="utf-8",
    )
    (tmp_path / "bad-findings.json").write_text(
        json.dumps({
            "tool": "secuscan",
            "summary": {"total_findings": 1, "risk_level": "haute"},
            "findings": ["not-a-finding"],
        }),
        encoding="utf-8",
    )
    (tmp_path / "bad-target.json").write_text(
        json.dumps({
            "tool": "secuscan",
            "target": [],
            "summary": {"total_findings": 0, "risk_level": "aucun"},
            "findings": [],
        }),
        encoding="utf-8",
    )
    valid_id = save_report(sample_report("valid-project"), tmp_path)

    entries = list_history(tmp_path)
    assert [entry["id"] for entry in entries] == [valid_id]


@pytest.mark.parametrize("summary,findings", [
    ([], []),
    ({"total_findings": -1, "risk_level": "critique"}, []),
    ({"total_findings": True, "risk_level": "critique"}, []),
    ({"total_findings": 1, "risk_level": "critique"}, ["invalid"]),
])
def test_load_history_rejects_malformed_report_structure(tmp_path, summary, findings):
    report = {
        "tool": "secuscan",
        "summary": summary,
        "findings": findings,
    }
    (tmp_path / "malformed.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="rapport SecuScan valide"):
        load_history("malformed", tmp_path)



@pytest.mark.parametrize("finding", [
    {"file": "app.py", "line": "12", "rule": "SQLI-001", "severity": "critique", "message": "Issue", "fix": "Fix"},
    {"file": "app.py", "line": -1, "rule": "SQLI-001", "severity": "critique", "message": "Issue", "fix": "Fix"},
    {"file": "app.py", "line": 12, "rule": "SQLI-001", "severity": "critique", "message": None, "fix": "Fix"},
    {"file": "app.py", "line": 12, "rule": "SQLI-001", "severity": "critique", "message": "Issue", "fix": []},
])
def test_load_history_rejects_malformed_finding_fields(tmp_path, finding):
    report = {
        "tool": "secuscan",
        "summary": {"total_findings": 1, "risk_level": "critique"},
        "findings": [finding],
    }
    (tmp_path / "malformed-finding.json").write_text(
        json.dumps(report), encoding="utf-8"
    )

    with pytest.raises(ValueError, match="rapport SecuScan valide"):
        load_history("malformed-finding", tmp_path)


def test_load_history_accepts_complete_finding_fields(tmp_path):
    report = sample_report()
    report["summary"]["total_findings"] = 1
    report["summary"]["by_severity"] = {
        "critique": 1, "haute": 0, "moyenne": 0, "faible": 0, "info": 0,
    }
    report["findings"] = [{
        "file": "app.py",
        "line": 12,
        "rule": "SQLI-001",
        "severity": "critique",
        "message": "Injection SQL",
        "fix": "Use parameterized queries.",
    }]
    scan_id = save_report(report, tmp_path)

    assert load_history(scan_id, tmp_path)["findings"][0]["rule"] == "SQLI-001"



def test_load_history_rejects_summary_total_that_does_not_match_findings(tmp_path):
    report = sample_report()
    report["summary"]["total_findings"] = 1
    (tmp_path / "inconsistent-total.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="rapport SecuScan valide"):
        load_history("inconsistent-total", tmp_path)


def test_load_history_rejects_severity_counts_that_do_not_match_findings(tmp_path):
    report = sample_report()
    report["summary"]["by_severity"]["critique"] = 0
    (tmp_path / "inconsistent-severity.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="rapport SecuScan valide"):
        load_history("inconsistent-severity", tmp_path)


def test_load_history_rejects_risk_level_that_does_not_match_findings(tmp_path):
    report = sample_report()
    report["summary"]["risk_level"] = "haute"
    (tmp_path / "inconsistent-risk.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="rapport SecuScan valide"):
        load_history("inconsistent-risk", tmp_path)


def test_load_history_rejects_zero_line_numbers(tmp_path):
    report = sample_report()
    report["findings"][0]["line"] = 0
    (tmp_path / "zero-line.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="rapport SecuScan valide"):
        load_history("zero-line", tmp_path)

def test_load_history_rejects_non_string_severity_without_crashing(tmp_path):
    report = sample_report()
    report["findings"][0]["severity"] = ["critique"]
    (tmp_path / "bad-severity.json").write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="rapport SecuScan valide"):
        load_history("bad-severity", tmp_path)
