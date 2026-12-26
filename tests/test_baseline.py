"""Régressions de comparaison des lignes de base SecuScan."""
import json
import os

import pytest

from secuscan.baseline import diff_findings, finding_key, load_baseline


def finding(message="Injection SQL", line=10, file="app.py"):
    return {
        "rule": "SQLI-001",
        "file": file,
        "line": line,
        "message": message,
    }


def write_report(path, findings):
    path.write_text(
        json.dumps({"tool": "secuscan", "findings": findings}),
        encoding="utf-8",
    )


def test_baseline_counts_duplicate_occurrences(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    write_report(baseline_path, [finding(), finding()])
    baseline = load_baseline(baseline_path)

    new, fixed = diff_findings([finding(line=20)], baseline)

    assert new == []
    assert fixed == [["SQLI-001", "app.py", "Injection SQL"]]


def test_new_duplicate_is_reported_when_baseline_has_one_occurrence(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    write_report(baseline_path, [finding()])
    baseline = load_baseline(baseline_path)

    new, fixed = diff_findings([finding(line=10), finding(line=30)], baseline)

    assert len(new) == 1
    assert new[0]["line"] == 30
    assert fixed == []


def test_line_number_change_does_not_create_regression(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    write_report(baseline_path, [finding(line=10)])
    baseline = load_baseline(baseline_path)

    new, fixed = diff_findings([finding(line=99)], baseline)

    assert new == []
    assert fixed == []


@pytest.mark.parametrize("item", [
    {},
    {"rule": "SQLI-001", "file": "app.py"},
    {"rule": "", "file": "app.py", "message": "Issue"},
    {"rule": "SQLI-001", "file": "", "message": "Issue"},
])
def test_load_baseline_rejects_incomplete_finding_identity(tmp_path, item):
    path = tmp_path / "invalid.json"
    write_report(path, [item])

    with pytest.raises(ValueError, match="constat incomplet"):
        load_baseline(path)


def test_load_baseline_rejects_non_secuscan_report(tmp_path):
    path = tmp_path / "foreign.json"
    path.write_text(json.dumps({"tool": "other", "findings": []}), encoding="utf-8")

    with pytest.raises(ValueError, match="rapport JSON SecuScan"):
        load_baseline(path)


def test_diff_findings_accepts_legacy_set_baseline():
    key = finding_key(finding())
    new, fixed = diff_findings([finding()], {key})

    assert new == []
    assert fixed == []


@pytest.mark.skipif(os.name != "posix", reason="Les liens symboliques POSIX ne sont pas disponibles")
def test_load_baseline_rejects_symlinked_report(tmp_path):
    outside = tmp_path / "outside.json"
    write_report(outside, [finding()])
    link = tmp_path / "baseline.json"
    link.symlink_to(outside)

    with pytest.raises(ValueError, match="lien symbolique"):
        load_baseline(link)


def test_load_baseline_rejects_directory(tmp_path):
    with pytest.raises(ValueError, match="fichier ordinaire"):
        load_baseline(tmp_path)
