"""Tests de protection des fichiers de l'historique."""
import json

import pytest

from secuscan.history import list_history, load_history


def valid_report():
    return {
        "tool": "secuscan",
        "target": "external-demo",
        "generated_at": "2026-12-26T00:00:00+00:00",
        "summary": {
            "total_findings": 0,
            "by_severity": {
                "critique": 0, "haute": 0, "moyenne": 0, "faible": 0, "info": 0
            },
            "risk_level": "aucun",
        },
        "findings": [],
    }


@pytest.mark.skipif(not hasattr(__import__("os"), "symlink"), reason="Symlinks unavailable")
def test_load_history_rejects_symlink_to_external_report(tmp_path):
    history = tmp_path / "history"
    history.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(valid_report()), encoding="utf-8")
    (history / "linked.json").symlink_to(outside)

    with pytest.raises(ValueError, match="lien symbolique"):
        load_history("linked", history)


@pytest.mark.skipif(not hasattr(__import__("os"), "symlink"), reason="Symlinks unavailable")
def test_list_history_ignores_symlinked_reports(tmp_path):
    history = tmp_path / "history"
    history.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(valid_report()), encoding="utf-8")
    (history / "linked.json").symlink_to(outside)

    assert list_history(history) == []


def test_load_history_rejects_non_regular_history_entry(tmp_path):
    # Directories are not valid report files and must never be opened as reports.
    (tmp_path / "not-a-file.json").mkdir()

    with pytest.raises(ValueError, match="fichier ordinaire"):
        load_history("not-a-file", tmp_path)
