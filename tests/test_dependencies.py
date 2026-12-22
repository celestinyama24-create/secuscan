"""Tests unitaires de l'audit des dépendances."""
import json
import subprocess

import pytest

from secuscan.dependency_audit import (
    DependencyAuditError,
    find_requirement_files,
    scan_dependencies,
)


def test_finds_requirements_files_and_skips_virtualenvs(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==1.0\n", encoding="utf-8")
    nested = tmp_path / "api"
    nested.mkdir()
    (nested / "requirements-dev.txt").write_text("pytest\n", encoding="utf-8")
    venv = tmp_path / ".venv"
    venv.mkdir()
    (venv / "requirements.txt").write_text("ignored\n", encoding="utf-8")

    found = find_requirement_files(tmp_path)
    assert {p.name for p in found} == {"requirements.txt", "requirements-dev.txt"}


def test_reports_known_vulnerability(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==1.0\n", encoding="utf-8")
    payload = {
        "dependencies": [{
            "name": "flask",
            "version": "1.0",
            "vulns": [{
                "id": "PYSEC-TEST-0001",
                "fix_versions": ["2.3.3"],
                "description": "Example vulnerability",
            }],
        }]
    }

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 1, json.dumps(payload), "")

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    result = scan_dependencies(tmp_path)

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule == "DEP-001"
    assert "PYSEC-TEST-0001" in finding.message
    assert "2.3.3" in finding.fix


def test_clean_dependencies_produce_no_findings(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(
            args[0], 0, json.dumps({"dependencies": [{"name": "flask", "version": "3.0.0", "vulns": []}]}), ""
        )

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    assert scan_dependencies(tmp_path).findings == []


def test_invalid_json_raises_clear_error(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, "not-json", "")

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    with pytest.raises(DependencyAuditError, match="JSON invalide"):
        scan_dependencies(tmp_path)
