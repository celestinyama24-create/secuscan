"""Tests unitaires de l'audit des dépendances."""
import json
import subprocess

import pytest

from secuscan.dependency_audit import (
    DependencyAuditBatchError,
    DependencyAuditError,
    find_locked_project_dirs,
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


def test_finds_pep751_locked_projects_but_not_unsupported_formats(tmp_path):
    pep751 = tmp_path / "standard-app"
    pep751.mkdir()
    (pep751 / "pylock.toml").write_text("", encoding="utf-8")

    pipenv = tmp_path / "pipenv-app"
    pipenv.mkdir()
    (pipenv / "Pipfile.lock").write_text("{}", encoding="utf-8")

    uv = tmp_path / "uv-app"
    uv.mkdir()
    (uv / "uv.lock").write_text("", encoding="utf-8")

    venv = tmp_path / ".venv" / "hidden"
    venv.mkdir(parents=True)
    (venv / "pylock.toml").write_text("", encoding="utf-8")

    assert find_locked_project_dirs(tmp_path) == [pep751]


def test_reports_known_vulnerability(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==1.0\n", encoding="utf-8")
    payload = {"dependencies": [{
        "name": "flask", "version": "1.0",
        "vulns": [{"id": "PYSEC-TEST-0001", "fix_versions": ["2.3.3"], "description": "Example vulnerability"}],
    }]}

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 1, json.dumps(payload), "")

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    result = scan_dependencies(tmp_path)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule == "DEP-001"
    assert "PYSEC-TEST-0001" in finding.message
    assert "2.3.3" in finding.fix


def test_missing_pip_audit_module_with_exit_code_one_is_unavailable(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\nrequests==2.19.0\n", encoding="utf-8")

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "/usr/bin/python: No module named pip_audit")

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    with pytest.raises(DependencyAuditError, match="pip-audit-unavailable"):
        scan_dependencies(tmp_path)


@pytest.mark.parametrize("returncode", [0, 1])
def test_empty_pip_audit_output_is_an_error(tmp_path, monkeypatch, returncode):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n", encoding="utf-8")

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, returncode, "", "")

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    with pytest.raises(DependencyAuditError, match="Réponse vide"):
        scan_dependencies(tmp_path)


def test_locked_project_uses_pip_audit_locked_mode(tmp_path, monkeypatch):
    (tmp_path / "pylock.toml").write_text("", encoding="utf-8")
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, json.dumps({"dependencies": []}), "")

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    assert scan_dependencies(tmp_path).findings == []
    assert len(calls) == 1
    assert "--locked" in calls[0]
    assert str(tmp_path) in calls[0]


def test_requirements_file_input_does_not_scan_sibling_lockfiles(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==3.0.0\n", encoding="utf-8")
    (tmp_path / "pylock.toml").write_text("", encoding="utf-8")
    assert find_locked_project_dirs(requirements) == []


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


@pytest.mark.parametrize("payload", [
    {},
    {"dependencies": None},
    {"dependencies": ["flask"]},
    {"dependencies": [{"name": "flask", "version": "3.0.0", "vulns": {}}]},
    {"dependencies": [{"name": "flask", "version": "3.0.0", "vulns": ["not-a-vulnerability"]}]},
    {"dependencies": [{"name": "flask", "version": "3.0.0", "vulns": [{"id": "CVE-TEST", "fix_versions": "3.1"}]}]},
    {"dependencies": [{"name": "", "version": "3.0.0", "vulns": []}]},
])
def test_malformed_pip_audit_json_is_an_error(tmp_path, monkeypatch, payload):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==3.0.0\n", encoding="utf-8")

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

    monkeypatch.setattr("secuscan.dependency_audit.subprocess.run", fake_run)
    with pytest.raises(DependencyAuditError, match="Structure JSON inattendue"):
        scan_dependencies(tmp_path)



def test_partial_dependency_audit_preserves_successful_findings(tmp_path, monkeypatch):
    first = tmp_path / "requirements-a.txt"
    second = tmp_path / "requirements-b.txt"
    first.write_text("flask==1.0\\n", encoding="utf-8")
    second.write_text("requests==2.0\\n", encoding="utf-8")

    def fake_audit(path, result):
        if path == second:
            raise DependencyAuditError("simulated registry failure")
        result.add(
            str(path), 0, "DEP-001", "haute",
            "Known vulnerability in flask (PYSEC-TEST-0001).",
            "Upgrade flask.",
        )

    monkeypatch.setattr("secuscan.dependency_audit.audit_requirements_file", fake_audit)
    with pytest.raises(DependencyAuditBatchError) as captured:
        scan_dependencies(tmp_path)

    error = captured.value
    assert error.checked_count == 1
    assert error.total_count == 2
    assert len(error.errors) == 1
    assert "requirements-b.txt" in error.errors[0]
    assert len(error.partial_result.findings) == 1
    assert error.partial_result.findings[0].rule == "DEP-001"


def test_dependency_audit_batch_error_when_every_input_fails(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==1.0\\n", encoding="utf-8")

    def failing_audit(path, result):
        raise DependencyAuditError("simulated failure")

    monkeypatch.setattr("secuscan.dependency_audit.audit_requirements_file", failing_audit)
    with pytest.raises(DependencyAuditBatchError) as captured:
        scan_dependencies(tmp_path)

    assert captured.value.checked_count == 0
    assert captured.value.total_count == 1
    assert captured.value.partial_result.findings == []



def test_dependency_discovery_skips_generated_and_tool_cache_directories(tmp_path):
    excluded = [
        ".tox", ".nox", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", ".cache", ".eggs", "build", "dist",
    ]
    for directory in excluded:
        target = tmp_path / directory
        target.mkdir()
        (target / "requirements-generated.txt").write_text(
            "ignored-package==1.0\\n", encoding="utf-8"
        )
        (target / "pylock.toml").write_text("", encoding="utf-8")

    assert find_requirement_files(tmp_path) == []
    assert find_locked_project_dirs(tmp_path) == []



def test_dependency_discovery_rejects_symlinks_to_external_manifests(tmp_path):
    project = tmp_path / "project"
    external = tmp_path / "external"
    project.mkdir()
    external.mkdir()

    external_requirements = external / "requirements-external.txt"
    external_requirements.write_text("sensitive-package==9.9\\n", encoding="utf-8")
    external_lock = external / "pylock.toml"
    external_lock.write_text("", encoding="utf-8")

    try:
        (project / "requirements-link.txt").symlink_to(external_requirements)
        (project / "pylock.toml").symlink_to(external_lock)
        (project / "linked-directory").symlink_to(external, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not supported in this environment")

    assert find_requirement_files(project) == []
    assert find_locked_project_dirs(project) == []


def test_dependency_discovery_keeps_regular_files_inside_project(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==3.0.0\\n", encoding="utf-8")
    lock_project = tmp_path / "locked"
    lock_project.mkdir()
    lockfile = lock_project / "pylock.toml"
    lockfile.write_text("", encoding="utf-8")

    assert find_requirement_files(tmp_path) == [requirements]
    assert find_locked_project_dirs(tmp_path) == [lock_project]
