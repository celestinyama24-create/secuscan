from pathlib import Path

from secuscan.scanner import scan_directory


def _rules(result) -> set[str]:
    return {finding.rule for finding in result.findings}


def _assert_no_findings(result, label: str) -> None:
    assert not result.findings, [
        (label, finding.rule, finding.file, finding.line, finding.message)
        for finding in result.findings
    ]


def test_secuscan_scans_its_own_package_without_security_findings():
    package = Path(__file__).parents[1] / "secuscan"
    _assert_no_findings(scan_directory(package), "SecuScan package")


def test_clean_flask_example_has_no_security_findings():
    example = Path(__file__).parents[1] / "examples" / "clean_app.py"
    _assert_no_findings(scan_directory(example), "clean Flask example")


def test_clean_django_example_has_no_security_findings():
    example = Path(__file__).parents[1] / "examples" / "clean_django"
    _assert_no_findings(scan_directory(example), "clean Django example")


def test_clean_flask_patterns_have_no_security_findings():
    example = Path(__file__).parents[1] / "examples" / "clean_flask_patterns"
    _assert_no_findings(scan_directory(example), "clean Flask patterns")


def test_reference_vulnerable_example_triggers_expected_rules():
    example = Path(__file__).parents[1] / "examples" / "vulnerable_app.py"
    result = scan_directory(example)
    rules = _rules(result)
    expected = {"SEC-001", "SQLI-002", "DESER-001", "DESER-002", "TLS-001", "XSS-001"}
    assert expected <= rules, f"Règles manquantes : {expected - rules}"


def test_directory_scan_does_not_follow_symlinked_source_files(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    external = tmp_path / "outside.py"
    external.write_text('PASSWORD = "secret-outside-project"\n', encoding="utf-8")
    (project / "linked.py").symlink_to(external)
    result = scan_directory(project)
    assert "SEC-001" not in _rules(result)


def test_unreadable_python_file_is_reported_without_crashing(tmp_path, monkeypatch):
    source = tmp_path / "blocked.py"
    source.write_text("print('hello')\n", encoding="utf-8")
    original_read_text = Path.read_text

    def guarded_read_text(self, *args, **kwargs):
        if self == source:
            raise PermissionError("permission denied")
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded_read_text)
    result = scan_directory(tmp_path)
    assert "SCAN-IO-001" in _rules(result)
