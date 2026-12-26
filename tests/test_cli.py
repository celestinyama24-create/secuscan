"""Tests de l'interface en ligne de commande SecuScan."""

import json

from secuscan.cli import main


def test_cli_returns_zero_when_no_finding(tmp_path, capsys):
    source = tmp_path / "clean.py"
    source.write_text('print("hello")\n', encoding="utf-8")

    assert main([str(source), "--no-history", "--language", "fr"]) == 0
    output = capsys.readouterr().out
    assert "Aucun constat détecté par les règles actuelles de SecuScan." in output
    assert "Aucune faille connue détectée" not in output



def test_cli_english_language_output(tmp_path, capsys):
    source = tmp_path / "app.py"
    source.write_text('SECRET_KEY = "example-secret-value"\n', encoding="utf-8")

    assert main([str(source), "--no-history", "--language", "en"]) == 1
    output = capsys.readouterr().out
    assert "Hard-coded secret detected" in output
    assert "Recommended fix" in output



def test_cli_accepts_english_fail_on_level(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("app.run(debug=True)\n", encoding="utf-8")

    assert main([str(source), "--no-history", "--language", "en", "--fail-on", "high"]) == 0


def test_cli_returns_one_for_high_finding_by_default(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")

    assert main([str(source), "--no-history"]) == 1



def test_cli_does_not_fail_for_medium_finding_by_default(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("app.run(debug=True)\n", encoding="utf-8")

    assert main([str(source), "--no-history"]) == 0

def test_cli_fail_on_medium_includes_medium_findings(tmp_path):
    source = tmp_path / "template.html"
    source.write_text("<p>{{ user_input | safe }}</p>\n", encoding="utf-8")

    assert main([str(source), "--fail-on", "moyenne", "--no-history"]) == 1


def test_cli_fail_on_critical_ignores_medium_findings(tmp_path):
    source = tmp_path / "template.html"
    source.write_text("<p>{{ user_input | safe }}</p>\n", encoding="utf-8")

    assert main([str(source), "--fail-on", "critique", "--no-history"]) == 0


def test_cli_json_output_is_valid(tmp_path, capsys):
    source = tmp_path / "app.py"
    source.write_text('SECRET_KEY = "example-secret-value"\n', encoding="utf-8")

    exit_code = main([str(source), "--json", "--no-history"])
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 1
    assert output["tool"] == "secuscan"
    assert output["findings"][0]["rule"] == "SEC-001"
    assert output["findings"][0]["severity"] == "critique"


def test_cli_saves_and_lists_history(tmp_path, capsys):
    source = tmp_path / "clean.py"
    source.write_text('print("hello")\n', encoding="utf-8")
    history_dir = tmp_path / "history"

    assert main([str(source), "--history-dir", str(history_dir), "--language", "fr"]) == 0
    assert "ID :" in capsys.readouterr().err

    assert main(["--history", "--history-dir", str(history_dir), "--language", "fr"]) == 0
    listing = capsys.readouterr().out
    assert "Historique SecuScan" in listing
    assert "clean.py" in listing



def test_cli_history_english_output_and_empty_history(tmp_path, capsys):
    history_dir = tmp_path / "empty-history"
    assert main(["--history", "--history-dir", str(history_dir), "--language", "en"]) == 0
    output = capsys.readouterr().out
    assert "No scans recorded in:" in output

    source = tmp_path / "clean.py"
    source.write_text('print("hello")\\n', encoding="utf-8")
    assert main([str(source), "--history-dir", str(history_dir), "--language", "en"]) == 0
    capsys.readouterr()
    assert main(["--history", "--history-dir", str(history_dir), "--language", "en"]) == 0
    listing = capsys.readouterr().out
    assert "SecuScan history" in listing
    assert "Directory:" in listing
    assert "Target:" in listing
    assert "finding(s)" in listing
def test_cli_displays_a_saved_report(tmp_path, capsys):
    source = tmp_path / "clean.py"
    source.write_text('print("hello")\n', encoding="utf-8")
    history_dir = tmp_path / "history"

    main([str(source), "--history-dir", str(history_dir), "--language", "fr"])
    saved_message = capsys.readouterr().err
    scan_id = saved_message.split("ID : ", 1)[1].split(")", 1)[0]

    assert main([
        "--show-history", scan_id, "--history-dir", str(history_dir)
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["target"] == str(source)



def test_cli_warns_when_pip_audit_is_unavailable(tmp_path, capsys, monkeypatch):
    source = tmp_path / "project"
    source.mkdir()
    (source / "requirements.txt").write_text("flask==3.0.0\\n", encoding="utf-8")

    def unavailable(_root):
        from secuscan.dependency_audit import DependencyAuditError
        raise DependencyAuditError("pip-audit-unavailable")

    monkeypatch.setattr("secuscan.cli.scan_dependencies", unavailable)
    assert main([str(source), "--dependencies", "--json", "--no-history", "--language", "en"]) == 2

    import json
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    warning = captured.err
    assert report["dependency_audit"] == {
        "status": "not_run", "reason": "pip_audit_unavailable"
    }
    assert "dependencies were NOT audited" in warning


def test_cli_warns_when_no_dependency_files_exist(tmp_path, capsys):
    source = tmp_path / "clean.py"
    source.write_text("print('safe')\\n", encoding="utf-8")

    assert main([str(source), "--dependencies", "--json", "--no-history", "--language", "en"]) == 2
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    warning = captured.err
    assert report["dependency_audit"]["reason"] == "no_supported_files"
    assert "dependency auditing was not performed" in warning


def test_cli_path_error_is_localized_in_english(tmp_path, capsys):
    missing = tmp_path / "missing-project"
    try:
        main([str(missing), "--language", "en"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("argparse should reject a missing path")
    assert "Path not found:" in capsys.readouterr().err



def test_cli_reports_partial_dependency_audit_and_keeps_findings(tmp_path, capsys, monkeypatch):
    from secuscan.dependency_audit import DependencyAuditBatchError
    from secuscan.scanner import ScanResult

    source = tmp_path / "project"
    source.mkdir()
    (source / "requirements-a.txt").write_text("flask==1.0\\n", encoding="utf-8")
    (source / "requirements-b.txt").write_text("requests==2.0\\n", encoding="utf-8")
    partial = ScanResult()
    partial.add(
        "requirements-a.txt", 0, "DEP-001", "haute",
        "Known vulnerability in flask (PYSEC-TEST-0001).",
        "Upgrade flask.",
    )

    def partial_scan(_root):
        raise DependencyAuditBatchError(
            [f"{source / 'requirements-b.txt'}: simulated registry failure"],
            partial,
            checked_count=1,
            total_count=2,
        )

    monkeypatch.setattr("secuscan.cli.scan_dependencies", partial_scan)
    code = main([
        str(source), "--dependencies", "--json", "--no-history", "--language", "en"
    ])
    captured = capsys.readouterr()
    report = json.loads(captured.out)

    assert code == 2
    assert report["dependency_audit"]["status"] == "partial"
    assert report["dependency_audit"]["files_checked"] == 1
    assert report["dependency_audit"]["files_total"] == 2
    assert "requirements-b.txt" in report["dependency_audit"]["failed_files"][0]
    assert any(item["rule"] == "DEP-001" for item in report["findings"])
    assert "simulated registry failure" in captured.err


def test_cli_reports_failed_dependency_audit_when_all_inputs_fail(tmp_path, capsys, monkeypatch):
    from secuscan.dependency_audit import DependencyAuditBatchError
    from secuscan.scanner import ScanResult

    source = tmp_path / "project"
    source.mkdir()
    (source / "requirements.txt").write_text("flask==1.0\\n", encoding="utf-8")

    def failed_scan(_root):
        raise DependencyAuditBatchError(
            ["requirements.txt: invalid registry response"],
            ScanResult(),
            checked_count=0,
            total_count=1,
        )

    monkeypatch.setattr("secuscan.cli.scan_dependencies", failed_scan)
    assert main([
        str(source), "--dependencies", "--json", "--no-history", "--language", "en"
    ]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["dependency_audit"]["status"] == "failed"
    assert report["dependency_audit"]["reason"] == "all_inputs_failed"
