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


def test_cli_version_option(capsys):
    from secuscan import __version__

    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    else:
        raise AssertionError("--version should exit through argparse")
    assert __version__ in capsys.readouterr().out


def test_cli_rejects_port_outside_valid_range(tmp_path):
    import pytest

    with pytest.raises(SystemExit) as exc:
        main([str(tmp_path), "--port", "70000", "--no-history"])
    assert exc.value.code == 2


def test_cli_rejects_port_without_web(tmp_path):
    import pytest

    source = tmp_path / "clean.py"
    source.write_text("print('safe')\\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main([str(source), "--port", "5001", "--no-history"])
    assert exc.value.code == 2


def test_cli_rejects_analysis_options_with_web(monkeypatch):
    import pytest

    monkeypatch.setattr("secuscan.cli.run_web_server", lambda *_args, **_kwargs: None, raising=False)
    with pytest.raises(SystemExit) as exc:
        main(["--web", "--json"])
    assert exc.value.code == 2


def test_cli_web_mode_starts_dashboard(monkeypatch, tmp_path):
    from secuscan import web

    called = {}
    monkeypatch.setattr(
        web, "run_web_server",
        lambda history_dir, port: called.update(history_dir=history_dir, port=port),
    )
    assert main(["--web", "--port", "5050", "--history-dir", str(tmp_path)]) == 0
    assert called == {"history_dir": tmp_path, "port": 5050}


def test_cli_web_mode_reports_missing_optional_dependency(monkeypatch, capsys):
    import builtins

    original_import = builtins.__import__

    def blocked_import(name, *args, **kwargs):
        if name == "secuscan.web":
            raise ImportError("simulated missing Flask")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked_import)
    assert main(["--web"]) == 2
    assert "pip install -e" in capsys.readouterr().err


def test_cli_history_error_returns_error_code(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("secuscan.cli.load_history", lambda *_args: (_ for _ in ()).throw(ValueError("bad history")))
    assert main(["--show-history", "invalid", "--history-dir", str(tmp_path)]) == 2
    assert "bad history" in capsys.readouterr().err


def test_cli_baseline_error_returns_error_code(tmp_path, capsys, monkeypatch):
    source = tmp_path / "clean.py"
    source.write_text("print('safe')\\n", encoding="utf-8")
    monkeypatch.setattr("secuscan.baseline.load_baseline", lambda *_args: (_ for _ in ()).throw(ValueError("bad baseline")))
    assert main([str(source), "--baseline", str(tmp_path / "baseline.json"), "--no-history"]) == 2
    assert "bad baseline" in capsys.readouterr().err


def test_cli_history_save_error_returns_error_code(tmp_path, capsys, monkeypatch):
    source = tmp_path / "clean.py"
    source.write_text("print('safe')\\n", encoding="utf-8")
    monkeypatch.setattr("secuscan.cli.save_report", lambda *_args: (_ for _ in ()).throw(OSError("disk full")))
    assert main([str(source), "--history-dir", str(tmp_path / "history")]) == 2
    assert "disk full" in capsys.readouterr().err


def test_cli_sarif_export_error_returns_error_code(tmp_path, capsys, monkeypatch):
    source = tmp_path / "clean.py"
    source.write_text("print('safe')\\n", encoding="utf-8")
    from secuscan import sarif
    monkeypatch.setattr(sarif, "export_sarif", lambda *_args: (_ for _ in ()).throw(OSError("read only")))
    assert main([str(source), "--sarif", str(tmp_path / "out.sarif"), "--no-history"]) == 2
    assert "read only" in capsys.readouterr().err


def test_cli_pdf_export_error_returns_error_code(tmp_path, capsys, monkeypatch):
    source = tmp_path / "clean.py"
    source.write_text("print('safe')\\n", encoding="utf-8")
    from secuscan import report_pdf
    monkeypatch.setattr(report_pdf, "export_pdf", lambda *_args: (_ for _ in ()).throw(OSError("disk full")))
    assert main([str(source), "--pdf", str(tmp_path / "out.pdf"), "--no-history"]) == 2
    assert "disk full" in capsys.readouterr().err


def test_cli_returns_error_when_dependency_audit_fails_unexpectedly(tmp_path, capsys, monkeypatch):
    source = tmp_path / "project"
    source.mkdir()
    (source / "requirements.txt").write_text("flask==3.0.0\\n", encoding="utf-8")
    monkeypatch.setattr(
        "secuscan.cli.scan_dependencies",
        lambda *_args: (_ for _ in ()).throw(
            __import__("secuscan.dependency_audit", fromlist=["DependencyAuditError"]).DependencyAuditError("unexpected failure")
        ),
    )
    assert main([str(source), "--dependencies", "--no-history"]) == 2
    assert "unexpected failure" in capsys.readouterr().err


def test_cli_history_and_show_history_are_mutually_exclusive(tmp_path):
    import pytest

    with pytest.raises(SystemExit) as exc:
        main(["--history", "--show-history", "abc", "--history-dir", str(tmp_path)])
    assert exc.value.code == 2


def test_cli_analysis_requires_a_path():
    import pytest

    with pytest.raises(SystemExit) as exc:
        main(["--no-history"])
    assert exc.value.code == 2


def test_main_handles_broken_pipe(monkeypatch):
    import secuscan.cli as cli

    monkeypatch.setattr(cli, "_main", lambda _argv: (_ for _ in ()).throw(BrokenPipeError()))
    class BrokenStdout:
        def close(self):
            raise OSError("already closed")
    monkeypatch.setattr(cli.sys, "stdout", BrokenStdout())
    assert cli.main([]) == cli.EXIT_CLEAN
