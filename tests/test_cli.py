"""Tests de l'interface en ligne de commande SecuScan."""

import json

from secuscan.cli import main


def test_cli_returns_zero_when_no_finding(tmp_path):
    source = tmp_path / "clean.py"
    source.write_text('print("hello")\n', encoding="utf-8")

    assert main([str(source)]) == 0


def test_cli_returns_one_for_high_finding_by_default(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("app.run(debug=True)\n", encoding="utf-8")

    assert main([str(source)]) == 1


def test_cli_fail_on_medium_includes_medium_findings(tmp_path):
    source = tmp_path / "template.html"
    source.write_text("<p>{{ user_input | safe }}</p>\n", encoding="utf-8")

    assert main([str(source), "--fail-on", "moyenne"]) == 1


def test_cli_fail_on_critical_ignores_medium_findings(tmp_path):
    source = tmp_path / "template.html"
    source.write_text("<p>{{ user_input | safe }}</p>\n", encoding="utf-8")

    assert main([str(source), "--fail-on", "critique"]) == 0


def test_cli_json_output_is_valid(tmp_path, capsys):
    source = tmp_path / "app.py"
    source.write_text('SECRET_KEY = "example-secret-value"\n', encoding="utf-8")

    exit_code = main([str(source), "--json"])
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 1
    assert output["tool"] == "secuscan"
    assert output["findings"][0]["rule"] == "SEC-001"
    assert output["findings"][0]["severity"] == "critique"
