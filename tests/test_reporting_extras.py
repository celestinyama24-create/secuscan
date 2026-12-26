"""Tests de l'export SARIF, de la ligne de base et du mode audit client."""

import json
from pathlib import Path

from secuscan.cli import main
from secuscan.report import build_report
from secuscan.sarif import build_sarif
from secuscan.scanner import ScanResult, SEV_CRITICAL, SEV_HIGH


def _result_two_findings() -> ScanResult:
    result = ScanResult()
    result.add("app/db.py", 12, "SQLI-002", SEV_CRITICAL,
               "Requête SQL construite par concaténation : injection SQL possible.",
               "Utiliser des requêtes paramétrées.")
    result.add("app/views.py", 30, "TLS-001", SEV_HIGH,
               "verify=False désactive la vérification du certificat TLS.",
               "Garder verify=True.")
    return result


def test_sarif_structure():
    payload = build_report(_result_two_findings(), target="app")
    sarif = build_sarif(payload)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "SecuScan"
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == {"SQLI-002", "TLS-001"}
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["SQLI-002"] == "error"
    assert levels["TLS-001"] == "error"
    first = run["results"][0]["locations"][0]["physicalLocation"]
    assert first["region"]["startLine"] == 12
    assert first["artifactLocation"]["uri"] == "app/db.py"


def test_sarif_export_roundtrip(tmp_path: Path):
    payload = build_report(_result_two_findings(), target="app")
    target = tmp_path / "rapport.sarif"
    from secuscan.sarif import export_sarif
    export_sarif(payload, target)
    loaded = json.loads(target.read_text(encoding="utf-8"))
    assert loaded["runs"][0]["results"]


def test_baseline_detects_new_and_fixed(tmp_path: Path):
    from secuscan.baseline import diff_findings, load_baseline

    ancien = build_report(_result_two_findings(), target="app")
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps(ancien), encoding="utf-8")
    baseline = load_baseline(baseline_file)

    # Scan courant : la faille TLS est corrigée, une nouvelle faille apparaît.
    result = ScanResult()
    result.add("app/db.py", 12, "SQLI-002", SEV_CRITICAL,
               "Requête SQL construite par concaténation : injection SQL possible.",
               "Utiliser des requêtes paramétrées.")
    result.add("app/cmd.py", 5, "CMD-001", SEV_CRITICAL,
               "os.system() exécute une commande shell.",
               "Préférer subprocess avec shell=False.")

    new_findings, fixed = diff_findings(result.findings, baseline)
    assert [f.rule for f in new_findings] == ["CMD-001"]
    assert fixed == [["TLS-001", "app/views.py",
                      "verify=False désactive la vérification du certificat TLS."]]


def test_baseline_ignores_line_shift(tmp_path: Path):
    from secuscan.baseline import diff_findings, load_baseline

    baseline_result = ScanResult()
    baseline_result.add(
        "app/db.py", 12, "SQLI-002", SEV_CRITICAL,
        "Requête SQL construite par concaténation : injection SQL possible.",
        "Utiliser des requêtes paramétrées.",
    )
    ancien = build_report(baseline_result, target="app")
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(json.dumps(ancien), encoding="utf-8")
    baseline = load_baseline(baseline_file)

    # Même règle, même fichier, même message, ligne décalée : pas une régression.
    result = ScanResult()
    result.add("app/db.py", 40, "SQLI-002", SEV_CRITICAL,
               "Requête SQL construite par concaténation : injection SQL possible.",
               "Utiliser des requêtes paramétrées.")
    new_findings, fixed = diff_findings(result.findings, baseline)
    assert new_findings == []
    assert fixed == []


def test_cli_baseline_sarif_and_engagement(tmp_path: Path, capsys):
    # Code vulnérable : un secret critique.
    project = tmp_path / "projet"
    project.mkdir()
    (project / "settings.py").write_text('SECRET_KEY = "cle-trop-longue-1234"\n', encoding="utf-8")

    # Premier scan servant de ligne de base.
    baseline_file = tmp_path / "baseline.json"
    code_first = main([str(project), "--json", "--no-history",
                       "--client", "ACME SARL", "--engagement", "AUD-2026-001"])
    assert code_first == 1
    first_payload = json.loads(capsys.readouterr().out)
    assert first_payload["engagement"] == {"client": "ACME SARL", "reference": "AUD-2026-001"}
    baseline_file.write_text(json.dumps(first_payload), encoding="utf-8")

    # Second scan identique : plus aucun nouveau constat, code de sortie 0.
    sarif_file = tmp_path / "rapport.sarif"
    code_second = main([str(project), "--json", "--no-history",
                        "--baseline", str(baseline_file), "--sarif", str(sarif_file)])
    captured = capsys.readouterr()
    assert code_second == 0
    second_payload = json.loads(captured.out)
    assert second_payload["baseline"]["new_findings"] == 0
    assert second_payload["baseline"]["fixed_findings"] == 0

    # Le SARIF exporté avec la ligne de base ne contient que les nouveaux constats.
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"] == []


def test_baseline_rejects_non_secuscan_report(tmp_path: Path):
    from secuscan.baseline import load_baseline
    baseline_file = tmp_path / "foreign.json"
    baseline_file.write_text(
        json.dumps({"tool": "other-tool", "findings": []}),
        encoding="utf-8",
    )
    import pytest
    with pytest.raises(ValueError, match="rapport JSON SecuScan"):
        load_baseline(baseline_file)


def test_baseline_rejects_malformed_findings_entries(tmp_path: Path):
    from secuscan.baseline import load_baseline
    baseline_file = tmp_path / "malformed.json"
    baseline_file.write_text(
        json.dumps({"tool": "secuscan", "findings": ["not-an-object"]}),
        encoding="utf-8",
    )
    import pytest
    with pytest.raises(ValueError, match="rapport JSON SecuScan"):
        load_baseline(baseline_file)

def test_sarif_rule_indexes_match_deduplicated_driver_rules():
    result = _result_two_findings()
    result.add(
        "app/other.py", 44, "SQLI-002", SEV_CRITICAL,
        "Une deuxième requête SQL présente le même type de risque.",
        "Utiliser des requêtes paramétrées.",
    )
    sarif = build_sarif(build_report(result, target="app"))
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    results = run["results"]

    assert [rule["id"] for rule in rules] == ["SQLI-002", "TLS-001"]
    assert [item["ruleIndex"] for item in results] == [0, 1, 0]
    assert all(rules[item["ruleIndex"]]["id"] == item["ruleId"] for item in results)
