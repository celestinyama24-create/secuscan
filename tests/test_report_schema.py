"""Tests du contrat versionné des rapports JSON SecuScan."""
import json
from pathlib import Path

from secuscan.report import build_report
from secuscan.scanner import ScanResult, SEV_CRITICAL


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "report-1.2.schema.json"


def test_report_schema_is_valid_json_and_declares_contract():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["schema_version"] == {"const": "1.2"}
    assert set(schema["required"]) == {
        "schema_version", "tool", "version", "language",
        "target", "generated_at", "summary", "findings",
    }
    finding = schema["properties"]["findings"]["items"]
    assert set(finding["required"]) == {
        "file", "line", "rule", "severity", "message", "fix",
    }


def test_generated_report_matches_documented_required_fields():
    result = ScanResult()
    result.add(
        "app.py", 7, "SQLI-001", SEV_CRITICAL,
        "Requête SQL dynamique.", "Utiliser une requête paramétrée.",
    )
    report = build_report(result, target="project", client="Client", engagement="AUD-001")

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert set(schema["required"]).issubset(report)
    assert report["schema_version"] == schema["properties"]["schema_version"]["const"]
    assert report["tool"] == schema["properties"]["tool"]["const"]
    assert report["language"] in schema["properties"]["language"]["enum"]
    assert set(schema["properties"]["summary"]["required"]).issubset(report["summary"])
    assert set(schema["properties"]["findings"]["items"]["required"]).issubset(report["findings"][0])
    assert set(schema["properties"]["engagement"]["required"]).issubset(report["engagement"])

def test_json_schema_validates_generated_reports():
    from jsonschema import Draft202012Validator, FormatChecker

    result = ScanResult()
    result.add(
        "app.py", 7, "SQLI-001", SEV_CRITICAL,
        "Requête SQL dynamique.", "Utiliser une requête paramétrée.",
    )
    report = build_report(
        result, target="project", client="Client", engagement="AUD-001"
    )
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    validator.validate(report)


def test_json_schema_rejects_invalid_report_fields():
    import pytest
    from copy import deepcopy
    from jsonschema import Draft202012Validator, ValidationError

    result = ScanResult()
    result.add(
        "app.py", 7, "SQLI-001", SEV_CRITICAL,
        "Requête SQL dynamique.", "Utiliser une requête paramétrée.",
    )
    report = build_report(result, target="project")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)

    invalid = deepcopy(report)
    invalid["findings"][0]["line"] = 0
    with pytest.raises(ValidationError):
        validator.validate(invalid)

    invalid = deepcopy(report)
    invalid["schema_version"] = "9.9"
    with pytest.raises(ValidationError):
        validator.validate(invalid)
