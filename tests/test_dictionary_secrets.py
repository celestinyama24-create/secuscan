from pathlib import Path

from secuscan.scanner import scan_directory


def _findings(tmp_path: Path, source: str):
    target = tmp_path / "dictionary_secrets.py"
    target.write_text(source, encoding="utf-8")
    return scan_directory(target).findings


def test_detects_hardcoded_password_in_dictionary(tmp_path):
    findings = _findings(
        tmp_path,
        'config = {"password": "hardcoded-password-value"}\n',
    )
    assert any(finding.rule == "SEC-001" for finding in findings)


def test_detects_api_key_in_nested_dictionary(tmp_path):
    findings = _findings(
        tmp_path,
        'config = {"database": {"api_key": "hardcoded-api-key-value"}}\n',
    )
    assert any(finding.rule == "SEC-001" for finding in findings)


def test_detects_multiple_secret_keys_in_dictionary(tmp_path):
    findings = _findings(
        tmp_path,
        'config = {"secret_key": "hardcoded-secret-value", "access_token": "hardcoded-token-value"}\n',
    )
    assert sum(finding.rule == "SEC-001" for finding in findings) == 2


def test_does_not_flag_non_secret_or_non_literal_dictionary_values(tmp_path):
    findings = _findings(
        tmp_path,
        'config = {'
        '"username": "celestin", '
        '"password": "", '
        '"api_key": api_key, '
        '"tokenizer": "bert", '
        '"token_url": "https://example.com/token"'
        '}\n',
    )
    assert not [finding for finding in findings if finding.rule == "SEC-001"]


def test_does_not_flag_dictionary_with_variable_key(tmp_path):
    findings = _findings(
        tmp_path,
        'config = {secret_name: "hardcoded-secret-value"}\n',
    )
    assert not [finding for finding in findings if finding.rule == "SEC-001"]
