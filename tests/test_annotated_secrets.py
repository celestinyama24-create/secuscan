from pathlib import Path

from secuscan.scanner import scan_directory


def _rules(tmp_path: Path, source: str) -> set[str]:
    target = tmp_path / "annotated.py"
    target.write_text(source, encoding="utf-8")
    result = scan_directory(target)
    return {finding.rule for finding in result.findings}


def test_detects_annotated_password_assignment(tmp_path):
    rules = _rules(tmp_path, 'PASSWORD: str = "hardcoded-secret-value"\n')
    assert "SEC-001" in rules


def test_detects_annotated_attribute_secret_assignment(tmp_path):
    rules = _rules(tmp_path, 'self.api_key: str = "hardcoded-api-key-value"\n')
    assert "SEC-001" in rules


def test_does_not_flag_annotated_non_secret_or_empty_password(tmp_path):
    rules = _rules(
        tmp_path,
        'username: str = "celestin"\n'
        'password: str = ""\n'
        'tokenizer: str = "bert"\n',
    )
    assert "SEC-001" not in rules
