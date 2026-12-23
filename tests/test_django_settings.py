from pathlib import Path

from secuscan.scanner import scan_directory


def _findings(tmp_path: Path, source: str):
    (tmp_path / "settings.py").write_text(source, encoding="utf-8")
    return scan_directory(tmp_path).findings


def test_detects_django_debug_true_setting(tmp_path):
    findings = _findings(tmp_path, "DEBUG = True\n")
    assert any(f.rule == "CFG-001" for f in findings)


def test_detects_annotated_django_debug_true_setting(tmp_path):
    findings = _findings(tmp_path, "DEBUG: bool = True\n")
    assert any(f.rule == "CFG-001" for f in findings)


def test_detects_debug_true_in_config_mapping(tmp_path):
    findings = _findings(tmp_path, "SETTINGS = {'DEBUG': True}\n")
    assert any(f.rule == "CFG-001" for f in findings)


def test_detects_debug_true_in_flask_config_update(tmp_path):
    findings = _findings(tmp_path, "app.config.update(DEBUG=True)\n")
    assert any(f.rule == "CFG-001" for f in findings)


def test_does_not_flag_debug_false_or_unrelated_debug_keyword(tmp_path):
    findings = _findings(
        tmp_path,
        "DEBUG = False\n"
        "logger.configure(debug=True)\n",
    )
    assert not [f for f in findings if f.rule == "CFG-001"]


def test_detects_secret_cookie_key_in_django_settings(tmp_path):
    findings = _findings(tmp_path, 'SECRET_COOKIE_KEY = "PYGOAT"\n')
    assert any(f.rule == "SEC-001" for f in findings)
