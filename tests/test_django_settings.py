from pathlib import Path

import pytest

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


@pytest.mark.parametrize("source", [
    "SECURE_SSL_REDIRECT = False\n",
    "SECURE_CONTENT_TYPE_NOSNIFF: bool = False\n",
    "SECURE_HSTS_SECONDS = 0\n",
    "SECURE_HSTS_SECONDS = -1\n",
    "ALLOWED_HOSTS = ['*']\n",
    "SETTINGS = {'SECURE_SSL_REDIRECT': False}\n",
    "SETTINGS = {'ALLOWED_HOSTS': ['*']}\n",
])
def test_detects_insecure_django_deployment_settings(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert any(f.rule == "CFG-002" for f in findings)


@pytest.mark.parametrize("source", [
    "SECURE_SSL_REDIRECT = True\n",
    "SECURE_CONTENT_TYPE_NOSNIFF = True\n",
    "SECURE_HSTS_SECONDS = 31536000\n",
    "ALLOWED_HOSTS = ['example.com', '.example.com']\n",
    "DEBUG = False\n",
    "SECURE_HSTS_SECONDS = True\n",
])
def test_does_not_flag_safe_or_unrelated_django_settings(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert not [f for f in findings if f.rule == "CFG-002"]


@pytest.mark.parametrize("source", [
    "SESSION_COOKIE_SECURE = False\n",
    "CSRF_COOKIE_SECURE: bool = False\n",
    "SETTINGS = {'SESSION_COOKIE_SECURE': False}\n",
    "SETTINGS = {'CSRF_COOKIE_SECURE': False}\n",
])
def test_detects_django_session_and_csrf_cookies_without_secure(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert any(f.rule == "COOKIE-003" for f in findings)


@pytest.mark.parametrize("source", [
    "SESSION_COOKIE_SECURE = True\n",
    "CSRF_COOKIE_SECURE = True\n",
    "SESSION_COOKIE_HTTPONLY = True\n",
    "CSRF_COOKIE_HTTPONLY = False\n",
    "SESSION_COOKIE_SAMESITE = \"Lax\"\n",
])
def test_does_not_flag_secure_or_unrelated_cookie_settings(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert not [f for f in findings if f.rule == "COOKIE-003"]


@pytest.mark.parametrize("source", [
    "SESSION_COOKIE_HTTPONLY = False\n",
    "SESSION_COOKIE_HTTPONLY: bool = False\n",
    "SETTINGS = {'SESSION_COOKIE_HTTPONLY': False}\n",
])
def test_detects_django_session_cookie_without_httponly(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert any(f.rule == "COOKIE-004" for f in findings)


@pytest.mark.parametrize("source", [
    "SESSION_COOKIE_HTTPONLY = True\n",
    "CSRF_COOKIE_HTTPONLY = False\n",
    "SESSION_COOKIE_SECURE = False\n",
])
def test_does_not_flag_safe_or_unrelated_httponly_settings(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert not [f for f in findings if f.rule == "COOKIE-004"]


@pytest.mark.parametrize("source", [
    'SECURE_REFERRER_POLICY = "unsafe-url"\\n',
    'SECURE_REFERRER_POLICY: str = "unsafe-url"\\n',
    'SETTINGS = {"SECURE_REFERRER_POLICY": "unsafe-url"}\\n',
    'SECURE_CROSS_ORIGIN_OPENER_POLICY = "unsafe-none"\\n',
    'SETTINGS = {"SECURE_CROSS_ORIGIN_OPENER_POLICY": "unsafe-none"}\\n',
])
def test_detects_unsafe_django_browser_policies(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert any(f.rule == "CFG-003" for f in findings)


@pytest.mark.parametrize("source", [
    'SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"\\n',
    'SECURE_REFERRER_POLICY = "no-referrer"\\n',
    'SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"\\n',
    'SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin-allow-popups"\\n',
    'DEBUG = True\\n',
])
def test_does_not_flag_safe_or_unrelated_browser_policies(tmp_path, source):
    findings = _findings(tmp_path, source)
    assert not [f for f in findings if f.rule == "CFG-003"]
