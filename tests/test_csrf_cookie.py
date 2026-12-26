from pathlib import Path

from secuscan.scanner import scan_directory


def _findings(tmp_path: Path, source: str):
    (tmp_path / "views.py").write_text(source, encoding="utf-8")
    return scan_directory(tmp_path).findings


def test_detects_django_csrf_exempt_view(tmp_path):
    source = (
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@csrf_exempt\n"
        "def update(request):\n"
        "    return None\n"
    )
    assert any(f.rule == "CSRF-001" for f in _findings(tmp_path, source))


def test_detects_aliased_csrf_exempt_decorator(tmp_path):
    source = (
        "from django.views.decorators.csrf import csrf_exempt as no_csrf\n"
        "@no_csrf\n"
        "def update(request):\n"
        "    return None\n"
    )
    assert any(f.rule == "CSRF-001" for f in _findings(tmp_path, source))


def test_detects_called_csrf_exempt_decorator(tmp_path):
    source = (
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@csrf_exempt()\n"
        "def update(request):\n"
        "    return None\n"
    )
    assert any(f.rule == "CSRF-001" for f in _findings(tmp_path, source))


def test_does_not_flag_regular_view_decorator(tmp_path):
    source = (
        "from django.contrib.auth.decorators import login_required\n"
        "@login_required\n"
        "def dashboard(request):\n"
        "    return None\n"
    )
    assert not [f for f in _findings(tmp_path, source) if f.rule == "CSRF-001"]


def test_detects_sensitive_cookie_without_secure_or_httponly(tmp_path):
    source = 'response.set_cookie("session_id", token)\n'
    assert any(f.rule == "COOKIE-001" for f in _findings(tmp_path, source))


def test_detects_sensitive_cookie_with_explicit_insecure_flags(tmp_path):
    source = 'response.set_cookie(key="auth_cookie", value=token, secure=False, httponly=False)\n'
    assert any(f.rule == "COOKIE-001" for f in _findings(tmp_path, source))


def test_does_not_flag_sensitive_cookie_with_secure_flags(tmp_path):
    source = 'response.set_cookie("session_id", token, secure=True, httponly=True, samesite="Lax")\n'
    assert not [f for f in _findings(tmp_path, source) if f.rule == "COOKIE-001"]



def test_detects_sensitive_cookie_samesite_none_without_secure(tmp_path):
    source = 'response.set_cookie("session_id", token, httponly=True, samesite="None")\n'
    assert any(f.rule == "COOKIE-002" for f in _findings(tmp_path, source))


def test_detects_samesite_none_case_insensitively(tmp_path):
    source = 'response.set_cookie("auth_token", token, secure=False, samesite="nOnE")\n'
    assert any(f.rule == "COOKIE-002" for f in _findings(tmp_path, source))


def test_does_not_flag_samesite_none_with_secure_cookie(tmp_path):
    source = 'response.set_cookie("session_id", token, secure=True, httponly=True, samesite="None")\n'
    assert not [f for f in _findings(tmp_path, source) if f.rule == "COOKIE-002"]


def test_does_not_flag_lax_or_strict_cookie_samesite(tmp_path):
    for value in ("Lax", "Strict"):
        source = f'response.set_cookie("session_id", token, samesite="{value}")\n'
        assert not [f for f in _findings(tmp_path, source) if f.rule == "COOKIE-002"]


def test_does_not_flag_non_sensitive_cookie(tmp_path):
    source = 'response.set_cookie("theme", "dark")\n'
    assert not [f for f in _findings(tmp_path, source) if f.rule == "COOKIE-001"]
