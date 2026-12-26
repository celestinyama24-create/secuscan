from pathlib import Path

from secuscan.scanner import scan_directory


def _rules(tmp_path: Path, source: str) -> set[str]:
    (tmp_path / "views.py").write_text(source, encoding="utf-8")
    result = scan_directory(tmp_path)
    return {finding.rule for finding in result.findings}


def test_detects_open_redirect_from_flask_request_parameter(tmp_path):
    source = (
        "from flask import request, redirect\n"
        "def login():\n"
        "    return redirect(request.args.get('next'))\n"
    )
    assert "REDIR-001" in _rules(tmp_path, source)


def test_detects_open_redirect_through_intermediate_variable(tmp_path):
    source = (
        "from django.shortcuts import redirect\n"
        "def login(request):\n"
        "    destination = request.GET.get('return_to')\n"
        "    return redirect(destination)\n"
    )
    assert "REDIR-001" in _rules(tmp_path, source)


def test_detects_aliased_redirect_import(tmp_path):
    source = (
        "from flask import request, redirect as go\n"
        "def login():\n"
        "    target = request.args.get('url')\n"
        "    return go(target)\n"
    )
    assert "REDIR-001" in _rules(tmp_path, source)


def test_does_not_flag_constant_internal_redirect(tmp_path):
    source = "from flask import redirect\nredirect('/dashboard')\n"
    assert "REDIR-001" not in _rules(tmp_path, source)


def test_does_not_flag_unrelated_redirect_method(tmp_path):
    source = "response.redirect('/dashboard')\n"
    assert "REDIR-001" not in _rules(tmp_path, source)


def test_does_not_flag_request_parameter_in_flask_url_for_redirect(tmp_path):
    source = (
        "from flask import request, redirect, url_for\n"
        "def profile():\n"
        "    user_id = request.args.get('id', type=int)\n"
        "    return redirect(url_for('user_detail', user_id=user_id))\n"
    )
    assert "REDIR-001" not in _rules(tmp_path, source)


def test_flags_redirect_guard_that_checks_only_urlsplit_netloc(tmp_path):
    source = (
        "from flask import request, redirect, url_for\n"
        "from urllib.parse import urlsplit\n"
        "def login():\n"
        "    next_page = request.args.get('next')\n"
        "    if not next_page or urlsplit(next_page).netloc != '':\n"
        "        next_page = url_for('main.index')\n"
        "    return redirect(next_page)\n"
    )
    assert "REDIR-001" in _rules(tmp_path, source)


def test_open_redirect_finding_explains_scheme_validation(tmp_path):
    source = (
        "from flask import request, redirect, url_for\n"
        "from urllib.parse import urlsplit\n"
        "def login():\n"
        "    next_page = request.args.get('next')\n"
        "    if not next_page or urlsplit(next_page).netloc != '':\n"
        "        next_page = url_for('main.index')\n"
        "    return redirect(next_page)\n"
    )
    (tmp_path / "views.py").write_text(source, encoding="utf-8")
    result = scan_directory(tmp_path)
    finding = next(item for item in result.findings if item.rule == "REDIR-001")
    assert "schéma" in finding.message
    assert "scheme et netloc" in finding.fix


def test_detects_open_redirect_through_fastapi_redirect_response(tmp_path):
    source = (
        "from fastapi import Request\\n"
        "from fastapi.responses import RedirectResponse\\n"
        "async def login(request: Request):\\n"
        "    return RedirectResponse(request.query_params.get('next'))\\n"
    )
    assert "REDIR-001" in _rules(tmp_path, source)


def test_detects_open_redirect_through_aliased_starlette_response(tmp_path):
    source = (
        "from starlette.responses import RedirectResponse as Redirect\\n"
        "from fastapi import Request\\n"
        "async def login(request: Request):\\n"
        "    target = request.query_params.get('next')\\n"
        "    return Redirect(target)\\n"
    )
    assert "REDIR-001" in _rules(tmp_path, source)


def test_does_not_flag_constant_fastapi_redirect_response(tmp_path):
    source = (
        "from fastapi.responses import RedirectResponse\\n"
        "RedirectResponse('/dashboard')\\n"
    )
    assert "REDIR-001" not in _rules(tmp_path, source)
