from pathlib import Path

from secuscan.scanner import scan_directory


def _rules(tmp_path: Path, source: str) -> set[str]:
    target = tmp_path / "app.py"
    target.write_text(source, encoding="utf-8")
    return {finding.rule for finding in scan_directory(target).findings}


def test_detects_secret_in_framework_config_subscript(tmp_path):
    assert "SEC-001" in _rules(
        tmp_path, 'app.config["SECRET_KEY"] = "hardcoded-framework-secret"\n'
    )


def test_detects_admin_password_on_instance_attribute(tmp_path):
    assert "SEC-001" in _rules(
        tmp_path,
        "class Admin:\n"
        "    def __init__(self):\n"
        '        self.admin_password = "hardcoded-admin-password"\n',
    )


def test_detects_markup_safe_wrapper(tmp_path):
    assert "XSS-001" in _rules(
        tmp_path,
        "from markupsafe import Markup\n"
        "from flask import request\n"
        "Markup(request.args.get('name'))\n",
    )


def test_detects_request_controlled_urlopen(tmp_path):
    assert "SSRF-001" in _rules(
        tmp_path,
        "from urllib.request import urlopen\n"
        "from flask import request\n"
        "urlopen(request.args.get('url'))\n",
    )


def test_detects_request_controlled_send_file_path(tmp_path):
    assert "PATH-001" in _rules(
        tmp_path,
        "from flask import request, send_file\n"
        "send_file('/data/' + request.args.get('name'))\n",
    )


def test_detects_lxml_xxe_options_in_parser_call(tmp_path):
    assert "XXE-001" in _rules(
        tmp_path,
        "from lxml import etree\n"
        "etree.fromstring(untrusted_xml, parser=etree.XMLParser(resolve_entities=True))\n",
    )


def test_does_not_flag_static_urlopen_or_safe_xml_parser(tmp_path):
    rules = _rules(
        tmp_path,
        "from urllib.request import urlopen\n"
        "from lxml import etree\n"
        "urlopen('https://example.com/status')\n"
        "parser = etree.XMLParser(resolve_entities=False, load_dtd=False)\n",
    )
    assert "SSRF-001" not in rules
    assert "XXE-001" not in rules


def test_does_not_flag_fixed_literal_shell_command(tmp_path):
    assert "CMD-002" not in _rules(
        tmp_path,
        "import subprocess\\nsubprocess.run('git status', shell=True)\\n",
    )


def test_flags_dynamic_shell_command_expression(tmp_path):
    assert "CMD-002" in _rules(
        tmp_path,
        "import subprocess\\nfrom flask import request\\n"
        "subprocess.run(f'echo {request.args.get(\"value\")}', shell=True)\\n",
    )
