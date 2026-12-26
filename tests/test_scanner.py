"""Tests de SecuScan : chaque règle est vérifiée sur un extrait vulnérable."""

from pathlib import Path

import pytest

from secuscan.scanner import scan_directory


def _scan(tmp_path: Path, code: str, filename: str = "app.py") -> dict:
    (tmp_path / filename).write_text(code, encoding="utf-8")
    result = scan_directory(tmp_path)
    return {f.rule: f for f in result.findings}


def test_detects_fstring_sql_injection(tmp_path):
    f = _scan(tmp_path, 'q = f"SELECT * FROM u WHERE id = {uid}"\ncursor.execute(q)\n')
    assert "SQLI-003" in f or "SQLI-001" in f


def test_detects_concatenated_sql(tmp_path):
    f = _scan(tmp_path, 'cursor.execute("SELECT * FROM u WHERE n = \'" + name + "\'")\n')
    assert "SQLI-002" in f


def test_detects_hardcoded_secret(tmp_path):
    f = _scan(tmp_path, 'SECRET_KEY = "supersecret123"\n')
    assert "SEC-001" in f


def test_detects_debug_true(tmp_path):
    f = _scan(tmp_path, "app.run(debug=True)\n")
    assert "CFG-001" in f


def test_detects_os_system(tmp_path):
    f = _scan(tmp_path, "import os\nos.system(cmd)\n")
    assert "CMD-001" in f


def test_does_not_flag_os_system_with_fixed_literal_command(tmp_path):
    f = _scan(tmp_path, "import os\nos.system('pybabel compile -d app/translations')\n")
    assert "CMD-001" not in f


def test_detects_os_system_with_dynamic_concatenated_command(tmp_path):
    f = _scan(tmp_path, "import os\nos.system('pybabel init -l ' + language)\n")
    assert "CMD-001" in f


def test_detects_shell_true(tmp_path):
    f = _scan(tmp_path, "import subprocess\nsubprocess.run(cmd, shell=True)\n")
    assert "CMD-002" in f


def test_detects_reflected_xss_in_django_http_response(tmp_path):
    f = _scan(
        tmp_path,
        "from django.http import HttpResponse\n"
        "def view(request):\n"
        "    return HttpResponse('<h1>' + request.GET.get('name') + '</h1>')\n",
    )
    assert "XSS-003" in f


def test_detects_reflected_xss_in_flask_response_alias(tmp_path):
    f = _scan(
        tmp_path,
        "from flask import Response as HtmlResponse, request\n"
        "def view():\n"
        "    return HtmlResponse('<p>' + request.args.get('q') + '</p>')\n",
    )
    assert "XSS-003" in f


def test_does_not_flag_html_escaped_response_content(tmp_path):
    f = _scan(
        tmp_path,
        "from django.http import HttpResponse\n"
        "from html import escape\n"
        "def view(request):\n"
        "    return HttpResponse('<p>' + escape(request.GET.get('name')) + '</p>')\n",
    )
    assert "XSS-003" not in f


def test_does_not_flag_explicit_plain_text_response(tmp_path):
    f = _scan(
        tmp_path,
        "from django.http import HttpResponse\n"
        "def view(request):\n"
        "    return HttpResponse(request.GET.get('name'), content_type='text/plain')\n",
    )
    assert "XSS-003" not in f


def test_does_not_flag_json_response_helper(tmp_path):
    f = _scan(
        tmp_path,
        "from django.http import JsonResponse\n"
        "def view(request):\n"
        "    return JsonResponse({'name': request.GET.get('name')})\n",
    )
    assert "XSS-003" not in f


def test_detects_mark_safe(tmp_path):
    f = _scan(tmp_path, "from django.utils.safestring import mark_safe\nmark_safe(html)\n")
    assert "XSS-001" in f


def test_detects_unsafe_yaml(tmp_path):
    f = _scan(tmp_path, "import yaml\ncfg = yaml.load(stream)\n")
    assert "DESER-001" in f


def test_detects_pickle_loads(tmp_path):
    f = _scan(tmp_path, "import pickle\ndata = pickle.loads(blob)\n")
    assert "DESER-002" in f


def test_detects_pickle_load(tmp_path):
    f = _scan(tmp_path, "import pickle\nwith open('payload', 'rb') as stream:\n    pickle.load(stream)\n")
    assert "DESER-002" in f


def test_detects_imported_pickle_load_alias(tmp_path):
    f = _scan(tmp_path, "from pickle import load as load_payload\nload_payload(stream)\n")
    assert "DESER-002" in f


def test_detects_yaml_unsafe_load(tmp_path):
    f = _scan(tmp_path, "import yaml\nyaml.unsafe_load(payload)\n")
    assert "DESER-001" in f


def test_detects_yaml_explicit_unsafe_loader(tmp_path):
    f = _scan(tmp_path, "import yaml\nyaml.load(payload, Loader=yaml.UnsafeLoader)\n")
    assert "DESER-001" in f


def test_detects_yaml_load_all_without_safe_loader(tmp_path):
    f = _scan(tmp_path, "import yaml\nfor item in yaml.load_all(stream):\n    pass\n")
    assert "DESER-001" in f


def test_detects_yaml_unsafe_load_all(tmp_path):
    f = _scan(tmp_path, "import yaml\nitems = yaml.unsafe_load_all(stream)\n")
    assert "DESER-001" in f


def test_detects_imported_yaml_load_all_alias(tmp_path):
    f = _scan(tmp_path, "from yaml import load_all as read_documents\nread_documents(stream)\n")
    assert "DESER-001" in f


def test_does_not_flag_yaml_load_all_with_safe_loader(tmp_path):
    f = _scan(tmp_path, "import yaml\nitems = yaml.load_all(stream, Loader=yaml.SafeLoader)\n")
    assert "DESER-001" not in f


def test_does_not_flag_yaml_safe_loader_alias(tmp_path):
    f = _scan(tmp_path, "from yaml import load, SafeLoader\nload(payload, Loader=SafeLoader)\n")
    assert "DESER-001" not in f


def test_detects_tar_extractall_without_safe_filter(tmp_path):
    f = _scan(
        tmp_path,
        "import tarfile\n"
        "with tarfile.open('archive.tar') as archive:\n"
        "    archive.extractall('/tmp/output')\n",
    )
    assert "ARCHIVE-001" in f


def test_detects_tar_extractall_with_module_alias(tmp_path):
    f = _scan(
        tmp_path,
        "import tarfile as tf\n"
        "with tf.open('archive.tar') as bundle:\n"
        "    bundle.extractall('/tmp/output')\n",
    )
    assert "ARCHIVE-001" in f


def test_detects_explicit_fully_trusted_tar_filter(tmp_path):
    f = _scan(
        tmp_path,
        "import tarfile\n"
        "with tarfile.open('archive.tar') as archive:\n"
        "    archive.extractall('/tmp/output', filter='fully_trusted')\n",
    )
    assert "ARCHIVE-001" in f


def test_does_not_flag_tar_extraction_with_data_filter(tmp_path):
    f = _scan(
        tmp_path,
        "import tarfile\n"
        "with tarfile.open('archive.tar') as archive:\n"
        "    archive.extractall('/tmp/output', filter='data')\n",
    )
    assert "ARCHIVE-001" not in f


def test_detects_insecure_tempfile_mktemp(tmp_path):
    f = _scan(tmp_path, "import tempfile\npath = tempfile.mktemp()\n")
    assert "TMP-001" in f


def test_detects_imported_tempfile_mktemp_alias(tmp_path):
    f = _scan(
        tmp_path,
        "from tempfile import mktemp as temporary_name\n"
        "path = temporary_name()\n",
    )
    assert "TMP-001" in f


def test_does_not_flag_atomic_tempfile_creation(tmp_path):
    f = _scan(
        tmp_path,
        "import tempfile\n"
        "fd, path = tempfile.mkstemp()\n"
        "with tempfile.NamedTemporaryFile() as stream:\n"
        "    pass\n",
    )
    assert "TMP-001" not in f


def test_detects_unverified_ssl_context(tmp_path):
    f = _scan(tmp_path, "import ssl\ncontext = ssl._create_unverified_context()\n")
    assert "TLS-002" in f


def test_detects_imported_unverified_ssl_context_alias(tmp_path):
    f = _scan(
        tmp_path,
        "from ssl import _create_unverified_context as insecure_context\n"
        "context = insecure_context()\n",
    )
    assert "TLS-002" in f


def test_does_not_flag_verified_default_ssl_context(tmp_path):
    f = _scan(tmp_path, "import ssl\ncontext = ssl.create_default_context()\n")
    assert "TLS-002" not in f


def test_detects_obsolete_tls_context_protocol(tmp_path):
    f = _scan(
        tmp_path,
        "import ssl\ncontext = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n",
    )
    assert "TLS-003" in f


def test_detects_obsolete_tls_protocol_with_module_alias(tmp_path):
    f = _scan(
        tmp_path,
        "import ssl as tls\ncontext = tls.SSLContext(tls.PROTOCOL_TLSv1_1)\n",
    )
    assert "TLS-003" in f


def test_detects_imported_obsolete_tls_protocol_alias(tmp_path):
    f = _scan(
        tmp_path,
        "from ssl import SSLContext, PROTOCOL_TLSv1 as OLD_TLS\n"
        "context = SSLContext(OLD_TLS)\n",
    )
    assert "TLS-003" in f


def test_does_not_flag_modern_tls_client_context(tmp_path):
    f = _scan(
        tmp_path,
        "import ssl\ncontext = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n",
    )
    assert "TLS-003" not in f


def test_detects_verify_false(tmp_path):
    f = _scan(tmp_path, "import requests\nrequests.get(url, verify=False)\n")
    assert "TLS-001" in f


def test_detects_md5_used_for_security(tmp_path):
    f = _scan(tmp_path, "import hashlib\ndigest = hashlib.md5(data).hexdigest()\n")
    assert "CRYPTO-001" in f


def test_detects_sha1_import_alias(tmp_path):
    f = _scan(
        tmp_path,
        "from hashlib import sha1 as legacy_digest\n"
        "digest = legacy_digest(data).hexdigest()\n",
    )
    assert "CRYPTO-001" in f


def test_does_not_flag_hashlib_md5_explicitly_used_for_non_security(tmp_path):
    f = _scan(
        tmp_path,
        "import hashlib\n"
        "digest = hashlib.md5(data, usedforsecurity=False).hexdigest()\n",
    )
    assert "CRYPTO-001" not in f


def test_does_not_flag_unrelated_md5_function(tmp_path):
    f = _scan(tmp_path, "digest = legacy.md5(data)\n")
    assert "CRYPTO-001" not in f




def test_detects_jwt_decode_with_signature_verification_disabled(tmp_path):
    f = _scan(
        tmp_path,
        "import jwt\n"
        "claims = jwt.decode(token, options={\"verify_signature\": False})\n",
    )
    assert "JWT-001" in f


def test_detects_jwt_decode_verify_false_through_import_alias(tmp_path):
    f = _scan(
        tmp_path,
        "from jwt import decode as read_token\n"
        "claims = read_token(token, key, verify=False)\n",
    )
    assert "JWT-001" in f


def test_does_not_flag_jwt_decode_with_signature_verification_enabled(tmp_path):
    f = _scan(
        tmp_path,
        "import jwt\n"
        "claims = jwt.decode(token, key, algorithms=[\"HS256\"], options={\"verify_signature\": True})\n",
    )
    assert "JWT-001" not in f


def test_detects_jwt_encode_with_none_algorithm(tmp_path):
    f = _scan(
        tmp_path,
        "import jwt\n"
        "token = jwt.encode(claims, key, algorithm=\"none\")\n",
    )
    assert "JWT-002" in f


def test_detects_jwt_decode_allowing_none_algorithm_through_module_alias(tmp_path):
    f = _scan(
        tmp_path,
        "import jwt as tokens\n"
        "claims = tokens.decode(token, key, algorithms=[\"HS256\", \"none\"])\n",
    )
    assert "JWT-002" in f


def test_does_not_flag_jwt_encode_with_signed_algorithm(tmp_path):
    f = _scan(
        tmp_path,
        "import jwt\n"
        "token = jwt.encode(claims, key, algorithm=\"HS256\")\n",
    )
    assert "JWT-002" not in f


def test_clean_code_has_no_findings(tmp_path):
    f = _scan(
        tmp_path,
        'import sqlite3\n'
        'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n'
        'PASSWORD = None\n',
    )
    assert not f, f"Constats inattendus : {list(f)}"


def test_template_safe_filter(tmp_path):
    code = "<div>{{ user_input | safe }}</div>\n"
    f = _scan(tmp_path, code, filename="page.html")
    assert "XSS-010" in f


def test_scans_single_python_file(tmp_path):
    source = tmp_path / "single.py"
    source.write_text('SECRET_KEY = "not-a-real-key-123"\n', encoding="utf-8")
    result = scan_directory(source)
    assert any(item.rule == "SEC-001" for item in result.findings)


def test_scans_single_html_file(tmp_path):
    source = tmp_path / "single.html"
    source.write_text("<p>{{ value | safe }}</p>\n", encoding="utf-8")
    result = scan_directory(source)
    assert any(item.rule == "XSS-010" for item in result.findings)


def test_detects_dynamic_sql_in_sqlalchemy_exec_driver_sql(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(name):\n"
        "    statement = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "    connection.exec_driver_sql(statement)\n",
    )
    assert "SQLI-001" in findings


def test_detects_dynamic_sql_passed_by_statement_keyword(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(name):\n"
        "    statement = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "    session.execute(statement=statement)\n",
    )
    assert "SQLI-001" in findings


def test_detects_dynamic_sql_passed_by_operation_keyword(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(name):\n"
        "    operation = \"SELECT * FROM users WHERE name = '%s'\" % name\n"
        "    cursor.execute(operation=operation)\n",
    )
    assert "SQLI-002" in findings


def test_does_not_flag_parameterized_sqlalchemy_statement_keyword(tmp_path):
    findings = _scan(
        tmp_path,
        'session.execute(statement=\"SELECT * FROM users WHERE id = :id\", params={\"id\": user_id})\n',
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_dynamic_sql_in_django_queryset_raw(tmp_path):
    findings = _scan(
        tmp_path,
        "def search(name):\n"
        "    query = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n"
        "    return User.objects.raw(query)\n",
    )
    assert "SQLI-002" in findings


def test_detects_dynamic_sql_passed_to_query_db_wrapper(tmp_path):
    findings = _scan(
        tmp_path,
        "def create_user(username):\n"
        "    query = \"INSERT INTO users (username) VALUES ('%s')\" % username\n"
        "    query_db(query, [], False, True)\n",
    )
    assert "SQLI-002" in findings


def test_does_not_flag_parameterized_sql_passed_to_query_db_wrapper(tmp_path):
    findings = _scan(
        tmp_path,
        'query_db("SELECT * FROM users WHERE id = ?", (user_id,))\n',
    )
    assert "SQLI-002" not in findings


def test_does_not_flag_parameterized_sql(tmp_path):
    findings = _scan(
        tmp_path,
        'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))\n',
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings

# Tests de non-régression : distinguer les fonctions selon leur module et contexte.

def test_does_not_confuse_json_load_with_yaml_load(tmp_path):
    findings = _scan(tmp_path, "import json\njson.load(stream)\n")
    assert "DESER-001" not in findings


def test_does_not_confuse_platform_system_with_os_system(tmp_path):
    findings = _scan(tmp_path, "import platform\nplatform.system()\n")
    assert "CMD-001" not in findings


def test_does_not_confuse_model_eval_with_builtin_eval(tmp_path):
    findings = _scan(tmp_path, "model.eval()\n")
    assert "EVAL-001" not in findings


def test_does_not_flag_tokenizer_or_token_url_as_secret(tmp_path):
    findings = _scan(tmp_path, 'tokenizer = "bert"\nTOKEN_URL = "https://example.com/token"\n')
    assert "SEC-001" not in findings


def test_detects_subprocess_popen_shell_true(tmp_path):
    findings = _scan(tmp_path, "import subprocess\nsubprocess.Popen(cmd, shell=True)\n")
    assert "CMD-002" in findings


def test_detects_subprocess_check_output_shell_true(tmp_path):
    findings = _scan(tmp_path, "import subprocess\nsubprocess.check_output(cmd, shell=True)\n")
    assert "CMD-002" in findings


def test_detects_password_attribute_assignment(tmp_path):
    findings = _scan(tmp_path, 'self.password = "hardcoded-secret"\n')
    assert "SEC-001" in findings


def test_detects_password_keyword_argument(tmp_path):
    findings = _scan(tmp_path, 'connect(password="hardcoded-secret")\n')
    assert "SEC-001" in findings


def test_does_not_flag_yaml_safe_load(tmp_path):
    findings = _scan(tmp_path, "import yaml\nyaml.safe_load(stream)\n")
    assert "DESER-001" not in findings


def test_does_not_flag_render_template_string_with_literal_template(tmp_path):
    findings = _scan(tmp_path, 'from flask import render_template_string\nrender_template_string("<p>{{ name }}</p>", name=user)\n')
    assert "XSS-002" not in findings


def test_does_not_flag_render_template_string_with_named_static_template(tmp_path):
    findings = _scan(
        tmp_path,
        'from flask import render_template_string\n'
        'TEMPLATE = "<p>{{ name }}</p>"\n'
        'render_template_string(TEMPLATE, name=user)\n',
    )
    assert "XSS-002" not in findings


def test_detects_dynamic_render_template_string(tmp_path):
    findings = _scan(
        tmp_path,
        'from flask import render_template_string\n'
        'render_template_string(f"<p>{user_input}</p>")\n',
    )
    assert "XSS-002" in findings


def test_secuscan_dashboard_does_not_flag_its_static_template():
    from secuscan.scanner import ScanResult, scan_python_file

    dashboard = Path(__file__).parents[1] / "secuscan" / "web.py"
    result = ScanResult()
    scan_python_file(dashboard, result)
    assert not [finding for finding in result.findings if finding.rule == "XSS-002"]


def test_flags_safe_filter_inside_static_render_template_string(tmp_path):
    findings = _scan(
        tmp_path,
        'from flask import render_template_string\n'
        'TEMPLATE = "<p>{{ user_input|safe }}</p>"\n'
        'render_template_string(TEMPLATE)\n',
    )
    assert "XSS-002" in findings


def test_detects_database_credentials_in_python_url_literal(tmp_path):
    findings = _scan(
        tmp_path,
        'DATABASE_URL = "postgresql://app:hardcoded-db-pass@localhost/app"\n',
    )
    assert "SEC-002" in findings


def test_detects_mysql_jdbc_url_credentials(tmp_path):
    findings = _scan(
        tmp_path,
        'JDBC_URL = "jdbc:mysql://app:hardcoded-db-pass@localhost/app"\n',
    )
    assert "SEC-002" in findings


def test_does_not_flag_database_url_without_credentials(tmp_path):
    findings = _scan(
        tmp_path,
        'DATABASE_URL = "postgresql://localhost/app"\n'
        'API_URL = "https://example.com/api"\n',
    )
    assert "SEC-002" not in findings


def test_detects_os_popen_command_execution(tmp_path):
    findings = _scan(tmp_path, "import os\nos.popen(user_command)\n")
    assert "CMD-003" in findings


def test_detects_os_popen_with_module_alias(tmp_path):
    findings = _scan(tmp_path, "import os as operating_system\noperating_system.popen(command)\n")
    assert "CMD-003" in findings


def test_detects_asyncio_create_subprocess_shell(tmp_path):
    findings = _scan(tmp_path, "import asyncio\nasyncio.create_subprocess_shell(command)\n")
    assert "CMD-003" in findings


def test_detects_imported_asyncio_shell_api_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "from asyncio import create_subprocess_shell as launch_shell\nlaunch_shell(command)\n",
    )
    assert "CMD-003" in findings


def test_does_not_flag_asyncio_create_subprocess_exec(tmp_path):
    findings = _scan(tmp_path, "import asyncio\nasyncio.create_subprocess_exec(program, argument)\n")
    assert "CMD-003" not in findings


def test_does_not_confuse_unrelated_popen_method(tmp_path):
    findings = _scan(tmp_path, "process.popen(command)\n")
    assert "CMD-003" not in findings



def test_detects_request_path_passed_to_open(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\nopen(request.args.get('file'))\n",
    )
    assert "PATH-001" in findings


def test_detects_request_path_nested_in_os_path_join(tmp_path):
    findings = _scan(
        tmp_path,
        "import os\nfrom flask import request\nopen(os.path.join('/srv/uploads', request.args['name']))\n",
    )
    assert "PATH-001" in findings


def test_detects_request_path_with_pathlib_read_text(tmp_path):
    findings = _scan(
        tmp_path,
        "from pathlib import Path\nfrom flask import request\nPath(request.args.get('file')).read_text()\n",
    )
    assert "PATH-001" in findings


def test_does_not_flag_constant_file_path(tmp_path):
    findings = _scan(tmp_path, "open('/srv/app/config.json').read()\n")
    assert "PATH-001" not in findings


def test_does_not_flag_request_data_not_used_as_file_path(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\nname = request.args.get('name')\nprint(name)\n",
    )
    assert "PATH-001" not in findings


def test_detects_path_traversal_through_intermediate_variables(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import os\n"
        "filename = request.args.get('file')\n"
        "path = os.path.join('/srv/uploads', filename)\n"
        "open(path)\n",
    )
    assert "PATH-001" in findings


def test_detects_path_traversal_through_multiple_assignments(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "filename = request.form.get('name')\n"
        "candidate = filename\n"
        "open(candidate)\n",
    )
    assert "PATH-001" in findings


def test_does_not_flag_variable_after_safe_constant_reassignment(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "filename = request.args.get('file')\n"
        "filename = 'report.txt'\n"
        "open(filename)\n",
    )
    assert "PATH-001" not in findings


def test_detects_pathlib_path_built_from_tainted_variable(tmp_path):
    findings = _scan(
        tmp_path,
        "from pathlib import Path\n"
        "from flask import request\n"
        "filename = request.args.get('file')\n"
        "candidate = Path(filename)\n"
        "candidate.read_text()\n",
    )
    assert "PATH-001" in findings


def test_detects_uploaded_file_saved_with_raw_filename(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "uploaded = request.files['document']\n"
        "uploaded.save('/srv/uploads/' + uploaded.filename)\n",
    )
    assert "UPLOAD-001" in findings


def test_detects_uploaded_filename_through_intermediate_variables(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import os\n"
        "uploaded = request.files['document']\n"
        "filename = uploaded.filename\n"
        "destination = os.path.join('/srv/uploads', filename)\n"
        "uploaded.save(destination)\n",
    )
    assert "UPLOAD-001" in findings


def test_does_not_flag_uploaded_file_with_secure_filename(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "from werkzeug.utils import secure_filename\n"
        "uploaded = request.files['document']\n"
        "filename = secure_filename(uploaded.filename)\n"
        "destination = '/srv/uploads/' + filename\n"
        "uploaded.save(destination)\n",
    )
    assert "UPLOAD-001" not in findings


def test_does_not_flag_unrelated_object_save(tmp_path):
    findings = _scan(
        tmp_path,
        "document.save(user_provided_filename)\n",
    )
    assert "UPLOAD-001" not in findings


def test_does_not_flag_uploaded_file_saved_to_server_generated_name(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "uploaded = request.files['document']\n"
        "uploaded.save('/srv/uploads/generated-123.bin')\n",
    )
    assert "UPLOAD-001" not in findings


def test_detects_uploaded_file_through_request_files_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "files = request.files\n"
        "uploaded = files.get('document')\n"
        "uploaded.save('/srv/uploads/' + uploaded.filename)\n",
    )
    assert "UPLOAD-001" in findings


def test_detects_uploaded_file_through_alias_and_intermediate_filename(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "uploads = request.files\n"
        "document = uploads['document']\n"
        "name = document.filename\n"
        "document.save('/srv/uploads/' + name)\n",
    )
    assert "UPLOAD-001" in findings


def test_does_not_flag_server_named_file_from_request_files_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "files = request.files\n"
        "uploaded = files.get('document')\n"
        "uploaded.save('/srv/uploads/generated-id.bin')\n",
    )
    assert "UPLOAD-001" not in findings


def test_flags_upload_validation_based_on_client_content_type(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "uploaded = request.files['document']\n"
        "if uploaded.content_type == 'image/png':\n"
        "    uploaded.save('/srv/uploads/document')\n",
    )
    assert "UPLOAD-002" in findings

def test_client_mime_finding_is_medium_severity(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "uploaded = request.files['document']\n"
        "if uploaded.content_type == 'image/png':\n"
        "    uploaded.save('/srv/uploads/document')\n",
    )
    assert findings["UPLOAD-002"].severity == "moyenne"


def test_flags_upload_validation_based_on_client_mimetype(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "uploaded = request.files['document']\n"
        "if uploaded.mimetype in {'image/png', 'image/jpeg'}:\n"
        "    uploaded.save('/srv/uploads/document')\n",
    )
    assert "UPLOAD-002" in findings


def test_does_not_flag_mime_check_on_unrelated_object(tmp_path):
    findings = _scan(
        tmp_path,
        "if response.content_type == 'application/json':\n"
        "    pass\n",
    )
    assert "UPLOAD-002" not in findings


def test_does_not_flag_upload_without_client_mime_check(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "uploaded = request.files['document']\n"
        "uploaded.save('/srv/uploads/document')\n",
    )
    assert "UPLOAD-002" not in findings


def test_detects_sql_injection_with_str_format_inline(tmp_path):
    findings = _scan(
        tmp_path,
        'cursor.execute("SELECT * FROM users WHERE name = {}".format(user_input))\n',
    )
    assert "SQLI-002" in findings


def test_detects_sql_injection_with_str_format_assigned_to_variable(tmp_path):
    findings = _scan(
        tmp_path,
        "def search(user_input):\n"
        '    query = "SELECT * FROM users WHERE name = {}".format(user_input)\n'
        "    cursor.execute(query)\n",
    )
    assert "SQLI-002" in findings


def test_detects_sql_injection_with_format_map(tmp_path):
    findings = _scan(
        tmp_path,
        'query = "SELECT * FROM users WHERE name = {name}".format_map(values)\n'
        "cursor.execute(query)\n",
    )
    assert "SQLI-002" in findings


def test_does_not_flag_static_sql_without_format_values(tmp_path):
    findings = _scan(
        tmp_path,
        'cursor.execute("SELECT * FROM users WHERE active = 1".format())\n',
    )
    assert "SQLI-002" not in findings


def test_detects_ssrf_through_function_returning_request_url(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "def get_url():\n"
        "    return request.args.get('url')\n"
        "requests.get(get_url())\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_parameter_returned_by_local_helper(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "def identity_url(candidate):\n"
        "    return candidate\n"
        "def get_url():\n"
        "    return request.args.get('url')\n"
        "requests.get(identity_url(get_url()))\n",
    )
    assert "SSRF-001" in findings


def test_detects_sql_injection_through_function_returning_fstring(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(name):\n"
        "    return f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "cursor.execute(build_query(user_input))\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_chained_return_helpers(tmp_path):
    findings = _scan(
        tmp_path,
        "def format_query(name):\n"
        "    return f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "def build_query(value):\n"
        "    return format_query(value)\n"
        "cursor.execute(build_query(user_input))\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_safe_constant_returned_url(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "def trusted_url():\n"
        "    return 'https://api.example.com/status'\n"
        "requests.get(trusted_url())\n",
    )
    assert "SSRF-001" not in findings


def test_does_not_flag_safe_parameterized_query_return(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query():\n"
        "    return 'SELECT * FROM users WHERE id = %s'\n"
        "cursor.execute(build_query(), (user_id,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_ssrf_when_request_url_is_assigned_before_return(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "def get_url():\n"
        "    candidate = request.args.get('url')\n"
        "    return candidate\n"
        "requests.get(get_url())\n",
    )
    assert "SSRF-001" in findings


def test_detects_sql_injection_when_returned_query_uses_local_variable(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(name):\n"
        "    query = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "    return query\n"
        "cursor.execute(build_query(user_input))\n",
    )
    assert "SQLI-001" in findings


def test_detects_ssrf_through_instance_attribute_across_methods(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class RemoteClient:\n"
        "    def __init__(self):\n"
        "        self.url = request.args.get('url')\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "RemoteClient().fetch()\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_tainted_constructor_parameter_stored_on_instance(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "class RemoteClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "RemoteClient(request.args.get('url')).fetch()\n",
    )
    assert "SSRF-001" in findings


def test_detects_sql_injection_through_instance_attribute_across_methods(tmp_path):
    findings = _scan(
        tmp_path,
        "class Repository:\n"
        "    def __init__(self, name):\n"
        "        self.query = 'SELECT * FROM users WHERE name = ' + name\n"
        "    def search(self):\n"
        "        cursor.execute(self.query)\n"
        "Repository(user_input).search()\n",
    )
    assert {"SQLI-001", "SQLI-002"} & findings.keys()


def test_does_not_flag_safe_constant_instance_url(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "class RemoteClient:\n"
        "    def __init__(self):\n"
        "        self.url = 'https://api.example.com/status'\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "RemoteClient().fetch()\n",
    )
    assert "SSRF-001" not in findings


def test_does_not_flag_safe_parameterized_sql_instance_attribute(tmp_path):
    findings = _scan(
        tmp_path,
        "class Repository:\n"
        "    def __init__(self):\n"
        "        self.query = 'SELECT * FROM users WHERE id = %s'\n"
        "    def search(self, user_id):\n"
        "        cursor.execute(self.query, (user_id,))\n"
        "Repository().search(user_id)\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_does_not_flag_safe_instance_when_constructor_parameter_is_untainted(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "class RemoteClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "RemoteClient('https://api.example.com/status').fetch()\n",
    )
    assert "SSRF-001" not in findings


def test_detects_ssrf_through_alias_of_tainted_instance(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class RemoteClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "client = RemoteClient(request.args.get('url'))\n"
        "copie = client\n"
        "copie.fetch()\n",
    )
    assert "SSRF-001" in findings


def test_does_not_confuse_tainted_instance_with_separate_safe_instance(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class RemoteClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "unsafe_client = RemoteClient(request.args.get('url'))\n"
        "safe_client = RemoteClient('https://api.example.com/status')\n"
        "safe_client.fetch()\n",
    )
    assert "SSRF-001" not in findings

def test_detects_ssrf_through_inherited_constructor_and_method(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class BaseClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "class ChildClient(BaseClient):\n"
        "    pass\n"
        "ChildClient(request.args.get('url')).fetch()\n",
    )
    assert "SSRF-001" in findings


def test_does_not_flag_safe_inherited_instance(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "class BaseClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "class ChildClient(BaseClient):\n"
        "    pass\n"
        "ChildClient('https://api.example.com/status').fetch()\n",
    )
    assert "SSRF-001" not in findings


def test_detects_ssrf_when_child_constructor_forwards_tainted_argument_to_super(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class BaseClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "class ChildClient(BaseClient):\n"
        "    def __init__(self, endpoint):\n"
        "        super().__init__(endpoint)\n"
        "ChildClient(request.args.get('url')).fetch()\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_when_child_method_delegates_to_super(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class BaseClient:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "class ChildClient(BaseClient):\n"
        "    def fetch(self):\n"
        "        super().fetch()\n"
        "ChildClient(request.args.get('url')).fetch()\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_when_tainted_attribute_is_copied_between_instances(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class Source:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "class RemoteClient:\n"
        "    def __init__(self):\n"
        "        self.url = 'https://api.example.com/status'\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "source = Source(request.args.get('url'))\n"
        "client = RemoteClient()\n"
        "client.url = source.url\n"
        "client.fetch()\n",
    )
    assert "SSRF-001" in findings


def test_detects_sql_injection_when_tainted_attribute_is_copied_between_instances(tmp_path):
    findings = _scan(
        tmp_path,
        "class SourceQuery:\n"
        "    def __init__(self, name):\n"
        "        self.query = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "class Repository:\n"
        "    def __init__(self):\n"
        "        self.query = 'SELECT 1'\n"
        "    def search(self):\n"
        "        cursor.execute(self.query)\n"
        "source = SourceQuery(user_input)\n"
        "repository = Repository()\n"
        "repository.query = source.query\n"
        "repository.search()\n",
    )
    assert {"SQLI-001", "SQLI-002"} & findings.keys()


def test_safe_reassignment_clears_cross_instance_path_taint(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class Source:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "class RemoteClient:\n"
        "    def __init__(self):\n"
        "        self.url = 'https://api.example.com/status'\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "source = Source(request.args.get('url'))\n"
        "client = RemoteClient()\n"
        "client.url = source.url\n"
        "client.url = 'https://api.example.com/safe'\n"
        "client.fetch()\n",
    )
    assert "SSRF-001" not in findings

def test_detects_ssrf_through_urllib_urlopen(tmp_path):
    f = _scan(
        tmp_path,
        "from urllib.request import urlopen\n"
        "def view(request):\n"
        "    target = request.args.get('url')\n"
        "    urlopen(target)\n",
    )
    assert "SSRF-001" in f


def test_detects_ssrf_through_aiohttp_request(tmp_path):
    f = _scan(
        tmp_path,
        "import aiohttp\n"
        "async def view(request):\n"
        "    target = request.query.get('url')\n"
        "    await aiohttp.request('GET', target)\n",
    )
    assert "SSRF-001" in f


def test_detects_ssrf_through_aiohttp_client_session(tmp_path):
    f = _scan(
        tmp_path,
        "import aiohttp\n"
        "async def view(request):\n"
        "    target = request.query.get('url')\n"
        "    await aiohttp.ClientSession().get(target)\n",
    )
    assert "SSRF-001" in f


def test_detects_ssrf_through_urllib3_pool_manager(tmp_path):
    f = _scan(
        tmp_path,
        "import urllib3\n"
        "def view(request):\n"
        "    target = request.args.get('url')\n"
        "    urllib3.PoolManager().request('GET', target)\n",
    )
    assert "SSRF-001" in f


def test_safe_constant_url_with_additional_http_clients_is_not_flagged(tmp_path):
    f = _scan(
        tmp_path,
        "from urllib.request import urlopen\n"
        "import aiohttp\n"
        "import urllib3\n"
        "def view(request):\n"
        "    urlopen('https://api.example.com/status')\n"
        "    urllib3.PoolManager().request('GET', 'https://api.example.com/status')\n"
        "async def check(request):\n"
        "    await aiohttp.request('GET', 'https://api.example.com/status')\n",
    )
    assert "SSRF-001" not in f


def test_detects_ssrf_through_requests_session_variable(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "session = requests.Session()\n"
        "session.get(request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_httpx_client_variable_and_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import httpx\n"
        "client = httpx.Client()\n"
        "api = client\n"
        "api.request('GET', request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_aiohttp_session_variable(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import aiohttp\n"
        "session = aiohttp.ClientSession()\n"
        "session.get(url=request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_urllib3_pool_manager_variable(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import urllib3\n"
        "pool = urllib3.PoolManager()\n"
        "pool.request('GET', request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_does_not_flag_safe_http_session_url(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "session = requests.Session()\n"
        "session.get('https://api.example.com/status')\n",
    )
    assert "SSRF-001" not in findings

def test_detects_ssrf_through_annotated_http_client_variable(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "session: requests.Session = requests.Session()\n"
        "session.get(request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_annotated_httpx_client_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import httpx\n"
        "client: httpx.Client = httpx.Client()\n"
        "api: httpx.Client = client\n"
        "api.request('GET', request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_safe_annotated_http_client_url_is_not_flagged(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "session: requests.Session = requests.Session()\n"
        "session.get('https://api.example.com/status')\n",
    )
    assert "SSRF-001" not in findings


def test_detects_ssrf_through_http_client_stored_on_self(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class ApiClient:\n"
        "    def __init__(self):\n"
        "        self.session = requests.Session()\n"
        "    def fetch(self):\n"
        "        self.session.get(request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_annotated_http_client_attribute(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import httpx\n"
        "class ApiClient:\n"
        "    def __init__(self):\n"
        "        self.client: httpx.Client = httpx.Client()\n"
        "    def fetch(self):\n"
        "        self.client.request('GET', request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_safe_reassignment_clears_http_client_attribute_tracking(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class ApiClient:\n"
        "    def __init__(self):\n"
        "        self.session = requests.Session()\n"
        "        self.session = 'not a client'\n"
        "    def fetch(self):\n"
        "        self.session.get(request.args.get('url'))\n",
    )
    assert "SSRF-001" not in findings


def test_detects_ssrf_through_local_alias_of_instance_http_client(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class ApiClient:\n"
        "    def __init__(self):\n"
        "        self.session = requests.Session()\n"
        "    def fetch(self):\n"
        "        session = self.session\n"
        "        session.get(request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_annotated_local_alias_of_instance_http_client(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import httpx\n"
        "class ApiClient:\n"
        "    def __init__(self):\n"
        "        self.client = httpx.Client()\n"
        "    def fetch(self):\n"
        "        client: httpx.Client = self.client\n"
        "        client.request('GET', request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_reassigning_local_http_client_alias_clears_tracking(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "class ApiClient:\n"
        "    def __init__(self):\n"
        "        self.session = requests.Session()\n"
        "    def fetch(self):\n"
        "        session = self.session\n"
        "        session = 'not a client'\n"
        "        session.get(request.args.get('url'))\n",
    )
    assert "SSRF-001" not in findings



def test_detects_ssrf_through_chained_requests_session_call(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import requests\n"
        "requests.Session().get(request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_chained_httpx_client_request(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import httpx\n"
        "httpx.Client().request('GET', request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_detects_ssrf_through_chained_httpx_async_client_call(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "import httpx\n"
        "httpx.AsyncClient().get(request.args.get('url'))\n",
    )
    assert "SSRF-001" in findings


def test_does_not_flag_safe_url_through_chained_requests_or_httpx_clients(tmp_path):
    findings = _scan(
        tmp_path,
        "import requests\n"
        "import httpx\n"
        "requests.Session().get('https://api.example.com/status')\n"
        "httpx.Client().get('https://api.example.com/status')\n",
    )
    assert "SSRF-001" not in findings


def test_detects_sql_injection_returned_through_two_helpers(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(value):\n"
        "    return f\"SELECT * FROM users WHERE name = '{value}'\"\n"
        "\n"
        "def forward_query(value):\n"
        "    return build_query(value)\n"
        "\n"
        "def run(user_input):\n"
        "    query = forward_query(user_input)\n"
        "    cursor.execute(query)\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_keyword_only_helper_chain(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(*, value):\n"
        "    return \"SELECT * FROM users WHERE name = '%s'\" % value\n"
        "\n"
        "def forward_query(*, item):\n"
        "    return build_query(value=item)\n"
        "\n"
        "def run(user_input):\n"
        "    cursor.execute(forward_query(item=user_input))\n",
    )
    assert "SQLI-002" in findings


def test_detects_sql_injection_when_helper_passes_query_to_sink(tmp_path):
    findings = _scan(
        tmp_path,
        "def execute_query(statement):\n"
        "    cursor.execute(statement)\n"
        "\n"
        "def build_query(value):\n"
        "    return f\"SELECT * FROM users WHERE name = '{value}'\"\n"
        "\n"
        "def run(user_input):\n"
        "    execute_query(build_query(user_input))\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_parameterized_query_returned_through_helpers(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query():\n"
        "    return \"SELECT * FROM users WHERE name = ?\"\n"
        "\n"
        "def forward_query():\n"
        "    return build_query()\n"
        "\n"
        "def run(user_input):\n"
        "    cursor.execute(forward_query(), (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings



def test_detects_sql_injection_through_local_query_aliases_across_helpers(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(value):\n"
        "    statement = f\"SELECT * FROM users WHERE name = '{value}'\"\n"
        "    return statement\n"
        "\n"
        "def forward_query(value):\n"
        "    query = build_query(value)\n"
        "    statement = query\n"
        "    return statement\n"
        "\n"
        "def run(user_input):\n"
        "    sql = forward_query(user_input)\n"
        "    cursor.execute(sql)\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_when_both_conditional_branches_build_dynamic_sql(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(value, use_prefix):\n"
        "    if use_prefix:\n"
        "        query = f\"SELECT * FROM users WHERE name = '{value}'\"\n"
        "    else:\n"
        "        query = \"SELECT * FROM users WHERE name = '%s'\" % value\n"
        "    return query\n"
        "\n"
        "def run(user_input):\n"
        "    cursor.execute(build_query(user_input, True))\n",
    )
    assert {"SQLI-001", "SQLI-002"} & findings.keys()


def test_does_not_flag_static_parameterized_query_through_local_aliases_and_branches(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(use_prefix):\n"
        "    if use_prefix:\n"
        "        query = \"SELECT * FROM users WHERE name = ?\"\n"
        "    else:\n"
        "        query = \"SELECT * FROM users WHERE email = ?\"\n"
        "    statement = query\n"
        "    return statement\n"
        "\n"
        "def run(user_input):\n"
        "    sql = build_query(True)\n"
        "    cursor.execute(sql, (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings



def test_detects_sql_injection_through_try_except_local_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_query(value):\n"
        "    try:\n"
        "        query = f\"SELECT * FROM users WHERE name = '{value}'\"\n"
        "    except ValueError:\n"
        "        query = \"SELECT * FROM users WHERE name = '%s'\" % value\n"
        "    statement = query\n"
        "    return statement\n"
        "\n"
        "def run(user_input):\n"
        "    cursor.execute(build_query(user_input))\n",
    )
    assert {"SQLI-001", "SQLI-002"} & findings.keys()


def test_detects_sql_injection_from_query_extended_inside_loop(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input, columns):\n"
        "    query = \"SELECT * FROM users WHERE 1=1\"\n"
        "    for column in columns:\n"
        "        query = query + f\" AND {column} = '{user_input}'\"\n"
        "    cursor.execute(query)\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_static_query_extended_with_bound_parameters_in_loop(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input, values):\n"
        "    query = \"SELECT * FROM users WHERE name = ?\"\n"
        "    for value in values:\n"
        "        query = query + \" AND email = ?\"\n"
        "    cursor.execute(query, (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_through_augmented_assignment_with_f_string(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    query = \"SELECT * FROM users WHERE 1=1\"\n"
        "    query += f\" AND name = '{user_input}'\"\n"
        "    cursor.execute(query)\n",
    )
    assert "SQLI-001" in findings


def test_preserves_sql_injection_taint_after_literal_augmented_assignment(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n"
        "    query += \" ORDER BY id\"\n"
        "    cursor.execute(query)\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_parameterized_query_with_literal_augmented_assignment(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    query = \"SELECT * FROM users WHERE name = ?\"\n"
        "    query += \" ORDER BY id\"\n"
        "    cursor.execute(query, (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_through_instance_attribute_augmented_assignment(tmp_path):
    findings = _scan(
        tmp_path,
        "class QueryHolder:\n"
        "    pass\n"
        "\n"
        "def run(user_input):\n"
        "    holder = QueryHolder()\n"
        "    holder.query = \"SELECT * FROM users WHERE 1=1\"\n"
        "    holder.query += f\" AND name = '{user_input}'\"\n"
        "    cursor.execute(holder.query)\n",
    )
    assert "SQLI-001" in findings


def test_preserves_instance_attribute_sql_taint_after_literal_augmented_assignment(tmp_path):
    findings = _scan(
        tmp_path,
        "class QueryHolder:\n"
        "    pass\n"
        "\n"
        "def run(user_input):\n"
        "    holder = QueryHolder()\n"
        "    holder.query = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n"
        "    holder.query += \" ORDER BY id\"\n"
        "    cursor.execute(holder.query)\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_parameterized_instance_attribute_with_literal_augmented_assignment(tmp_path):
    findings = _scan(
        tmp_path,
        "class QueryHolder:\n"
        "    pass\n"
        "\n"
        "def run(user_input):\n"
        "    holder = QueryHolder()\n"
        "    holder.query = \"SELECT * FROM users WHERE name = ?\"\n"
        "    holder.query += \" ORDER BY id\"\n"
        "    cursor.execute(holder.query, (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings



def test_detects_sql_injection_through_annotated_instance_attribute(tmp_path):
    findings = _scan(
        tmp_path,
        "class QueryHolder:\n"
        "    pass\n"
        "\n"
        "def run(user_input):\n"
        "    holder = QueryHolder()\n"
        "    holder.query: str = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n"
        "    cursor.execute(holder.query)\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_parameterized_annotated_instance_attribute(tmp_path):
    findings = _scan(
        tmp_path,
        "class QueryHolder:\n"
        "    pass\n"
        "\n"
        "def run(user_input):\n"
        "    holder = QueryHolder()\n"
        "    holder.query: str = \"SELECT * FROM users WHERE name = ?\"\n"
        "    cursor.execute(holder.query, (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_when_instance_attribute_is_dynamic_in_one_branch(tmp_path):
    findings = _scan(
        tmp_path,
        "class QueryHolder:\n"
        "    pass\n"
        "\n"
        "def run(user_input, use_dynamic):\n"
        "    holder = QueryHolder()\n"
        "    if use_dynamic:\n"
        "        holder.query: str = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n"
        "    else:\n"
        "        holder.query: str = \"SELECT * FROM users WHERE name = ?\"\n"
        "    cursor.execute(holder.query)\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_parameterized_instance_attribute_assigned_in_both_branches(tmp_path):
    findings = _scan(
        tmp_path,
        "class QueryHolder:\n"
        "    pass\n"
        "\n"
        "def run(user_input, use_email):\n"
        "    holder = QueryHolder()\n"
        "    if use_email:\n"
        "        holder.query: str = \"SELECT * FROM users WHERE email = ?\"\n"
        "    else:\n"
        "        holder.query: str = \"SELECT * FROM users WHERE name = ?\"\n"
        "    cursor.execute(holder.query, (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings

def test_detects_sql_injection_through_dictionary_item(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = {'search': f\"SELECT * FROM users WHERE name = '{user_input}'\"}\n    cursor.execute(queries['search'])\n")
    assert "SQLI-001" in findings


def test_does_not_flag_parameterized_sql_stored_in_dictionary(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = {'search': 'SELECT * FROM users WHERE name = ?'}\n    cursor.execute(queries['search'], (user_input,))\n")
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_through_list_item_and_alias(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = [f\"SELECT * FROM users WHERE name = '{user_input}'\"]\n    alias = queries\n    cursor.execute(alias[0])\n")
    assert "SQLI-001" in findings


def test_reassignment_clears_dynamic_dictionary_item(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = {'search': f\"SELECT * FROM users WHERE name = '{user_input}'\"}\n    queries = {'search': 'SELECT * FROM users WHERE name = ?'}\n    cursor.execute(queries['search'], (user_input,))\n")
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings



def test_detects_sql_injection_assigned_into_dictionary_after_creation(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = {}\n    queries['search'] = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n    cursor.execute(queries['search'])\n")
    assert "SQLI-001" in findings


def test_clears_dictionary_item_taint_when_replaced_with_parameterized_query(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = {}\n    queries['search'] = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n    queries['search'] = 'SELECT * FROM users WHERE name = ?'\n    cursor.execute(queries['search'], (user_input,))\n")
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_appended_to_dictionary_item(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = {'search': 'SELECT * FROM users WHERE 1=1'}\n    queries['search'] += f\" AND name = '{user_input}'\"\n    cursor.execute(queries['search'])\n")
    assert "SQLI-001" in findings


def test_detects_sql_injection_assigned_into_list_after_creation(tmp_path):
    findings = _scan(tmp_path, "def run(user_input):\n    queries = []\n    queries[0] = f\"SELECT * FROM users WHERE name = '{user_input}'\"\n    cursor.execute(queries[0])\n")
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_function_returning_dictionary(tmp_path):
    findings = _scan(
        tmp_path,
        "def make_queries(name):\n"
        "    return {'search': f\"SELECT * FROM users WHERE name = '{name}'\"}\n"
        "cursor.execute(make_queries(user_input)['search'])\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_function_returning_list(tmp_path):
    findings = _scan(
        tmp_path,
        "def make_queries(name):\n"
        "    return [f\"SELECT * FROM users WHERE name = '{name}'\"]\n"
        "queries = make_queries(user_input)\n"
        "cursor.execute(queries[0])\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_function_mutating_and_returning_dictionary(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_queries(queries, name):\n"
        "    queries['search'] = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "    return queries\n"
        "queries = build_queries({}, user_input)\n"
        "cursor.execute(queries['search'])\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_parameterized_query_returned_in_dictionary(tmp_path):
    findings = _scan(
        tmp_path,
        "def make_queries(user_id):\n"
        "    return {'search': 'SELECT * FROM users WHERE id = ?'}\n"
        "cursor.execute(make_queries(user_id)['search'], (user_id,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_does_not_flag_container_mutation_unrelated_to_dynamic_parameter(tmp_path):
    findings = _scan(
        tmp_path,
        "def build_queries(queries, name):\n"
        "    queries['search'] = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
        "    return queries\n"
        "queries = build_queries({}, 'trusted-name')\n"
        "cursor.execute(queries['search'])\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_through_local_dictionary_return_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "def make_queries(name):\n"
        "    queries = {'search': f\"SELECT * FROM users WHERE name = '{name}'\"}\n"
        "    return queries\n"
        "cursor.execute(make_queries(user_input)['search'])\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_container_passthrough_helper(tmp_path):
    findings = _scan(
        tmp_path,
        "def passthrough(queries):\n"
        "    return queries\n"
        "queries = {'search': f\"SELECT * FROM users WHERE name = '{user_input}'\"}\n"
        "cursor.execute(passthrough(queries)['search'])\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_dictionary_update_mapping(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    queries = {}\n"
        "    queries.update({'search': f\"SELECT * FROM users WHERE name = '{user_input}'\"})\n"
        "    cursor.execute(queries['search'])\n",
    )
    assert "SQLI-001" in findings


def test_detects_sql_injection_through_dictionary_update_keyword(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    queries = {}\n"
        "    queries.update(search=f\"SELECT * FROM users WHERE name = '{user_input}'\")\n"
        "    cursor.execute(queries['search'])\n",
    )
    assert "SQLI-001" in findings


def test_dictionary_update_static_value_clears_previous_taint(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    queries = {'search': f\"SELECT * FROM users WHERE name = '{user_input}'\"}\n"
        "    queries.update({'search': 'SELECT * FROM users WHERE name = ?'})\n"
        "    cursor.execute(queries['search'], (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_through_dictionary_setdefault(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    queries = {}\n"
        "    queries.setdefault('search', f\"SELECT * FROM users WHERE name = '{user_input}'\")\n"
        "    cursor.execute(queries['search'])\n",
    )
    assert "SQLI-001" in findings


def test_dictionary_setdefault_does_not_replace_existing_static_value(tmp_path):
    findings = _scan(
        tmp_path,
        "def run(user_input):\n"
        "    queries = {'search': 'SELECT * FROM users WHERE name = ?'}\n"
        "    queries.setdefault('search', f\"SELECT * FROM users WHERE name = '{user_input}'\")\n"
        "    cursor.execute(queries['search'], (user_input,))\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


def test_detects_sql_injection_through_helper_updating_dictionary(tmp_path):
    findings = _scan(
        tmp_path,
        "def add_search(queries, name):\n"
        "    queries.update(search=f\"SELECT * FROM users WHERE name = '{name}'\")\n"
        "    return queries\n"
        "queries = add_search({}, user_input)\n"
        "cursor.execute(queries['search'])\n",
    )
    assert "SQLI-001" in findings


def test_does_not_flag_dynamic_query_builder_called_with_constant_value(tmp_path):
    findings = _scan(
        tmp_path,
        "def make_queries(name):\n"
        "    return {'search': f\"SELECT * FROM users WHERE name = '{name}'\"}\n"
        "cursor.execute(make_queries('trusted-name')['search'])\n",
    )
    assert "SQLI-001" not in findings
    assert "SQLI-002" not in findings


# Couverture des bibliothèques de désérialisation compatibles pickle.
def test_detects_dill_load_alias(tmp_path):
    findings = _scan(tmp_path, "from dill import load as restore\nrestore(stream)\n")
    assert "DESER-002" in findings


def test_detects_cloudpickle_loads(tmp_path):
    findings = _scan(tmp_path, "import cloudpickle\ncloudpickle.loads(payload)\n")
    assert "DESER-002" in findings


def test_detects_joblib_load(tmp_path):
    findings = _scan(tmp_path, "from joblib import load\nmodel = load(path)\n")
    assert "DESER-002" in findings


def test_detects_shelve_open(tmp_path):
    findings = _scan(tmp_path, "import shelve\nstore = shelve.open(path)\n")
    assert "DESER-002" in findings


def test_detects_torch_load_without_explicit_weights_only(tmp_path):
    findings = _scan(tmp_path, "import torch\nmodel = torch.load(path, map_location='cpu')\n")
    assert "DESER-002" in findings


def test_does_not_flag_torch_load_with_weights_only_true(tmp_path):
    findings = _scan(tmp_path, "import torch\ntensors = torch.load(path, weights_only=True)\n")
    assert "DESER-002" not in findings


def test_detects_numpy_load_with_allow_pickle_true(tmp_path):
    findings = _scan(tmp_path, "import numpy as np\nvalues = np.load(path, allow_pickle=True)\n")
    assert "DESER-002" in findings


def test_does_not_flag_numpy_load_with_allow_pickle_false(tmp_path):
    findings = _scan(tmp_path, "import numpy as np\nvalues = np.load(path, allow_pickle=False)\n")
    assert "DESER-002" not in findings


def test_does_not_flag_json_deserialization(tmp_path):
    findings = _scan(tmp_path, "import json\nvalue = json.load(stream)\n")
    assert "DESER-002" not in findings


def test_detects_request_path_in_starlette_fileresponse(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import request\n"
        "from starlette.responses import FileResponse\n"
        "response = FileResponse(path=request.args.get('file'))\n",
    )
    assert "PATH-001" in findings


def test_does_not_flag_constant_starlette_fileresponse_path(tmp_path):
    findings = _scan(
        tmp_path,
        "from starlette.responses import FileResponse\n"
        "response = FileResponse(path='/srv/public/manual.pdf')\n",
    )
    assert "PATH-001" not in findings


def test_detects_request_path_through_aiofiles_open(tmp_path):
    findings = _scan(
        tmp_path,
        "import aiofiles\n"
        "from flask import request\n"
        "async def read():\n"
        "    async with aiofiles.open(request.args.get('file')) as stream:\n"
        "        return await stream.read()\n",
    )
    assert "PATH-001" in findings


def test_detects_request_path_through_anyio_open_file_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "from anyio import open_file as open_async\n"
        "from flask import request\n"
        "async def read():\n"
        "    async with await open_async(request.args.get('file')) as stream:\n"
        "        return await stream.read()\n",
    )
    assert "PATH-001" in findings


def test_template_autoescape_false_is_reported(tmp_path):
    findings = _scan(
        tmp_path,
        "<div>\n{% autoescape false %}\n{{ user_input }}\n{% endautoescape %}\n",
        filename="page.html",
    )
    assert "XSS-010" in findings


def test_template_filter_safe_block_is_reported(tmp_path):
    findings = _scan(
        tmp_path,
        "{% filter safe %}{{ user_input }}{% endfilter %}\n",
        filename="page.html",
    )
    assert "XSS-010" in findings


def test_template_autoescape_true_is_not_reported(tmp_path):
    findings = _scan(
        tmp_path,
        "{% autoescape true %}{{ user_input }}{% endautoescape %}\n",
        filename="page.html",
    )
    assert "XSS-010" not in findings


def test_scans_jinja2_template_extensions(tmp_path):
    for filename in ("page.htm", "page.jinja", "page.jinja2", "page.j2"):
        source = tmp_path / filename
        source.write_text("{% autoescape false %}{{ value }}{% endautoescape %}\n", encoding="utf-8")
        result = scan_directory(source)
        assert any(item.rule == "XSS-010" for item in result.findings), filename


def test_detects_jinja_environment_with_autoescape_disabled(tmp_path):
    findings = _scan(
        tmp_path,
        "from jinja2 import Environment as TemplateEnvironment\n"
        "env = TemplateEnvironment(autoescape=False)\n",
    )
    assert "XSS-010" in findings


def test_detects_jinja_sandbox_environment_with_autoescape_disabled(tmp_path):
    findings = _scan(
        tmp_path,
        "from jinja2.sandbox import SandboxedEnvironment\n"
        "env = SandboxedEnvironment(autoescape=False)\n",
    )
    assert "XSS-010" in findings


def test_does_not_flag_jinja_environment_with_autoescape_enabled(tmp_path):
    findings = _scan(
        tmp_path,
        "from jinja2 import Environment\n"
        "env = Environment(autoescape=True)\n",
    )
    assert "XSS-010" not in findings


def test_does_not_flag_jinja_environment_without_explicit_autoescape_setting(tmp_path):
    findings = _scan(
        tmp_path,
        "from jinja2 import Environment\n"
        "env = Environment()\n",
    )
    assert "XSS-010" not in findings






def test_does_not_flag_local_function_named_csrf_exempt(tmp_path):
    findings = _scan(
        tmp_path,
        "def csrf_exempt(func):\n"
        "    return func\n"
        "@csrf_exempt\n"
        "def update_profile(request):\n"
        "    pass\n",
    )
    assert "CSRF-001" not in findings


def test_detects_open_redirect_from_aliased_flask_request_proxy(tmp_path):
    findings = _scan(
        tmp_path,
        "from flask import redirect as go_to\n"
        "from flask import request as incoming\n"
        "def next_page():\n"
        "    return go_to(incoming.args.get('next'))\n",
    )
    assert "REDIR-001" in findings


def test_detects_ssrf_through_imported_helper_across_modules(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "import requests\n"
        "def fetch_remote(url):\n"
        "    return requests.get(url)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from flask import request\n"
        "from helpers import fetch_remote\n"
        "def view():\n"
        "    return fetch_remote(request.args.get('url'))\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path)
    assert any(f.rule == "SSRF-001" and f.file.endswith("app.py") for f in result.findings)


def test_does_not_flag_imported_helper_with_constant_url(tmp_path):
    (tmp_path / "helpers.py").write_text(
        "import requests\n"
        "def fetch_remote(url):\n"
        "    return requests.get(url)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from helpers import fetch_remote\n"
        "def view():\n"
        "    return fetch_remote('https://example.com/status')\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path)
    assert not any(f.rule == "SSRF-001" for f in result.findings)


def test_detects_sql_injection_through_imported_helper_across_modules(tmp_path):
    (tmp_path / "database.py").write_text(
        "def execute_query(query):\n"
        "    cursor.execute(query)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from database import execute_query\n"
        "def view(user_id):\n"
        "    execute_query(f'SELECT * FROM users WHERE id = {user_id}')\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path)
    assert any(f.rule in {"SQLI-001", "SQLI-002"} and f.file.endswith("app.py") for f in result.findings)


def test_does_not_flag_parameterized_query_through_imported_helper(tmp_path):
    (tmp_path / "database.py").write_text(
        "def execute_query(query, params):\n"
        "    cursor.execute(query, params)\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from database import execute_query\n"
        "def view(user_id):\n"
        "    execute_query('SELECT * FROM users WHERE id = %s', (user_id,))\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path)
    assert not any(f.rule in {"SQLI-001", "SQLI-002"} for f in result.findings)



def test_reports_parse_error_and_continues_scanning_other_files(tmp_path):
    (tmp_path / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    (tmp_path / "secrets.py").write_text('SECRET_KEY = "hardcoded-test-secret"\n', encoding="utf-8")

    result = scan_directory(tmp_path)

    assert any(f.rule == "PARSE-001" and f.file.endswith("broken.py") for f in result.findings)
    assert any(f.rule == "SEC-001" and f.file.endswith("secrets.py") for f in result.findings)



def test_detects_reflected_xss_in_starlette_html_response(tmp_path):
    findings = _scan(
        tmp_path,
        "from starlette.responses import HTMLResponse\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return HTMLResponse('<h1>' + request.query_params.get('name') + '</h1>')\n",
    )
    assert "XSS-003" in findings


def test_detects_reflected_xss_in_aliased_fastapi_html_response(tmp_path):
    findings = _scan(
        tmp_path,
        "from fastapi.responses import HTMLResponse as Html\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return Html('<p>' + request.query_params.get('q') + '</p>')\n",
    )
    assert "XSS-003" in findings


def test_does_not_flag_starlette_plain_text_response_as_reflected_xss(tmp_path):
    findings = _scan(
        tmp_path,
        "from starlette.responses import PlainTextResponse\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return PlainTextResponse(request.query_params.get('name'))\n",
    )
    assert "XSS-003" not in findings



def test_detects_jsonpickle_decode(tmp_path):
    findings = _scan(
        tmp_path,
        "import jsonpickle\nvalue = jsonpickle.decode(untrusted_payload)\n",
    )
    assert "DESER-002" in findings


def test_detects_imported_jsonpickle_decode_alias(tmp_path):
    findings = _scan(
        tmp_path,
        "from jsonpickle import decode as restore_object\n"
        "value = restore_object(untrusted_payload)\n",
    )
    assert "DESER-002" in findings


def test_does_not_flag_standard_json_decode(tmp_path):
    findings = _scan(
        tmp_path,
        "import json\nvalue = json.loads(untrusted_payload)\n",
    )
    assert "DESER-002" not in findings


def test_detects_reflected_xss_in_starlette_response_with_html_media_type(tmp_path):
    findings = _scan(
        tmp_path,
        "from starlette.responses import Response\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return Response('<h1>' + request.query_params.get('name') + '</h1>', media_type='text/html')\n",
    )
    assert "XSS-003" in findings


def test_detects_reflected_xss_in_aliased_fastapi_response_with_html_media_type(tmp_path):
    findings = _scan(
        tmp_path,
        "from fastapi.responses import Response as WebResponse\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return WebResponse(request.query_params.get('name'), media_type='text/html; charset=utf-8')\n",
    )
    assert "XSS-003" in findings


def test_does_not_flag_starlette_response_with_plain_text_media_type(tmp_path):
    findings = _scan(
        tmp_path,
        "from starlette.responses import Response\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return Response(request.query_params.get('name'), media_type='text/plain')\n",
    )
    assert "XSS-003" not in findings


def test_does_not_flag_starlette_response_with_json_media_type(tmp_path):
    findings = _scan(
        tmp_path,
        "from starlette.responses import Response\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return Response(request.query_params.get('name'), media_type='application/json')\n",
    )
    assert "XSS-003" not in findings


def test_does_not_assume_generic_starlette_response_is_html(tmp_path):
    findings = _scan(
        tmp_path,
        "from starlette.responses import Response\n"
        "from fastapi import Request\n"
        "async def view(request: Request):\n"
        "    return Response(request.query_params.get('name'))\n",
    )
    assert "XSS-003" not in findings


@pytest.mark.parametrize("source", [
    "import random\nsession_token = random.random()\n",
    "import random\ncsrf_secret = random.getrandbits(256)\n",
    "from random import randint as make_id\napi_key = make_id(100000, 999999)\n",
    "import random as rng\npassword_reset_token = rng.choice('abcdef0123456789')\n",
])
def test_detects_noncryptographic_random_for_security_values(tmp_path, source):
    findings = _scan(tmp_path, source)
    assert "CRYPTO-002" in findings


@pytest.mark.parametrize("source", [
    "import random\nvalue = random.randint(1, 10)\n",
    "import secrets\nsession_token = secrets.token_urlsafe(32)\n",
    "import random\nrandom_value = random.random()\n",
])
def test_does_not_flag_nonsecurity_random_values(tmp_path, source):
    findings = _scan(tmp_path, source)
    assert "CRYPTO-002" not in findings



def test_scanner_accepts_utf8_bom_and_detects_os_system(tmp_path):
    source = b"import os\nos.system(input())\n"
    (tmp_path / "bom.py").write_bytes(b"\xef\xbb\xbf" + source)

    result = scan_directory(tmp_path)

    assert any(f.rule == "CMD-001" and f.file.endswith("bom.py") for f in result.findings)
    assert not any(f.rule == "PARSE-001" and f.file.endswith("bom.py") for f in result.findings)


def test_recursion_error_in_one_file_does_not_abort_directory_scan(tmp_path, monkeypatch):
    import secuscan.scanner as scanner_module

    (tmp_path / "pathological.py").write_text("value = 1\n", encoding="utf-8")
    (tmp_path / "secrets.py").write_text('SECRET_KEY = "hardcoded-test-secret"\n', encoding="utf-8")
    original_visit = scanner_module._Visitor.visit

    def visit_with_pathological_failure(visitor, node):
        if visitor.filename.endswith("pathological.py"):
            raise RecursionError("synthetic deeply nested AST")
        return original_visit(visitor, node)

    monkeypatch.setattr(scanner_module._Visitor, "visit", visit_with_pathological_failure)

    result = scan_directory(tmp_path)

    assert any(f.rule == "PARSE-001" and f.file.endswith("pathological.py") for f in result.findings)
    assert any(f.rule == "SEC-001" and f.file.endswith("secrets.py") for f in result.findings)


def test_detects_marshal_deserialization(tmp_path):
    findings = _scan(tmp_path, "import marshal\nmarshal.loads(payload)\n")
    assert "DESER-002" in findings


def test_detects_django_http_response_redirect_from_request(tmp_path):
    findings = _scan(
        tmp_path,
        "from django.http import HttpResponseRedirect\n"
        "def view(request):\n"
        "    return HttpResponseRedirect(request.GET.get('next'))\n",
    )
    assert "REDIR-001" in findings


def test_detects_django_session_cookie_name_from_settings(tmp_path):
    findings = _scan(
        tmp_path,
        "from django.conf import settings\n"
        "from django.http import HttpResponse\n"
        "def view(request):\n"
        "    response = HttpResponse()\n"
        "    response.set_cookie(settings.SESSION_COOKIE_NAME, request.GET.get('token'))\n"
        "    return response\n",
    )
    assert "COOKIE-001" in findings


def test_django_format_html_is_recognized_as_escaped(tmp_path):
    findings = _scan(
        tmp_path,
        "from django.http import HttpResponse\n"
        "from django.utils.html import format_html\n"
        "def view(request):\n"
        "    return HttpResponse(format_html('<p>{}</p>', request.GET.get('name')))\n",
    )
    assert "XSS-003" not in findings



def test_does_not_flag_md5_used_as_gravatar_avatar_identifier(tmp_path):
    f = _scan(
        tmp_path,
        "from hashlib import md5\\n"
        "def avatar(email, size):\\n"
        "    digest = md5(email.lower().encode('utf-8')).hexdigest()\\n"
        "    return f'https://www.gravatar.com/avatar/{digest}?s={size}'\\n",
    )
    assert "CRYPTO-001" not in f
