from pathlib import Path

from secuscan.scanner import scan_directory


def _rules(tmp_path: Path, source: str) -> set[str]:
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    result = scan_directory(tmp_path)
    return {finding.rule for finding in result.findings}


def test_request_path_taint_does_not_leak_between_functions(tmp_path):
    source = (
        "from flask import request\n"
        "def get_requested_name():\n"
        "    filename = request.args.get('file')\n"
        "def read_named_file(filename):\n"
        "    return open(filename).read()\n"
    )
    assert "PATH-001" not in _rules(tmp_path, source)


def test_upload_object_taint_does_not_leak_between_functions(tmp_path):
    source = (
        "from flask import request\n"
        "def receive_upload():\n"
        "    uploaded = request.files['document']\n"
        "def save_other_document(document):\n"
        "    document.save('/srv/' + document.filename)\n"
    )
    assert "UPLOAD-001" not in _rules(tmp_path, source)


def test_tracks_annotated_uploaded_file_assignment(tmp_path):
    source = (
        "from flask import request\n"
        "def upload():\n"
        "    uploaded: object = request.files['document']\n"
        "    uploaded.save('/srv/' + uploaded.filename)\n"
    )
    assert "UPLOAD-001" in _rules(tmp_path, source)


def test_tracks_annotated_upload_filename_assignment(tmp_path):
    source = (
        "from flask import request\n"
        "def upload():\n"
        "    uploaded = request.files['document']\n"
        "    filename: str = uploaded.filename\n"
        "    destination = '/srv/' + filename\n"
        "    uploaded.save(destination)\n"
    )
    assert "UPLOAD-001" in _rules(tmp_path, source)


def test_tracks_annotated_pathlib_assignment(tmp_path):
    source = (
        "from pathlib import Path\n"
        "from flask import request\n"
        "def read_file():\n"
        "    filename = request.args.get('file')\n"
        "    candidate: Path = Path(filename)\n"
        "    return candidate.read_text()\n"
    )
    assert "PATH-001" in _rules(tmp_path, source)


def test_annotated_static_template_is_recognized_as_static(tmp_path):
    source = (
        "from flask import render_template_string\n"
        "def render(name):\n"
        "    template: str = '<p>{{ name }}</p>'\n"
        "    return render_template_string(template, name=name)\n"
    )
    assert "XSS-002" not in _rules(tmp_path, source)


def test_annotated_static_template_with_safe_filter_is_flagged(tmp_path):
    source = (
        "from flask import render_template_string\n"
        "def render(name):\n"
        "    template: str = '<p>{{ name|safe }}</p>'\n"
        "    return render_template_string(template, name=name)\n"
    )
    assert "XSS-002" in _rules(tmp_path, source)


def test_request_taint_is_preserved_when_only_one_if_branch_is_untrusted(tmp_path):
    source = (
        "from flask import request\n"
        "import requests\n"
        "def fetch(flag):\n"
        "    if flag:\n"
        "        target = request.args.get('url')\n"
        "    else:\n"
        "        target = 'https://example.com'\n"
        "    requests.get(target)\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_path_taint_is_preserved_when_only_one_if_branch_is_untrusted(tmp_path):
    source = (
        "from flask import request\n"
        "def read_file(flag):\n"
        "    if flag:\n"
        "        target = request.args.get('file')\n"
        "    else:\n"
        "        target = '/srv/reports/default.txt'\n"
        "    return open(target).read()\n"
    )
    assert "PATH-001" in _rules(tmp_path, source)


def test_dynamic_sql_taint_is_preserved_across_if_else(tmp_path):
    source = (
        "def search(flag, name):\n"
        "    if flag:\n"
        '        query = f"SELECT * FROM users WHERE name = {name}"\n'
        "    else:\n"
        "        query = 'SELECT * FROM users'\n"
        "    cursor.execute(query)\n"
    )
    assert "SQLI-001" in _rules(tmp_path, source)


def test_static_paths_in_both_if_branches_are_not_flagged(tmp_path):
    source = (
        "def read_file(flag):\n"
        "    if flag:\n"
        "        target = '/srv/reports/a.txt'\n"
        "    else:\n"
        "        target = '/srv/reports/b.txt'\n"
        "    return open(target).read()\n"
    )
    assert "PATH-001" not in _rules(tmp_path, source)


def test_dynamic_sql_taint_survives_different_dynamic_branches(tmp_path):
    source = (
        "def search(flag, name):\n"
        '    if flag:\n'
        '        query = f"SELECT * FROM users WHERE name = {name}"\n'
        "    else:\n"
        '        query = "SELECT * FROM users WHERE name = {}".format(name)\n'
        "    cursor.execute(query)\n"
    )
    assert {"SQLI-001", "SQLI-002"} & _rules(tmp_path, source)


def test_request_taint_reaches_ssrf_sink_through_local_helper(tmp_path):
    source = (
        "from flask import request\n"
        "import requests\n"
        "def fetch_url(url):\n"
        "    requests.get(url)\n"
        "def view():\n"
        "    target = request.args.get('url')\n"
        "    fetch_url(target)\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_request_taint_reaches_path_sink_through_local_helper(tmp_path):
    source = (
        "from flask import request\n"
        "def read_path(path):\n"
        "    return open(path).read()\n"
        "def view():\n"
        "    target = request.args.get('file')\n"
        "    return read_path(target)\n"
    )
    assert "PATH-001" in _rules(tmp_path, source)


def test_dynamic_sql_reaches_sql_sink_through_local_helper(tmp_path):
    source = (
        "def run_statement(query):\n"
        "    cursor.execute(query)\n"
        "def search(name):\n"
        '    query = f"SELECT * FROM users WHERE name = {name}"\n'
        "    run_statement(query)\n"
    )
    assert "SQLI-002" in _rules(tmp_path, source)


def test_safe_argument_does_not_trigger_local_helper_summary(tmp_path):
    source = (
        "import requests\n"
        "def fetch_url(url):\n"
        "    requests.get(url)\n"
        "def view():\n"
        "    fetch_url('https://example.com')\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_request_taint_reaches_sink_through_chained_local_helpers(tmp_path):
    source = (
        "from flask import request\n"
        "import requests\n"
        "def outer(url):\n"
        "    middle(url)\n"
        "def middle(url):\n"
        "    fetch(url)\n"
        "def fetch(url):\n"
        "    requests.get(url)\n"
        "def view():\n"
        "    target = request.args.get('url')\n"
        "    outer(target)\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_dynamic_sql_taint_reaches_sink_through_chained_local_helpers(tmp_path):
    source = (
        "def outer(query):\n"
        "    middle(query)\n"
        "def middle(query):\n"
        "    execute_statement(query)\n"
        "def execute_statement(query):\n"
        "    cursor.execute(query)\n"
        "def search(name):\n"
        '    query = f"SELECT * FROM users WHERE name = {name}"\n'
        "    outer(query)\n"
    )
    assert "SQLI-002" in _rules(tmp_path, source)


def test_scanner_skips_generated_and_tool_cache_directories(tmp_path):
    excluded = (
        ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
        ".cache", ".eggs", "build", "dist",
    )
    for directory in excluded:
        generated = tmp_path / directory / "generated.py"
        generated.parent.mkdir(parents=True, exist_ok=True)
        generated.write_text("eval(user_input)\n", encoding="utf-8")

    result = scan_directory(tmp_path)
    assert not [finding for finding in result.findings if finding.rule == "EVAL-001"]


def test_scanner_refuses_symlinked_file_root(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("eval(user_input)\\n", encoding="utf-8")
    link = tmp_path / "linked.py"
    link.symlink_to(outside)

    result = scan_directory(link)
    assert result.findings == []


def test_scanner_refuses_symlinked_directory_root(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.py").write_text("eval(user_input)\\n", encoding="utf-8")
    link = tmp_path / "linked-project"
    link.symlink_to(outside, target_is_directory=True)

    result = scan_directory(link)
    assert result.findings == []
