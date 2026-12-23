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
