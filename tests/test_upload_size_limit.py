from pathlib import Path

from secuscan.scanner import scan_directory


def _rules(tmp_path: Path) -> set[str]:
    result = scan_directory(tmp_path)
    return {finding.rule for finding in result.findings}


def test_reports_missing_flask_upload_size_limit(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "uploaded = request.files['document']\n",
        encoding="utf-8",
    )
    assert "UPLOAD-003" in _rules(tmp_path)


def test_does_not_report_size_limit_when_project_has_no_flask_upload(tmp_path):
    (tmp_path / "views.py").write_text(
        "def index():\n"
        "    return 'hello'\n",
        encoding="utf-8",
    )
    assert "UPLOAD-003" not in _rules(tmp_path)


def test_detects_limit_declared_in_a_different_python_file(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "uploaded = request.files['document']\n",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        "app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024\n",
        encoding="utf-8",
    )
    assert "UPLOAD-003" not in _rules(tmp_path)


def test_detects_flask_config_update_limit(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "uploaded = request.files['document']\n",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        "app.config.update(MAX_CONTENT_LENGTH=8 * 1024 * 1024)\n",
        encoding="utf-8",
    )
    assert "UPLOAD-003" not in _rules(tmp_path)


def test_reports_explicitly_disabled_flask_upload_limit(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "uploaded = request.files['document']\n",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        "app.config['MAX_CONTENT_LENGTH'] = None\n",
        encoding="utf-8",
    )
    assert "UPLOAD-003" in _rules(tmp_path)


def test_reports_zero_flask_upload_limit_as_not_a_valid_limit(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "uploaded = request.files['document']\n",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        "MAX_CONTENT_LENGTH = 0\n",
        encoding="utf-8",
    )
    assert "UPLOAD-003" in _rules(tmp_path)


def test_detects_class_based_flask_upload_limit(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "uploaded = request.files['document']\n",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        "class Config:\n"
        "    MAX_CONTENT_LENGTH = 5 * 1024 * 1024\n",
        encoding="utf-8",
    )
    assert "UPLOAD-003" not in _rules(tmp_path)
