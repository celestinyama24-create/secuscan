from pathlib import Path

from secuscan.scanner import scan_directory


def _scan_file(tmp_path: Path, filename: str, content: str):
    target = tmp_path / filename
    target.write_text(content, encoding="utf-8")
    return scan_directory(target).findings


def test_detects_secret_in_env_file(tmp_path):
    findings = _scan_file(tmp_path, ".env", "API_KEY=hardcoded-api-key-value\n")
    assert any(item.rule == "SEC-001" for item in findings)


def test_detects_secret_in_yaml_file(tmp_path):
    findings = _scan_file(
        tmp_path,
        "settings.yaml",
        "database:\n  password: 'hardcoded-database-password'\n",
    )
    assert any(item.rule == "SEC-001" for item in findings)


def test_detects_secret_in_json_file(tmp_path):
    findings = _scan_file(
        tmp_path,
        "settings.json",
        '{\n  "secret_key": "hardcoded-json-secret-value"\n}\n',
    )
    assert any(item.rule == "SEC-001" for item in findings)



def test_detects_secret_in_compact_json_object(tmp_path):
    findings = _scan_file(
        tmp_path,
        "settings.json",
        '{"database": {"password": "hardcoded-compact-json-secret"}}\\n',
    )
    assert any(item.rule == "SEC-001" for item in findings)


def test_ignores_placeholders_urls_and_empty_values_in_config(tmp_path):
    findings = _scan_file(
        tmp_path,
        ".env.example",
        "PASSWORD=\n"
        "API_KEY=your_api_key_here\n"
        "ACCESS_TOKEN=${ACCESS_TOKEN}\n"
        "TOKEN_URL=https://example.com/token\n"
        "USERNAME=celestin\n",
    )
    assert not [item for item in findings if item.rule == "SEC-001"]


def test_ignores_non_secret_yaml_and_json_keys(tmp_path):
    findings = _scan_file(
        tmp_path,
        "settings.yaml",
        "username: celestin\n"
        "tokenizer: bert\n"
        "token_url: https://example.com/token\n",
    )
    assert not [item for item in findings if item.rule == "SEC-001"]



def test_detects_common_cloud_and_application_secret_names(tmp_path):
    findings = _scan_file(
        tmp_path,
        ".env",
        "CLIENT_SECRET=client-secret-value-123\n"
        "JWT_SECRET=jwt-signing-secret-123\n"
        "REFRESH_TOKEN=refresh-token-value-123\n"
        "AWS_SECRET_ACCESS_KEY=aws-secret-value-123\n"
        "DB_PASSWORD=database-password-123\n",
    )
    assert len([item for item in findings if item.rule == "SEC-001"]) == 5


def test_ignores_similarly_named_non_secret_config_keys(tmp_path):
    findings = _scan_file(
        tmp_path,
        ".env",
        "CLIENT_ID=public-client-id\n"
        "JWT_ALGORITHM=HS256\n"
        "ACCESS_KEY_ID=public-access-key-id\n"
        "SESSION_NAME=frontend-session\n",
    )
    assert not [item for item in findings if item.rule == "SEC-001"]


def test_config_secret_finding_contains_line_number(tmp_path):
    findings = _scan_file(tmp_path, "settings.yml", "debug: false\npassword: hardcoded-pass-123\n")
    secret_findings = [item for item in findings if item.rule == "SEC-001"]
    assert secret_findings
    assert secret_findings[0].line == 2


def test_detects_database_credentials_in_env_url(tmp_path):
    findings = _scan_file(
        tmp_path,
        ".env",
        "DATABASE_URL=postgresql://app_user:super-secret-pass@db.example.com/app\n",
    )
    assert [item.rule for item in findings] == ["SEC-002"]


def test_detects_database_credentials_in_yaml_and_json(tmp_path):
    yaml_findings = _scan_file(
        tmp_path,
        "settings.yaml",
        "database_url: mysql://app:database-pass@db.example.com/app\n",
    )
    json_findings = _scan_file(
        tmp_path,
        "settings.json",
        '{"database_url": "mongodb+srv://app:database-pass@cluster.example.com/app"}\n',
    )
    assert any(item.rule == "SEC-002" for item in yaml_findings)
    assert any(item.rule == "SEC-002" for item in json_findings)


def test_ignores_database_urls_without_embedded_credentials(tmp_path):
    findings = _scan_file(
        tmp_path,
        ".env",
        "DATABASE_URL=postgresql://db.example.com/app\n"
        "API_ENDPOINT=https://example.com/api\n"
        "REDIS_URL=redis://cache.example.com:6379/0\n",
    )
    assert not [item for item in findings if item.rule == "SEC-002"]


def test_database_url_finding_does_not_expose_the_password(tmp_path):
    findings = _scan_file(
        tmp_path,
        ".env",
        "DATABASE_URL=postgresql://app:do-not-print-this@db.example.com/app\n",
    )
    assert findings
    assert "do-not-print-this" not in findings[0].message
    assert "do-not-print-this" not in findings[0].fix
