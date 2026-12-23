"""Tests for SecuScan language catalog and localized findings."""

from secuscan.i18n import normalize_language, translate
from secuscan.report import build_report
from secuscan.scanner import ScanResult, SEV_CRITICAL


def test_normalize_language_tags():
    assert normalize_language("fr_FR") == "fr"
    assert normalize_language("fr-CA") == "fr"
    assert normalize_language("EN_us") == "en"


def test_unknown_language_falls_back_to_english():
    assert normalize_language("es_ES") == "es"
    assert normalize_language("de-DE") == "de"
    assert normalize_language("pt_BR") == "en"
    assert translate("cli.no_findings", "pt") == translate("cli.no_findings", "en")


def test_french_and_english_catalogs_are_distinct():
    assert translate("report.title", "fr") == "SecuScan — Rapport de sécurité"
    assert translate("report.title", "en") == "SecuScan — Security Report"


def test_formatting_and_missing_key_fallback():
    assert translate("cli.total", "en", count=3, summary="2 high, 1 medium") == (
        "Total: 3 finding(s) — 2 high, 1 medium"
    )
    assert translate("missing.key", "fr") == "missing.key"


def test_missing_placeholder_does_not_raise():
    assert translate("cli.total", "en") == "Total: {count} finding(s) — {summary}"


def test_report_localizes_findings_without_changing_rule_ids():
    result = ScanResult()
    result.add(
        "app.py", 8, "SQLI-001", SEV_CRITICAL,
        "Requête SQL construite avec une f-string : injection SQL possible.",
        "Utiliser une requête paramétrée.",
    )
    english = build_report(result, target="app", language="en")
    french = build_report(result, target="app", language="fr")

    assert english["language"] == "en"
    assert french["language"] == "fr"
    assert english["findings"][0]["rule"] == french["findings"][0]["rule"] == "SQLI-001"
    assert "SQL query" in english["findings"][0]["message"]
    assert "Requête SQL" in french["findings"][0]["message"]

def test_baseline_key_is_stable_across_report_languages():
    from secuscan.baseline import diff_findings

    result = ScanResult()
    result.add(
        "app.py", 8, "SQLI-001", SEV_CRITICAL,
        "Requête SQL construite avec une f-string : injection SQL possible.",
        "Utiliser une requête paramétrée.",
    )
    english = build_report(result, language="en")
    baseline_key = (
        english["findings"][0]["rule"],
        english["findings"][0]["file"],
        english["findings"][0]["message_source"],
    )
    new_findings, fixed = diff_findings(result.findings, {baseline_key})

    assert new_findings == []
    assert fixed == []


def test_spanish_and_german_catalogs_cover_every_english_key():
    from secuscan.i18n import CATALOGS, SUPPORTED_LANGUAGES

    assert SUPPORTED_LANGUAGES == ("en", "fr", "es", "de")
    for locale in ("es", "de"):
        assert set(CATALOGS["en"]) == set(CATALOGS[locale])
        assert translate("report.title", locale) != translate("report.title", "en")
        assert translate("web.language", locale) != translate("web.language", "en")


def test_spanish_and_german_findings_keep_stable_rule_identity():
    result = ScanResult()
    result.add(
        "app.py", 8, "SQLI-001", SEV_CRITICAL,
        "Requête SQL construite avec une f-string : injection SQL possible.",
        "Utiliser une requête paramétrée.",
    )
    reports = {
        locale: build_report(result, target="app", language=locale)
        for locale in ("en", "fr", "es", "de")
    }
    findings = [reports[locale]["findings"][0] for locale in reports]
    assert {item["rule"] for item in findings} == {"SQLI-001"}
    assert {item["severity"] for item in findings} == {"critique"}
    assert {item["file"] for item in findings} == {"app.py"}
    assert {item["line"] for item in findings} == {8}
    assert len({item["message"] for item in findings}) == 4


def test_dynamic_secret_name_is_preserved_in_new_locales():
    from secuscan.i18n import localize_finding

    finding = {
        "file": "settings.py", "line": 1, "rule": "SEC-001",
        "severity": "critique",
        "message": "Secret codé en dur détecté dans «API_KEY».",
        "fix": "Déplacer le secret.",
    }
    assert "API_KEY" in localize_finding(finding, "es")["message"]
    assert "API_KEY" in localize_finding(finding, "de")["message"]


def test_every_security_rule_has_spanish_and_german_text():
    from secuscan.i18n import RULE_TEXT_EN
    from secuscan.i18n_extra import RULE_TRANSLATIONS

    expected = set(RULE_TEXT_EN)
    assert set(RULE_TRANSLATIONS["es"]) == expected
    assert set(RULE_TRANSLATIONS["de"]) == expected
