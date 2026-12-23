"""Tests for SecuScan language catalog behavior."""

from secuscan.i18n import normalize_language, translate


def test_normalize_language_tags():
    assert normalize_language("fr_FR") == "fr"
    assert normalize_language("fr-CA") == "fr"
    assert normalize_language("EN_us") == "en"


def test_unknown_language_falls_back_to_english():
    assert normalize_language("es_ES") == "en"
    assert translate("cli.no_findings", "es") == translate("cli.no_findings", "en")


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
