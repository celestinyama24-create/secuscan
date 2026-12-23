"""Internationalization primitives for SecuScan.

Detection rules must use stable rule IDs and translation keys.  The scanner
must never branch on the selected display language.
"""
from __future__ import annotations

from typing import Any

DEFAULT_LANGUAGE = "en"
SUPPORTED_LANGUAGES = ("en", "fr")

CATALOGS: dict[str, dict[str, str]] = {
    "en": {
        "cli.no_findings": "No findings detected by the current SecuScan rules.",
        "cli.fix": "Recommended fix",
        "cli.total": "Total: {count} finding(s) — {summary}",
        "cli.history_empty": "No scans recorded in: {directory}",
        "cli.history_title": "SecuScan history — {count} scan(s)",
        "report.title": "SecuScan — Security Report",
        "report.subtitle": "Static analysis report • Generated: {date}",
        "report.target": "Target",
        "report.version": "SecuScan version",
        "report.schema_version": "Report schema version",
        "report.summary": "Summary",
        "report.indicator": "Metric",
        "report.result": "Result",
        "report.total_findings": "Total findings",
        "report.risk_level": "Risk level",
        "report.findings": "Findings",
        "report.none": "No findings were detected.",
        "report.file_line": "File / line",
        "report.description": "Description",
        "report.recommendation": "Recommended remediation",
        "severity.critique": "critical",
        "severity.haute": "high",
        "severity.moyenne": "medium",
        "severity.faible": "low",
        "severity.info": "info",
        "risk.none": "none",
    },
    "fr": {
        "cli.no_findings": "Aucun constat détecté par les règles actuelles de SecuScan.",
        "cli.fix": "Correctif recommandé",
        "cli.total": "Total : {count} constat(s) — {summary}",
        "cli.history_empty": "Aucune analyse enregistrée dans : {directory}",
        "cli.history_title": "Historique SecuScan — {count} analyse(s)",
        "report.title": "SecuScan — Rapport de sécurité",
        "report.subtitle": "Rapport d'analyse statique • Généré le : {date}",
        "report.target": "Cible",
        "report.version": "Version de SecuScan",
        "report.schema_version": "Version du format",
        "report.summary": "Synthèse",
        "report.indicator": "Indicateur",
        "report.result": "Résultat",
        "report.total_findings": "Nombre total de constats",
        "report.risk_level": "Niveau de risque",
        "report.findings": "Détail des constats",
        "report.none": "Aucun constat n'a été détecté.",
        "report.file_line": "Fichier / ligne",
        "report.description": "Description",
        "report.recommendation": "Correction recommandée",
        "severity.critique": "critique",
        "severity.haute": "haute",
        "severity.moyenne": "moyenne",
        "severity.faible": "faible",
        "severity.info": "info",
        "risk.none": "aucun",
    },
}


def normalize_language(language: str | None) -> str:
    """Normalize a locale (for example, fr_FR or en-US) to a supported code."""
    if not language:
        return DEFAULT_LANGUAGE
    code = language.replace("-", "_").split("_", 1)[0].lower()
    return code if code in SUPPORTED_LANGUAGES else DEFAULT_LANGUAGE


def translate(key: str, language: str | None = None, **values: Any) -> str:
    """Translate a catalog key, falling back to English and then the key itself."""
    locale = normalize_language(language)
    template = CATALOGS[locale].get(key) or CATALOGS[DEFAULT_LANGUAGE].get(key) or key
    try:
        return template.format(**values)
    except (KeyError, ValueError):
        # A missing placeholder must not make a security scan fail.
        return template
