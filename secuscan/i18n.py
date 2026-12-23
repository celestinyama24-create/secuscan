"""Internationalization primitives and finding translations for SecuScan."""
from __future__ import annotations

import re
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

RULE_TEXT_EN: dict[str, tuple[str, str]] = {
    "SQLI-001": ("SQL query built with an f-string; SQL injection may be possible.", "Use parameterized queries; never interpolate untrusted values into SQL."),
    "SQLI-002": ("SQL query built through concatenation or formatting; SQL injection may be possible.", "Pass values as query parameters instead of concatenating them."),
    "SEC-001": ("A hard-coded secret was detected.", "Move the secret to an environment variable or a dedicated secrets manager."),
    "SEC-002": ("Database credentials are embedded in a database URL.", "Remove credentials from the hard-coded URL and load them from an environment variable or secrets manager."),
    "CMD-001": ("os.system() executes a shell command and may allow command injection.", "Prefer subprocess.run([...], shell=False) with an argument list."),
    "CMD-002": ("subprocess is called with shell=True; command injection may be possible.", "Keep shell=False and pass arguments as a list."),
    "CMD-003": ("A shell-executing API is used; command injection may be possible.", "Avoid APIs that invoke a shell; prefer subprocess with an argument list and shell=False."),
    "XSS-001": ("mark_safe() disables automatic escaping; dynamic content may cause XSS.", "Escape untrusted data; use format_html() where appropriate."),
    "XSS-002": ("A dynamic or unsafe template is passed to render_template_string(); server-side template injection or XSS may be possible.", "Use render_template() with a static template file and keep automatic escaping enabled."),
    "XSS-010": ("The |safe template filter disables escaping; XSS may be possible.", "Remove |safe unless the content is trusted HTML that has been safely validated."),
    "DESER-001": ("yaml.load() is used without a safe loader; malicious YAML may execute code.", "Use yaml.safe_load()."),
    "DESER-002": ("pickle.loads() is used on untrusted data; arbitrary code execution may be possible.", "Prefer JSON for incoming data and reserve pickle for trusted data only."),
    "PATH-001": ("A file path depends on web-request input; path traversal may be possible.", "Resolve the path and verify that it remains inside an explicitly allowed directory before reading or writing."),
    "SSRF-001": ("A request-controlled URL is passed to an HTTP client; access to internal or unintended services may be possible.", "Allowlist destination hosts, validate schemes and resolved addresses, block restricted ranges as appropriate, and validate redirects."),
    "REDIR-001": ("A redirect destination depends on request input; an untrusted external redirect may be possible.", "Allow only relative paths or destinations on an explicit host allowlist."),
    "XXE-001": ("SAX external XML entities are enabled; untrusted XML may access local resources or make external requests.", "Disable external entities and use a hardened parser such as defusedxml."),
    "CSRF-001": ("This Django view is exempt from CSRF checks; verify that alternative protection covers every state-changing request.", "Avoid csrf_exempt where possible. Otherwise apply suitable authentication and CSRF protection or an appropriate token mechanism."),
    "COOKIE-001": ("A sensitive cookie is missing explicit security attributes.", "Set secure=True and httponly=True for authentication cookies, and choose an appropriate SameSite policy."),
    "UPLOAD-001": ("An uploaded file is saved using a user-supplied filename without detected sanitization.", "Use secure_filename(), generate server-side storage names where possible, and keep the final path inside the allowed directory."),
    "UPLOAD-002": ("A validation condition trusts the MIME type declared by the client, which does not prove the file's actual format.", "Verify file content independently of the client MIME type, apply an allowlist, and store uploads outside the public directory."),
    "UPLOAD-003": ("No Flask MAX_CONTENT_LENGTH limit was found in the analyzed Python files for this upload.", "Set a positive app.config['MAX_CONTENT_LENGTH'] and enforce a size limit at the server or proxy too. Verify the complete deployment configuration."),
    "TLS-001": ("verify=False disables TLS certificate verification.", "Keep verify=True and configure trusted certificates correctly when needed."),
    "CFG-001": ("Debug mode is explicitly enabled and may expose sensitive information in production.", "Disable DEBUG in production and verify the effective deployment configuration."),
    "EVAL-001": ("eval() may execute arbitrary code.", "Remove eval(); use ast.literal_eval() for simple literal data."),
    "EVAL-002": ("exec() may execute arbitrary code.", "Remove exec() and use a constrained, explicit alternative."),
    "PARSE-001": ("The file could not be analyzed because of a syntax or encoding error.", "Correct the syntax or encoding issue and run the scan again."),
    "SCAN-IO-001": ("The Python file could not be read and was not analyzed.", "Check file permissions and run the scan again."),
    "DEP-001": ("A dependency has a known security vulnerability.", "Upgrade to a fixed version when available and verify compatibility before deployment."),
}


def normalize_language(language: str | None) -> str:
    """Normalize a locale such as fr_FR or en-US to a supported language."""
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
        return template


def localize_finding(finding: Any, language: str | None = None) -> dict[str, Any]:
    """Return a localized, serialization-friendly copy without changing rule IDs."""
    if isinstance(finding, dict):
        item = dict(finding)
        get_value = item.get
    else:
        item = {
            "file": finding.file,
            "line": finding.line,
            "rule": finding.rule,
            "severity": finding.severity,
            "message": finding.message,
            "fix": finding.fix,
        }
        get_value = item.get

    if normalize_language(language) == "fr":
        return item

    original = str(get_value("message", ""))
    item["message_source"] = str(get_value("message_source", original))
    rule = str(get_value("rule", ""))
    message, fix = RULE_TEXT_EN.get(
        rule, (str(get_value("message", "")), str(get_value("fix", "")))
    )
    if rule == "SEC-001":
        match = re.search(r"«\s*([^»]+?)\s*»", original)
        if match:
            message = f"Hard-coded secret detected in “{match.group(1)}”."
    elif rule == "CMD-003":
        match = re.match(r"([\w.]+)", original)
        if match:
            message = f"{match.group(1)} invokes a shell command; command injection may be possible."
    elif rule == "EVAL-001":
        message = "eval() may execute arbitrary code."
    elif rule == "EVAL-002":
        message = "exec() may execute arbitrary code."
    elif rule == "XSS-002" and "|safe" in original:
        message = "The |safe filter is used in a dynamic template; unescaped content may cause XSS."
    elif rule == "COOKIE-001":
        match = re.search(r"cookie sensible «\s*([^»]+)\s*»", original, re.IGNORECASE)
        if match:
            message = f"Sensitive cookie “{match.group(1)}” is missing explicit security attributes."

    if rule == "DEP-001":
        # Keep the package/version/CVE and upstream advisory description intact.
        message = original
    item["message"] = message
    item["fix"] = fix
    return item
