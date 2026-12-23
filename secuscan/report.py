"""Construction de rapports de sécurité structurés pour SecuScan."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from . import __version__
from .i18n import localize_finding, normalize_language
from .scanner import ScanResult
from .severity import SEVERITY_ORDER


def build_report(
    result: ScanResult,
    target: str = "",
    client: str = "",
    engagement: str = "",
    language: str = "en",
) -> Dict[str, Any]:
    """Build a stable JSON report with localized human-readable finding text."""
    locale = normalize_language(language)
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in result.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1

    highest = next((severity for severity in SEVERITY_ORDER if counts[severity]), None)
    risk_level = highest or "aucun"

    payload: Dict[str, Any] = {
        "schema_version": "1.1",
        "tool": "secuscan",
        "version": __version__,
        "language": locale,
        "target": str(Path(target)) if target else "",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_findings": len(result.findings),
            "by_severity": counts,
            "risk_level": risk_level,
        },
        "findings": [localize_finding(finding, locale) for finding in result.findings],
    }
    if client or engagement:
        payload["engagement"] = {"client": client, "reference": engagement}
    return payload
