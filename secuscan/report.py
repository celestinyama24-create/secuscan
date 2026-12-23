"""Construction de rapports de sécurité structurés pour SecuScan."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from . import __version__
from .scanner import (
    SEV_CRITICAL,
    SEV_HIGH,
    SEV_INFO,
    SEV_LOW,
    SEV_MEDIUM,
    ScanResult,
)
from .severity import SEVERITY_ORDER


def build_report(
    result: ScanResult,
    target: str = "",
    client: str = "",
    engagement: str = "",
) -> Dict[str, Any]:
    """Construit un rapport JSON-compatible sans calculer de score arbitraire."""
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in result.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1

    highest = next(
        (severity for severity in SEVERITY_ORDER if counts[severity]),
        None,
    )
    risk_level = highest or "aucun"

    payload: Dict[str, Any] = {
        "schema_version": "1.1",
        "tool": "secuscan",
        "version": __version__,
        "target": str(Path(target)) if target else "",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_findings": len(result.findings),
            "by_severity": counts,
            "risk_level": risk_level,
        },
        "findings": [
            {
                "file": finding.file,
                "line": finding.line,
                "rule": finding.rule,
                "severity": finding.severity,
                "message": finding.message,
                "fix": finding.fix,
            }
            for finding in result.findings
        ],
    }
    if client or engagement:
        payload["engagement"] = {"client": client, "reference": engagement}
    return payload
