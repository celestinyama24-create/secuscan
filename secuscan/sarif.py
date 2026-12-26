"""Export SARIF 2.1.0 des résultats SecuScan.

Le format SARIF permet d'afficher les constats directement dans
l'onglet Security de GitHub (Code Scanning) et dans les pull requests.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

SEVERITY_TO_LEVEL = {
    "critique": "error",
    "haute": "error",
    "moyenne": "warning",
    "faible": "note",
    "info": "note",
}

INFORMATION_URI = "https://github.com/celestinyama24-create/secuscan"


def build_sarif(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Construit un document SARIF 2.1.0 à partir d'un rapport JSON SecuScan."""
    findings = payload.get("findings", [])

    rules: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        rule_id = finding.get("rule", "UNKNOWN")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": finding.get("message", "")},
            }

    rule_indexes = {rule_id: index for index, rule_id in enumerate(rules)}
    results = []
    for finding in findings:
        rule_id = finding.get("rule", "UNKNOWN")
        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_indexes[rule_id],
            "level": SEVERITY_TO_LEVEL.get(finding.get("severity", ""), "note"),
            "message": {
                "text": f"{finding.get('message', '')} Correctif : {finding.get('fix', '')}",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": str(finding.get("file", "")).replace("\\", "/"),
                    },
                    "region": {"startLine": max(int(finding.get("line") or 1), 1)},
                },
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SecuScan",
                    "version": payload.get("version", ""),
                    "informationUri": INFORMATION_URI,
                    "rules": list(rules.values()),
                },
            },
            "columnKind": "lineCodeCharacters",
            "results": results,
        }],
    }


def export_sarif(payload: Dict[str, Any], path: str | Path) -> Path:
    """Écrit le rapport SARIF sur disque et retourne le chemin créé."""
    target = Path(path)
    target.write_text(
        json.dumps(build_sarif(payload), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target
