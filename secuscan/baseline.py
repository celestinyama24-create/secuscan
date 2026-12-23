"""Comparaison d'un scan à une ligne de base (baseline).

Une ligne de base est un rapport JSON produit par un scan précédent.
Seuls les constats absents de la référence sont signalés comme nouveaux ;
les constats de la référence absents du scan courant sont comptés comme corrigés.

La clé d'un constat repose sur (règle, fichier, message) : un simple
décalage de lignes n'est donc pas compté comme une régression.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple


def finding_key(finding: Any) -> Tuple[str, str, str]:
    """Return a stable key from either a serialized finding or a Finding object."""
    if isinstance(finding, dict):
        get_value = finding.get
    else:
        get_value = lambda name, default="": getattr(finding, name, default)
    return (
        str(get_value("rule", "")),
        str(get_value("file", "")),
        str(get_value("message_source", get_value("message", ""))),
    )


def load_baseline(path: str | Path) -> Set[Tuple[str, str, str]]:
    """Load and validate a SecuScan JSON report before using it as a baseline."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if (
        not isinstance(data, dict)
        or data.get("tool") != "secuscan"
        or not isinstance(data.get("findings"), list)
        or any(not isinstance(finding, dict) for finding in data["findings"])
    ):
        raise ValueError(
            "Le fichier de ligne de base doit être un rapport JSON SecuScan "
            "valide contenant une liste « findings »."
        )
    return {finding_key(finding) for finding in data["findings"]}


def diff_findings(
    findings: List[Any],
    baseline: Set[Tuple[str, str, str]],
) -> Tuple[List[Any], List[List[str]]]:
    """Sépare les constats nouveaux des constats corrigés.

    Retourne (nouveaux_constats, constats_corrigés) où chaque constat
    corrigé est représenté par sa clé [règle, fichier, message].
    """
    current = {finding_key(finding) for finding in findings}
    new_findings = [f for f in findings if finding_key(f) not in baseline]
    fixed = sorted(baseline - current)
    return new_findings, [list(key) for key in fixed]
