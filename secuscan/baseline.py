"""Comparaison d'un scan à une ligne de base (baseline).

Une ligne de base est un rapport JSON produit par un scan précédent.
Les occurrences sont comparées comme un multiensemble : deux constats
identiques dans le même fichier restent deux occurrences distinctes.
"""
from __future__ import annotations

import json
import os
import stat
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, List, Mapping, Tuple, Union

FindingKey = Tuple[str, str, str]


def _read_baseline_text(path: Path) -> str:
    """Read a regular baseline file without following symbolic links."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Un fichier de baseline ne peut pas être un lien symbolique.")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(str(path), flags)
    except OSError as exc:
        if path.is_symlink():
            raise ValueError(
                "Un fichier de baseline ne peut pas être un lien symbolique."
            ) from exc
        raise
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("Un fichier de baseline doit être un fichier ordinaire.")
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            descriptor = -1
            return stream.read()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def finding_key(finding: Any) -> FindingKey:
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


def _validated_finding_key(finding: Any) -> FindingKey:
    """Validate the identity fields required to compare a serialized finding."""
    if not isinstance(finding, dict):
        raise ValueError("constat non valide")
    for field in ("rule", "file"):
        if not isinstance(finding.get(field), str) or not finding[field]:
            raise ValueError("constat non valide")
    message = finding.get("message_source", finding.get("message"))
    if not isinstance(message, str) or not message:
        raise ValueError("constat non valide")
    return finding_key(finding)


def load_baseline(path: str | Path) -> Counter:
    """Load a SecuScan JSON report and preserve duplicate finding occurrences."""
    data = json.loads(_read_baseline_text(Path(path)))
    if (
        not isinstance(data, dict)
        or data.get("tool") != "secuscan"
        or not isinstance(data.get("findings"), list)
    ):
        raise ValueError(
            "Le fichier de ligne de base doit être un rapport JSON SecuScan "
            "valide contenant une liste « findings »."
        )
    try:
        return Counter(_validated_finding_key(item) for item in data["findings"])
    except ValueError as exc:
        raise ValueError(
            "Le fichier de ligne de base n'est pas un rapport JSON SecuScan valide : constat incomplet ou invalide."
        ) from exc


def diff_findings(
    findings: List[Any],
    baseline: Union[Mapping[FindingKey, int], Iterable[FindingKey]],
) -> Tuple[List[Any], List[List[str]]]:
    """Return new findings and fixed occurrences, matching duplicate counts."""
    remaining = Counter(baseline) if isinstance(baseline, Mapping) else Counter(baseline)
    new_findings = []
    current = Counter()
    for finding in findings:
        key = finding_key(finding)
        current[key] += 1
        if remaining[key] > 0:
            remaining[key] -= 1
        else:
            new_findings.append(finding)

    fixed = []
    for key in sorted(remaining):
        fixed.extend([list(key)] * remaining[key])
    return new_findings, fixed
