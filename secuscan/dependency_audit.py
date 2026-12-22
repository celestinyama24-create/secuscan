"""Audit des dépendances Python avec pip-audit (sans installer le projet analysé)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import List

from .scanner import SEV_HIGH, ScanResult


class DependencyAuditError(RuntimeError):
    """Erreur d'exécution ou de lecture de pip-audit."""


def find_requirement_files(root: Path) -> List[Path]:
    """Trouve les fichiers requirements*.txt sans parcourir les environnements virtuels."""
    root = Path(root)
    if root.is_file():
        candidates = [root] if root.name.startswith("requirements") and root.suffix == ".txt" else []
    elif root.is_dir():
        candidates = sorted(root.rglob("requirements*.txt"))
    else:
        candidates = []

    excluded = {".git", ".venv", "venv", "node_modules", "__pycache__"}
    return [
        path for path in candidates
        if not any(part.lower() in excluded for part in path.parts)
    ]


def audit_requirements_file(path: Path, result: ScanResult, timeout: int = 120) -> None:
    """Exécute pip-audit sur un fichier requirements et convertit les vulnérabilités."""
    command = [
        sys.executable, "-m", "pip_audit",
        "--requirement", str(path),
        "--format", "json",
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
    except FileNotFoundError as exc:
        raise DependencyAuditError(
            "pip-audit n'est pas installé. Installez SecuScan avec : pip install '.[security]'."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise DependencyAuditError(
            f"L'audit des dépendances a dépassé {timeout} secondes : {path}"
        ) from exc

    # pip-audit renvoie 1 lorsqu'il trouve des vulnérabilités ; son JSON reste exploitable.
    if completed.returncode not in (0, 1):
        detail = (completed.stderr or completed.stdout or "Erreur inconnue").strip()
        raise DependencyAuditError(f"pip-audit a échoué pour {path} : {detail}")

    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise DependencyAuditError(
            f"Réponse JSON invalide de pip-audit pour {path}."
        ) from exc

    dependencies = payload.get("dependencies", [])
    for dependency in dependencies:
        package = dependency.get("name", "paquet inconnu")
        version = dependency.get("version", "version inconnue")
        for vulnerability in dependency.get("vulns", []):
            vuln_id = vulnerability.get("id", "identifiant inconnu")
            fixes = vulnerability.get("fix_versions") or []
            fix_text = ", ".join(fixes) if fixes else "Aucune version corrigée indiquée"
            description = (vulnerability.get("description") or "").strip()
            message = f"{package} {version} présente une vulnérabilité connue ({vuln_id})."
            if description:
                message += f" {description}"
            result.add(
                str(path), 0, "DEP-001", SEV_HIGH, message,
                f"Mettre à jour {package} vers : {fix_text}. Vérifier la compatibilité avant déploiement.",
            )


def scan_dependencies(root: Path) -> ScanResult:
    """Audite tous les fichiers requirements*.txt trouvés sous root."""
    result = ScanResult()
    files = find_requirement_files(Path(root))
    for requirements_file in files:
        audit_requirements_file(requirements_file, result)
    return result
