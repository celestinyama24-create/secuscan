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


_EXCLUDED = {".git", ".venv", "venv", "node_modules", "__pycache__"}


def _inside_excluded_directory(path: Path) -> bool:
    return any(part.lower() in _EXCLUDED for part in path.parts)


def find_requirement_files(root: Path) -> List[Path]:
    """Trouve les fichiers requirements*.txt sans parcourir les environnements virtuels."""
    root = Path(root)
    if root.is_file():
        candidates = [root] if root.name.startswith("requirements") and root.suffix == ".txt" else []
    elif root.is_dir():
        candidates = sorted(root.rglob("requirements*.txt"))
    else:
        candidates = []
    return [path for path in candidates if not _inside_excluded_directory(path)]


def find_locked_project_dirs(root: Path) -> List[Path]:
    """Trouve les projets Poetry et PEP 751 pris en charge par pip-audit --locked.

    pip-audit --locked prend en charge les fichiers pylock.*.toml (PEP 751).
    Les fichiers poetry.lock, Pipfile.lock et uv.lock ne sont pas interprétés directement.
    """
    root = Path(root)
    if root.is_file() and not root.name.startswith("pylock."):
        return []
    search_root = root.parent if root.is_file() else root
    if not search_root.is_dir():
        return []

    projects = set()
    for pattern in ("pylock.toml", "pylock.*.toml"):
        for lockfile in search_root.rglob(pattern):
            if not _inside_excluded_directory(lockfile):
                projects.add(lockfile.parent)
    return sorted(projects)


def _validate_pip_audit_payload(payload: object, source: Path) -> dict:
    """Validate the JSON contract before treating an audit as complete."""
    message = f"Structure JSON inattendue de pip-audit pour {source}."
    if not isinstance(payload, dict) or not isinstance(payload.get("dependencies"), list):
        raise DependencyAuditError(message)

    for dependency in payload["dependencies"]:
        if (
            not isinstance(dependency, dict)
            or not isinstance(dependency.get("name"), str)
            or not dependency["name"].strip()
            or not isinstance(dependency.get("version"), str)
            or not dependency["version"].strip()
            or not isinstance(dependency.get("vulns"), list)
        ):
            raise DependencyAuditError(message)
        for vulnerability in dependency["vulns"]:
            if (
                not isinstance(vulnerability, dict)
                or not isinstance(vulnerability.get("id"), str)
                or not vulnerability["id"].strip()
                or (
                    "fix_versions" in vulnerability
                    and (
                        not isinstance(vulnerability["fix_versions"], list)
                        or any(not isinstance(version, str) for version in vulnerability["fix_versions"])
                    )
                )
                or (
                    vulnerability.get("description") is not None
                    and not isinstance(vulnerability.get("description"), str)
                )
            ):
                raise DependencyAuditError(message)
    return payload


def _run_pip_audit(command: list[str], source: Path, timeout: int) -> dict:
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
    except FileNotFoundError as exc:
        raise DependencyAuditError("pip-audit-unavailable") from exc
    except subprocess.TimeoutExpired as exc:
        raise DependencyAuditError(
            f"L'audit des dépendances a dépassé {timeout} secondes : {source}"
        ) from exc

    # L'absence du module peut aussi produire le code 1 : la détecter avant
    # d'interpréter ce code comme le signal normal de vulnérabilités trouvées.
    output = completed.stdout or ""
    detail = "\n".join(part for part in (completed.stderr, output) if part).strip()
    if "No module named" in detail and "pip_audit" in detail:
        raise DependencyAuditError("pip-audit-unavailable")

    # pip-audit renvoie 1 lorsqu'il trouve des vulnérabilités ; son JSON reste exploitable.
    if completed.returncode not in (0, 1):
        raise DependencyAuditError(
            f"pip-audit a échoué pour {source} : {detail or 'Erreur inconnue'}"
        )
    if not output.strip():
        raise DependencyAuditError(
            f"Réponse vide de pip-audit pour {source} : aucun résultat d'audit exploitable."
        )
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        raise DependencyAuditError(
            f"Réponse JSON invalide de pip-audit pour {source}."
        ) from exc
    return _validate_pip_audit_payload(payload, source)


def _add_vulnerabilities(payload: dict, source: Path, result: ScanResult) -> None:
    for dependency in payload["dependencies"]:
        package = dependency["name"]
        version = dependency["version"]
        for vulnerability in dependency["vulns"]:
            vuln_id = vulnerability["id"]
            fixes = vulnerability.get("fix_versions") or []
            fix_text = ", ".join(fixes) if fixes else "Aucune version corrigée indiquée"
            description = (vulnerability.get("description") or "").strip()
            message = f"{package} {version} présente une vulnérabilité connue ({vuln_id})."
            if description:
                message += f" {description}"
            result.add(
                str(source), 0, "DEP-001", SEV_HIGH, message,
                f"Mettre à jour {package} vers : {fix_text}. Vérifier la compatibilité avant déploiement.",
            )


def audit_requirements_file(path: Path, result: ScanResult, timeout: int = 120) -> None:
    """Audite un fichier requirements."""
    command = [
        sys.executable, "-m", "pip_audit",
        "--requirement", str(path), "--format", "json",
    ]
    _add_vulnerabilities(_run_pip_audit(command, path, timeout), path, result)


def audit_locked_project(project_dir: Path, result: ScanResult, timeout: int = 120) -> None:
    """Audite les fichiers de verrouillage reconnus dans un projet local."""
    command = [
        sys.executable, "-m", "pip_audit",
        "--locked", "--format", "json", str(project_dir),
    ]
    _add_vulnerabilities(_run_pip_audit(command, project_dir, timeout), project_dir, result)


def scan_dependencies(root: Path) -> ScanResult:
    """Audite les requirements et les lockfiles PEP 751 trouvés sous root."""
    result = ScanResult()
    for requirements_file in find_requirement_files(Path(root)):
        audit_requirements_file(requirements_file, result)
    for project_dir in find_locked_project_dirs(Path(root)):
        audit_locked_project(project_dir, result)
    return result
