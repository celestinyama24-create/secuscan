"""Stockage local et consultation de l'historique des analyses SecuScan."""
from __future__ import annotations

import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from uuid import uuid4


def default_history_dir() -> Path:
    """Répertoire privé de l'historique dans le profil de l'utilisateur."""
    return Path.home() / ".secuscan" / "history"


def _read_history_text(path: Path) -> str:
    """Read only a regular file, refusing symlinks and special filesystem nodes."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Un rapport d'historique ne peut pas être un lien symbolique.")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(str(path), flags)
    except OSError as exc:
        # O_NOFOLLOW closes the race between the initial symlink check and open.
        if path.is_symlink():
            raise ValueError(
                "Un rapport d'historique ne peut pas être un lien symbolique."
            ) from exc
        raise
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("Un rapport d'historique doit être un fichier ordinaire.")
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            descriptor = -1
            return stream.read()
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def save_report(report: Dict[str, Any], history_dir: Path) -> str:
    """Enregistre un rapport JSON et retourne son identifiant de consultation."""
    history_dir = Path(history_dir).expanduser()
    # Never write scan reports through a caller-controlled directory symlink.
    if history_dir.is_symlink():
        raise ValueError("Le répertoire d'historique ne peut pas être un lien symbolique.")
    if history_dir.exists() and not history_dir.is_dir():
        raise ValueError("Le chemin d'historique doit désigner un répertoire.")
    history_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        directory_mode = os.lstat(history_dir).st_mode
    except OSError:
        raise
    if not stat.S_ISDIR(directory_mode):
        raise ValueError("Le répertoire d'historique doit être un vrai répertoire.")
    if os.name == "posix" and history_dir == default_history_dir():
        # Les rapports peuvent contenir des chemins et des constats sensibles.
        os.chmod(history_dir, 0o700)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scan_id = f"{timestamp}-{uuid4().hex[:8]}"
    destination = history_dir / f"{scan_id}.json"
    temporary = history_dir / f".{scan_id}.tmp"
    try:
        payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        permissions = 0o600 if os.name == "posix" else 0o666
        descriptor = os.open(
            str(temporary),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            permissions,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
        temporary.replace(destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return scan_id


def _validate_report(report: Any, scan_id: str) -> Dict[str, Any]:
    """Reject foreign or structurally malformed history entries."""
    message = f"Le rapport {scan_id} n'est pas un rapport SecuScan valide."
    if not isinstance(report, dict) or report.get("tool") != "secuscan":
        raise ValueError(message)

    summary = report.get("summary")
    findings = report.get("findings")
    total_findings = summary.get("total_findings") if isinstance(summary, dict) else None
    risk_level = summary.get("risk_level") if isinstance(summary, dict) else None
    target = report.get("target", "")
    generated_at = report.get("generated_at", "")
    if (
        not isinstance(summary, dict)
        or not isinstance(findings, list)
        or any(not isinstance(finding, dict) for finding in findings)
        or isinstance(total_findings, bool)
        or not isinstance(total_findings, int)
        or total_findings < 0
        or not isinstance(risk_level, str)
        or not isinstance(target, str)
        or not isinstance(generated_at, str)
    ):
        raise ValueError(message)

    severity_order = ("critique", "haute", "moyenne", "faible", "info")
    severity_counts = summary.get("by_severity")
    if (
        not isinstance(severity_counts, dict)
        or total_findings != len(findings)
        or any(
            isinstance(count, bool) or not isinstance(count, int) or count < 0
            for count in severity_counts.values()
        )
        or sum(severity_counts.values()) != total_findings
    ):
        raise ValueError(message)

    actual_counts = {severity: 0 for severity in severity_order}
    for finding in findings:
        if (
            not isinstance(finding.get("file"), str)
            or isinstance(finding.get("line"), bool)
            or not isinstance(finding.get("line"), int)
            or finding["line"] < 1
            or not isinstance(finding.get("rule"), str)
            or not finding["rule"]
            or not isinstance(finding.get("severity"), str)
            or finding["severity"] not in actual_counts
            or not isinstance(finding.get("message"), str)
            or not isinstance(finding.get("fix"), str)
        ):
            raise ValueError(message)
        actual_counts[finding["severity"]] += 1

    if any(severity_counts.get(severity, 0) != count for severity, count in actual_counts.items()):
        raise ValueError(message)
    expected_risk = next(
        (severity for severity in severity_order if actual_counts[severity]),
        "aucun",
    )
    if risk_level != expected_risk:
        raise ValueError(message)
    return report


def list_history(history_dir: Path) -> List[Dict[str, Any]]:
    """Retourne les analyses valides, de la plus récente à la plus ancienne."""
    directory = Path(history_dir).expanduser()
    if not directory.exists():
        return []
    entries = []
    for path in directory.glob("*.json"):
        try:
            report = _validate_report(
                json.loads(_read_history_text(path)), path.stem
            )
            summary = report["summary"]
            entries.append({
                "id": path.stem,
                "generated_at": report.get("generated_at", ""),
                "target": report.get("target", ""),
                "total_findings": summary["total_findings"],
                "risk_level": summary["risk_level"],
            })
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            continue
    return sorted(entries, key=lambda item: item["generated_at"], reverse=True)


def load_history(scan_id: str, history_dir: Path) -> Dict[str, Any]:
    """Charge un rapport à partir de son identifiant, sans accepter de chemin."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", scan_id):
        raise ValueError("Identifiant d'analyse invalide.")
    source = Path(history_dir).expanduser() / f"{scan_id}.json"
    try:
        report = json.loads(_read_history_text(source))
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Analyse introuvable : {scan_id}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Le rapport {scan_id} est endommagé.") from exc
    return _validate_report(report, scan_id)
