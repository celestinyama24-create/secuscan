"""Stockage local et consultation de l'historique des analyses SecuScan."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from uuid import uuid4


def default_history_dir() -> Path:
    """Répertoire privé de l'historique dans le profil de l'utilisateur."""
    return Path.home() / ".secuscan" / "history"


def save_report(report: Dict[str, Any], history_dir: Path) -> str:
    """Enregistre un rapport JSON et retourne son identifiant de consultation."""
    history_dir = Path(history_dir).expanduser()
    history_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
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


def list_history(history_dir: Path) -> List[Dict[str, Any]]:
    """Retourne les analyses valides, de la plus récente à la plus ancienne."""
    directory = Path(history_dir).expanduser()
    if not directory.exists():
        return []
    entries = []
    for path in directory.glob("*.json"):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            summary = report.get("summary", {})
            entries.append({
                "id": path.stem,
                "generated_at": report.get("generated_at", ""),
                "target": report.get("target", ""),
                "total_findings": summary.get("total_findings", 0),
                "risk_level": summary.get("risk_level", "inconnu"),
            })
        except (OSError, UnicodeError, json.JSONDecodeError, AttributeError):
            continue
    return sorted(entries, key=lambda item: item["generated_at"], reverse=True)


def load_history(scan_id: str, history_dir: Path) -> Dict[str, Any]:
    """Charge un rapport à partir de son identifiant, sans accepter de chemin."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", scan_id):
        raise ValueError("Identifiant d'analyse invalide.")
    source = Path(history_dir).expanduser() / f"{scan_id}.json"
    try:
        report = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Analyse introuvable : {scan_id}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Le rapport {scan_id} est endommagé.") from exc
    if not isinstance(report, dict) or report.get("tool") != "secuscan":
        raise ValueError(f"Le fichier {scan_id} n'est pas un rapport SecuScan valide.")
    return report
