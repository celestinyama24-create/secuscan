"""Interface en ligne de commande de SecuScan."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .dependency_audit import (
    DependencyAuditError,
    find_requirement_files,
    scan_dependencies,
)
from .scanner import scan_directory

SEVERITY_ORDER = ["critique", "haute", "moyenne", "faible", "info"]
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _print_text(result) -> None:
    if not result.findings:
        print("Aucun constat. Aucune faille connue détectée.")
        return
    for finding in result.findings:
        location = f"{finding.file}:{finding.line}" if finding.line else finding.file
        print(f"[{finding.severity.upper():8}] {location}  {finding.rule}")
        print(f"           {finding.message}")
        print(f"           Correctif : {finding.fix}")
        print()
    counts = result.counts_by_severity
    summary = ", ".join(
        f"{counts.get(severity, 0)} {severity}"
        for severity in SEVERITY_ORDER if counts.get(severity)
    )
    print(f"Total : {len(result.findings)} constat(s) — {summary}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secuscan",
        description="Analyseur statique de sécurité pour applications web Python (Django / Flask).",
    )
    parser.add_argument("path", help="Fichier ou répertoire à analyser")
    parser.add_argument("--json", action="store_true", help="Sortie JSON")
    parser.add_argument(
        "--dependencies", action="store_true",
        help="Auditer aussi les fichiers requirements*.txt avec pip-audit",
    )
    parser.add_argument(
        "--fail-on", default="haute", choices=SEVERITY_ORDER,
        help="Sévérité minimale qui fait échouer le scan (défaut : haute)",
    )
    parser.add_argument("--version", action="version", version=f"secuscan {__version__}")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        parser.error(f"Chemin introuvable : {root}")
    if not root.is_file() and not root.is_dir():
        parser.error(f"Chemin non pris en charge : {root}")

    result = scan_directory(root)

    if args.dependencies:
        requirement_files = find_requirement_files(root)
        if not requirement_files:
            print("Aucun fichier requirements*.txt trouvé ; audit des dépendances ignoré.", file=sys.stderr)
        else:
            try:
                dependency_result = scan_dependencies(root)
            except DependencyAuditError as exc:
                print(f"Erreur d'audit des dépendances : {exc}", file=sys.stderr)
                return EXIT_ERROR
            result.findings.extend(dependency_result.findings)

    if args.json:
        payload = {
            "tool": "secuscan",
            "version": __version__,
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
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        _print_text(result)

    threshold = SEVERITY_ORDER.index(args.fail_on)
    should_fail = any(
        finding.severity in SEVERITY_ORDER[:threshold + 1]
        for finding in result.findings
    )
    return EXIT_FINDINGS if should_fail else EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
