"""Interface en ligne de commande de SecuScan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import scan_directory

SEVERITY_ORDER = ["critique", "haute", "moyenne", "faible", "info"]
EXIT_CLEAN = 0
EXIT_FINDINGS = 1


def _print_text(result) -> None:
    if not result.findings:
        print("Aucun constat. Aucune faille connue détectée.")
        return
    for f in result.findings:
        print(f"[{f.severity.upper():8}] {f.file}:{f.line}  {f.rule}")
        print(f"           {f.message}")
        print(f"           Correctif : {f.fix}")
        print()
    counts = result.counts_by_severity
    summary = ", ".join(f"{counts.get(s, 0)} {s}" for s in SEVERITY_ORDER if counts.get(s))
    print(f"Total : {len(result.findings)} constat(s) — {summary}")


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secuscan",
        description="Analyseur statique de sécurité pour applications web Python (Django / Flask).",
    )
    parser.add_argument("path", help="Fichier ou répertoire à analyser")
    parser.add_argument("--json", action="store_true", help="Sortie JSON")
    parser.add_argument("--fail-on", default="haute", choices=SEVERITY_ORDER,
                        help="Sévérité minimale qui fait échouer le scan (défaut : haute)")
    parser.add_argument("--version", action="version", version=f"secuscan {__version__}")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        parser.error(f"Chemin introuvable : {root}")

    result = scan_directory(root if root.is_dir() else root.parent)

    if args.json:
        payload = {
            "tool": "secuscan",
            "version": __version__,
            "findings": [
                {
                    "file": f.file, "line": f.line, "rule": f.rule,
                    "severity": f.severity, "message": f.message, "fix": f.fix,
                }
                for f in result.findings
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        _print_text(result)

    threshold = SEVERITY_ORDER.index(args.fail_on)
    should_fail = any(
        f.severity in SEVERITY_ORDER[: threshold + 1] for f in result.findings
    )
    return EXIT_FINDINGS if should_fail else EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
