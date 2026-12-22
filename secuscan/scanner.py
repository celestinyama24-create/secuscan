"""Moteur d'analyse statique basé sur l'AST Python.

Chaque règle inspecte l'arbre syntaxique d'un fichier .py et émet des
constats (Finding) avec sévérité, ligne et recommandation de correction.
Les templates HTML (Jinja2/Django) sont analysés par motifs simples.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

SEV_INFO = "info"
SEV_LOW = "faible"
SEV_MEDIUM = "moyenne"
SEV_HIGH = "haute"
SEV_CRITICAL = "critique"


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    message: str
    fix: str


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)

    def add(self, file: str, line: int, rule: str, severity: str, message: str, fix: str) -> None:
        self.findings.append(Finding(file, line, rule, severity, message, fix))

    @property
    def counts_by_severity(self) -> dict:
        counts: dict = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


# --- règles AST -------------------------------------------------------------

SQL_SINKS = {"execute", "executemany", "executescript", "raw", "extra"}
DANGEROUS_CALLS = {"eval": "Utilisation de eval()", "exec": "Utilisation de exec()"}
SECRET_NAMES = re.compile(
    r"(password|passwd|secret|api[_-]?key|apikey|token|private[_-]?key)", re.IGNORECASE
)


class _Visitor(ast.NodeVisitor):
    def __init__(self, filename: str, result: ScanResult) -> None:
        self.filename = filename
        self.result = result

    def _flag(self, node: ast.AST, rule: str, severity: str, message: str, fix: str) -> None:
        self.result.add(self.filename, getattr(node, "lineno", 0), rule, severity, message, fix)

    # --- requêtes SQL dynamiques -------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        func = node.func

        # nom de méthode (objet.methode(...)) ou de fonction simple
        method = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)

        if method in SQL_SINKS and node.args:
            arg = node.args[0]
            if isinstance(arg, ast.JoinedStr):
                self._flag(
                    node, "SQLI-001", SEV_CRITICAL,
                    "Requête SQL construite avec une f-string : injection SQL possible.",
                    "Utiliser des requêtes paramétrées : cursor.execute(\"... WHERE id = %s\", (valeur,)).",
                )
            elif isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
                self._flag(
                    node, "SQLI-002", SEV_CRITICAL,
                    "Requête SQL construite par concaténation/formatage : injection SQL possible.",
                    "Utiliser des requêtes paramétrées au lieu de concaténer la valeur.",
                )
            elif isinstance(arg, ast.Name):
                self._flag(
                    node, "SQLI-003", SEV_MEDIUM,
                    "Requête SQL alimentée par une variable : vérifier qu'elle est paramétrée ou validée.",
                    "Passer la valeur en paramètre de requête, jamais dans la chaîne SQL.",
                )

        if method == "system":
            self._flag(
                node, "CMD-001", SEV_CRITICAL,
                "os.system() exécute une commande shell : risque d'injection de commandes.",
                "Préférer subprocess.run([...], shell=False) avec une liste d'arguments.",
            )

        if method == "run" and isinstance(func, ast.Attribute):
            # subprocess.run(..., shell=True)
            for kw in node.keywords:
                if kw.arg == "shell" and getattr(kw.value, "value", None) is True:
                    self._flag(
                        node, "CMD-002", SEV_HIGH,
                        "subprocess avec shell=True : injection de commandes possible si une entrée utilisateur est impliquée.",
                        "Garder shell=False et passer les arguments sous forme de liste.",
                    )

        if method == "mark_safe":
            self._flag(
                node, "XSS-001", SEV_HIGH,
                "mark_safe() désactive l'échappement automatique : XSS possible si le contenu est dynamique.",
                "Échapper les données (django.utils.html.format_html) avant de les marquer comme sûres.",
            )

        if method == "render_template_string":
            self._flag(
                node, "XSS-002", SEV_HIGH,
                "render_template_string() avec un modèle dynamique : XSS possible.",
                "Utiliser render_template() avec un fichier de template statique.",
            )

        if method == "load" and isinstance(func, ast.Attribute):
            # yaml.load sans Loader sûr
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in ast.dump(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._flag(
                    node, "DESER-001", SEV_HIGH,
                    "yaml.load() sans Loader sûr : exécution de code possible via un YAML malveillant.",
                    "Utiliser yaml.safe_load().",
                )

        if method == "loads" and isinstance(func, ast.Attribute):
            base = func.value
            if isinstance(base, ast.Name) and base.id == "pickle":
                self._flag(
                    node, "DESER-002", SEV_HIGH,
                    "pickle.loads() sur des données non fiables : exécution de code possible.",
                    "Préférer JSON pour les données entrantes ; réserver pickle aux données de confiance.",
                )

        for kw in node.keywords:
            if kw.arg == "verify" and getattr(kw.value, "value", None) is False:
                self._flag(
                    node, "TLS-001", SEV_HIGH,
                    "verify=False désactive la vérification du certificat TLS : attaque de l'homme du milieu possible.",
                    "Garder verify=True ; configurer correctement les certificats si besoin.",
                )

            if kw.arg == "debug" and getattr(kw.value, "value", None) is True:
                self._flag(
                    node, "CFG-001", SEV_HIGH,
                    "Serveur lancé avec debug=True : le débogueur interactif expose l'exécution de code à distance.",
                    "Désactiver le mode debug en production (variable d'environnement).",
                )

        if method in DANGEROUS_CALLS:
            self._flag(
                node, "EVAL-001" if method == "eval" else "EVAL-002", SEV_HIGH,
                f"{DANGEROUS_CALLS[method]} sur une entrée non contrôlée : exécution de code arbitraire.",
                "Supprimer eval/exec ; utiliser ast.literal_eval() pour les données simples.",
            )

        self.generic_visit(node)

    # --- secrets codés en dur ------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        for target in node.targets:
            name = getattr(target, "id", None)
            if name and SECRET_NAMES.search(name) and isinstance(node.value, ast.Constant):
                if isinstance(node.value.value, str) and len(node.value.value) >= 4:
                    self._flag(
                        node, "SEC-001", SEV_CRITICAL,
                        f"Secret codé en dur dans la variable « {name} ».",
                        "Déplacer le secret dans une variable d'environnement (os.environ / python-dotenv).",
                    )
        self.generic_visit(node)


def scan_python_file(path: Path, result: ScanResult) -> None:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError as exc:
        result.add(str(path), exc.lineno or 0, "PARSE-001", SEV_INFO,
                   "Fichier non analysable (erreur de syntaxe).", "-")
        return
    _Visitor(str(path), result).visit(tree)


def scan_template_file(path: Path, result: ScanResult) -> None:
    """Motifs simples pour templates Jinja2 / Django (.html)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    for i, line in enumerate(text.splitlines(), start=1):
        if re.search(r"\{\{.*\|\s*safe\b", line):
            result.add(str(path), i, "XSS-010", SEV_MEDIUM,
                       "Filtre |safe dans un template : le contenu n'est pas échappé (XSS possible).",
                       "Retirer |safe sauf si le contenu est du HTML de confiance déjà validé.")


def scan_directory(root: Path) -> ScanResult:
    result = ScanResult()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        parts = {p.lower() for p in path.parts}
        if ".git" in parts or "node_modules" in parts or "venv" in parts:
            continue
        if path.suffix == ".py":
            scan_python_file(path, result)
        elif path.suffix == ".html":
            scan_template_file(path, result)
    return result
