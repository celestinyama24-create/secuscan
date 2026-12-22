"""Moteur d'analyse statique SecuScan basé sur l'AST Python."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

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
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


SQL_SINKS = {"execute", "executemany", "executescript", "raw", "extra"}
SECRET_NAMES = re.compile(
    r"(password|passwd|secret|api[_-]?key|apikey|token|private[_-]?key)", re.IGNORECASE
)


def _sql_expression_kind(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.JoinedStr):
        return "f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return "concaténation/formatage"
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self, filename: str, result: ScanResult) -> None:
        self.filename = filename
        self.result = result
        # Nom de variable -> type d'assemblage SQL dynamique constaté.
        self.dynamic_sql_names: dict[str, str] = {}

    def _flag(self, node: ast.AST, rule: str, severity: str, message: str, fix: str) -> None:
        self.result.add(self.filename, getattr(node, "lineno", 0), rule, severity, message, fix)

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        kind = _sql_expression_kind(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if kind:
                    self.dynamic_sql_names[target.id] = kind
                else:
                    # Ne pas conserver une ancienne affectation devenue obsolète.
                    self.dynamic_sql_names.pop(target.id, None)

            name = getattr(target, "id", None)
            if name and SECRET_NAMES.search(name) and isinstance(node.value, ast.Constant):
                value = node.value.value
                if isinstance(value, str) and len(value) >= 4:
                    self._flag(
                        node, "SEC-001", SEV_CRITICAL,
                        f"Secret codé en dur dans la variable « {name} ».",
                        "Déplacer le secret dans une variable d'environnement (os.environ / python-dotenv).",
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        func = node.func
        method = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)

        if method in SQL_SINKS and node.args:
            arg = node.args[0]
            kind = _sql_expression_kind(arg)
            if isinstance(arg, ast.Name):
                kind = self.dynamic_sql_names.get(arg.id)
            if kind == "f-string":
                self._flag(
                    node, "SQLI-001", SEV_CRITICAL,
                    "Requête SQL construite avec une f-string : injection SQL possible.",
                    'Utiliser une requête paramétrée : cursor.execute("... WHERE id = %s", (valeur,)).',
                )
            elif kind == "concaténation/formatage":
                self._flag(
                    node, "SQLI-002", SEV_CRITICAL,
                    "Requête SQL construite par concaténation/formatage : injection SQL possible.",
                    "Utiliser des paramètres de requête au lieu de concaténer la valeur.",
                )

        if method == "system":
            self._flag(
                node, "CMD-001", SEV_CRITICAL,
                "os.system() exécute une commande shell : risque d'injection de commandes.",
                "Préférer subprocess.run([...], shell=False) avec une liste d'arguments.",
            )

        if method == "run" and isinstance(func, ast.Attribute):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._flag(
                        node, "CMD-002", SEV_HIGH,
                        "subprocess avec shell=True : injection de commandes possible si une entrée utilisateur est impliquée.",
                        "Garder shell=False et passer les arguments sous forme de liste.",
                    )

        if method == "mark_safe":
            self._flag(
                node, "XSS-001", SEV_HIGH,
                "mark_safe() désactive l'échappement automatique : XSS possible si le contenu est dynamique.",
                "Échapper les données ; utiliser format_html() lorsque c'est adapté.",
            )

        if method == "render_template_string":
            self._flag(
                node, "XSS-002", SEV_HIGH,
                "render_template_string() avec un modèle dynamique : XSS possible.",
                "Utiliser render_template() avec un fichier de template statique.",
            )

        if method == "load" and isinstance(func, ast.Attribute):
            is_safe = any(
                kw.arg == "Loader" and "Safe" in ast.dump(kw.value)
                for kw in node.keywords
            )
            if not is_safe:
                self._flag(
                    node, "DESER-001", SEV_HIGH,
                    "yaml.load() sans Loader sûr : exécution de code possible via un YAML malveillant.",
                    "Utiliser yaml.safe_load().",
                )

        if method == "loads" and isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name) and func.value.id == "pickle":
                self._flag(
                    node, "DESER-002", SEV_HIGH,
                    "pickle.loads() sur des données non fiables : exécution de code possible.",
                    "Préférer JSON pour les données entrantes ; réserver pickle aux données de confiance.",
                )

        for kw in node.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self._flag(
                    node, "TLS-001", SEV_HIGH,
                    "verify=False désactive la vérification du certificat TLS.",
                    "Garder verify=True et configurer correctement les certificats si nécessaire.",
                )
            if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._flag(
                    node, "CFG-001", SEV_HIGH,
                    "debug=True peut exposer des informations sensibles et un débogueur dangereux.",
                    "Désactiver le mode debug en production.",
                )

        if method in {"eval", "exec"}:
            self._flag(
                node, "EVAL-001" if method == "eval" else "EVAL-002", SEV_HIGH,
                f"Utilisation de {method}() : exécution de code potentiellement arbitraire.",
                "Supprimer eval/exec ; utiliser ast.literal_eval() pour les données simples.",
            )

        self.generic_visit(node)


def scan_python_file(path: Path, result: ScanResult) -> None:
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(path))
    except (SyntaxError, UnicodeError) as exc:
        result.add(
            str(path), getattr(exc, "lineno", 0) or 0, "PARSE-001", SEV_INFO,
            "Fichier non analysable (erreur de syntaxe ou d'encodage).", "-",
        )
        return
    _Visitor(str(path), result).visit(tree)


def scan_template_file(path: Path, result: ScanResult) -> None:
    """Détecte quelques motifs XSS simples dans les templates HTML."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for line_number, line in enumerate(content.splitlines(), start=1):
        if re.search(r"\{\{.*\|\s*safe\b", line):
            result.add(
                str(path), line_number, "XSS-010", SEV_MEDIUM,
                "Filtre |safe dans un template : le contenu n'est pas échappé (XSS possible).",
                "Retirer |safe sauf si le contenu est du HTML de confiance déjà validé.",
            )


def scan_directory(root: Path) -> ScanResult:
    """Analyse un fichier unique ou récursivement un répertoire."""
    result = ScanResult()
    root = Path(root)
    if not root.exists():
        return result

    if root.is_file():
        paths = [root]
    else:
        paths = sorted(root.rglob("*"))

    for path in paths:
        if not path.is_file():
            continue
        parts = {part.lower() for part in path.parts}
        if parts.intersection({".git", "node_modules", "venv", ".venv", "__pycache__"}):
            continue
        if path.suffix.lower() == ".py":
            scan_python_file(path, result)
        elif path.suffix.lower() == ".html":
            scan_template_file(path, result)
    return result
