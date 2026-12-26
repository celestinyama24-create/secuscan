"""Moteur d'analyse statique SecuScan basé sur l'AST Python."""
from __future__ import annotations

import ast
from copy import deepcopy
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


SQL_SINKS = {
    "execute", "executemany", "executescript", "exec_driver_sql",
    "raw", "extra", "query_db", "execute_query", "run_query",
}
DATABASE_URL_CREDENTIALS = re.compile(
    r"(?i)(?:jdbc:)?(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss)"
    r"(?:\+[a-z0-9_.-]+)?://[^/@:\s]+:[^/@\s]+@"
)


def _has_database_url_credentials(value: str) -> bool:
    """Repère les identifiants intégrés à une URL de base de données connue."""
    return DATABASE_URL_CREDENTIALS.search(value) is not None


SECRET_NAMES = re.compile(
    r"^(password|passwd|admin_password|admin_secret|db_password|database_password|secret|secret_key|secret_cookie_key|cookie_secret|csrf_secret|oauth_secret|client_secret|jwt_secret|"
    r"api[_-]?key|apikey|access_key|aws_secret_access_key|secret_access_key|"
    r"access_token|auth_token|refresh_token|bearer_token|private[_-]?key|"
    r"signing_key|encryption_key|session_key)$",
    re.IGNORECASE,
)


def _sql_expression_kind(node: ast.AST) -> Optional[str]:
    """Classifie les constructions SQL dynamiques les plus courantes."""
    if isinstance(node, ast.JoinedStr):
        return "f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return "concaténation/formatage"
    # str.format()/format_map() produisent aussi une chaîne SQL dynamique.
    # Exiger au moins une valeur évite de signaler un formatage sans donnée.
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"format", "format_map"}
        and (node.args or node.keywords)
    ):
        return "concaténation/formatage"
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self, filename: str, result: ScanResult, external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None = None) -> None:
        self.external_function_taint_summaries = external_function_taint_summaries or {}
        self.filename = filename
        self.result = result
        self.dynamic_sql_names: dict[str, str] = {}
        self.dynamic_sql_container_items: dict[str, dict[str | int, str]] = {}
        self.known_sql_container_keys: dict[str, set[str | int]] = {}
        self.module_aliases: dict[str, str] = {}
        self.imported_names: dict[str, str] = {}
        self.static_template_names: set[str] = set()
        self.unsafe_template_names: set[str] = set()
        # Variables dont la valeur dépend d'une entrée de requête.
        self.untrusted_path_names: set[str] = set()
        self.pathlib_path_names: set[str] = set()
        self.upload_file_names: set[str] = set()
        self.tar_archive_names: set[str] = set()
        self.uploaded_files_collection_names: set[str] = set()
        self.unsafe_upload_filename_names: set[str] = set()
        # Résumés prudents des sinks atteignables par les paramètres des fonctions locales.
        self.function_taint_summaries: dict[str, list[dict[str, object]]] = {}
        self.function_return_summaries: dict[str, list[dict[str, object]]] = {}
        # Attributs d'instance dont la valeur dépend d'une entrée non fiable.
        self.untrusted_self_attrs: set[str] = set()
        self.dynamic_sql_self_attrs: dict[str, str] = {}
        # Résumés par classe et état par instance (les alias partagent une identité canonique).
        self.class_methods: dict[str, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        self.class_bases: dict[str, list[str]] = {}
        self.class_mro: dict[str, list[str]] = {}
        self.class_aliases: dict[str, str] = {}
        self._active_class: str | None = None
        self.class_direct_path_attrs: dict[str, set[str]] = {}
        self.class_path_attr_params: dict[str, dict[str, set[int]]] = {}
        self.class_direct_sql_attrs: dict[str, dict[str, str]] = {}
        self.class_sql_attr_params: dict[str, dict[str, dict[int, str]]] = {}
        self.instance_classes: dict[str, str] = {}
        self.instance_aliases: dict[str, str] = {}
        self.instance_path_attrs: dict[str, set[str]] = {}
        self.instance_sql_attrs: dict[str, dict[str, str]] = {}
        # Clients HTTP conservés dans des variables locales (Session/Client/PoolManager).
        self.http_client_types: dict[str, str] = {}
        self.http_client_attrs: dict[str, str] = {}
        self.class_http_client_attrs: dict[str, dict[str, str]] = {}
        self._security_sensitive_assignment = False

    def visit_Module(self, node: ast.Module) -> None:  # noqa: N802
        """Prépare les imports et les résumés locaux avant l'analyse du module."""
        # Les imports de premier niveau doivent être connus même si une fonction
        # est déclarée avant eux dans le fichier.
        for statement in node.body:
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                self.visit(statement)
        functions = [
            statement for statement in node.body
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        # Résout progressivement les chaînes de fonctions locales, même lorsque
        # l'appelant est déclaré avant la fonction qu'il délègue.
        for _ in range(len(functions) + 1):
            previous_parameter_summaries = deepcopy(self.function_taint_summaries)
            previous_return_summaries = deepcopy(self.function_return_summaries)
            for function in functions:
                self._summarize_function_parameters(function)
                self._summarize_function_returns(function)
            # Les dictionnaires de résumés servent aussi de cache : dès qu'un
            # passage ne les modifie plus, les dépendances locales ont convergé.
            if (
                self.function_taint_summaries == previous_parameter_summaries
                and self.function_return_summaries == previous_return_summaries
            ):
                break
        self.generic_visit(node)

    def _summarize_function_parameters(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Repère les paramètres qui atteignent directement un sink de sécurité."""
        arguments = (
            list(node.args.posonlyargs) + list(node.args.args)
            + list(node.args.kwonlyargs)
        )
        summaries: list[dict[str, object]] = []
        for index, argument in enumerate(arguments):
            path_probe = _Visitor(self.filename, ScanResult())
            path_probe.module_aliases = self.module_aliases.copy()
            path_probe.imported_names = self.imported_names.copy()
            path_probe.function_taint_summaries = self.function_taint_summaries.copy()
            path_probe.function_return_summaries = self.function_return_summaries.copy()
            path_probe.untrusted_path_names.add(argument.arg)
            for statement in node.body:
                path_probe.visit(statement)
            path_findings = [
                finding for finding in path_probe.result.findings
                if finding.rule in {"SSRF-001", "PATH-001", "REDIR-001"}
            ]

            sql_probe = _Visitor(self.filename, ScanResult())
            sql_probe.module_aliases = self.module_aliases.copy()
            sql_probe.imported_names = self.imported_names.copy()
            sql_probe.function_taint_summaries = self.function_taint_summaries.copy()
            sql_probe.function_return_summaries = self.function_return_summaries.copy()
            sql_probe.dynamic_sql_names[argument.arg] = "concaténation/formatage"
            for statement in node.body:
                sql_probe.visit(statement)
            sql_findings = [
                finding for finding in sql_probe.result.findings
                if finding.rule in {"SQLI-001", "SQLI-002"}
            ]
            if path_findings or sql_findings:
                summaries.append({
                    "index": index,
                    "name": argument.arg,
                    "path_findings": path_findings,
                    "sql_findings": sql_findings,
                })
        if summaries:
            self.function_taint_summaries[node.name] = summaries

    def _function_return_expressions(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.AST]:
        """Collecte les retours sans entrer dans les fonctions imbriquées."""
        expressions: list[ast.AST] = []

        class ReturnCollector(ast.NodeVisitor):
            def visit_FunctionDef(self, child: ast.FunctionDef) -> None:
                return
            def visit_AsyncFunctionDef(self, child: ast.AsyncFunctionDef) -> None:
                return
            def visit_Lambda(self, child: ast.Lambda) -> None:
                return
            def visit_Return(self, child: ast.Return) -> None:
                if child.value is not None:
                    expressions.append(child.value)

        collector = ReturnCollector()
        for statement in node.body:
            collector.visit(statement)
        return expressions

    def _summarize_function_returns(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Résume les retours dépendant d'une entrée web ou d'un SQL dynamique."""
        expressions = self._function_return_expressions(node)
        if not expressions:
            self.function_return_summaries.pop(node.name, None)
            return
        summaries: list[dict[str, object]] = []
        arguments = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        for index, argument in enumerate(arguments):
            path_probe = _Visitor(self.filename, ScanResult())
            path_probe.module_aliases = self.module_aliases.copy()
            path_probe.imported_names = self.imported_names.copy()
            path_probe.function_return_summaries = self.function_return_summaries.copy()
            path_probe.untrusted_path_names.add(argument.arg)
            sql_probe = _Visitor(self.filename, ScanResult())
            sql_probe.module_aliases = self.module_aliases.copy()
            sql_probe.imported_names = self.imported_names.copy()
            sql_probe.function_return_summaries = self.function_return_summaries.copy()
            sql_probe.dynamic_sql_names[argument.arg] = "concaténation/formatage"
            for statement in node.body:
                if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    path_probe.visit(statement)
                    sql_probe.visit(statement)
            path_tainted = any(path_probe._contains_request_path(expr) for expr in expressions)
            sql_tainted = any(sql_probe._contains_dynamic_sql(expr) for expr in expressions)
            container_items: dict[str | int, str] = {}
            container_passthrough = any(
                isinstance(expression, ast.Name) and expression.id == argument.arg
                for expression in expressions
            )
            for expression in expressions:
                if isinstance(expression, ast.Dict):
                    for key, value in zip(expression.keys, expression.values):
                        if (
                            isinstance(key, ast.Constant)
                            and isinstance(key.value, (str, int))
                            and any(isinstance(item, ast.Name) and item.id == argument.arg for item in ast.walk(value))
                        ):
                            kind = sql_probe._dynamic_sql_kind(value)
                            if kind:
                                container_items[key.value] = kind
                elif isinstance(expression, (ast.List, ast.Tuple)):
                    for item_index, value in enumerate(expression.elts):
                        if any(isinstance(item, ast.Name) and item.id == argument.arg for item in ast.walk(value)):
                            kind = sql_probe._dynamic_sql_kind(value)
                            if kind:
                                container_items[item_index] = kind
                elif isinstance(expression, ast.Name):
                    for statement in node.body:
                        for candidate in ast.walk(statement):
                            target = None
                            value = None
                            if isinstance(candidate, ast.Assign):
                                value = candidate.value
                                target = next((item for item in candidate.targets if isinstance(item, ast.Subscript)), None)
                            elif isinstance(candidate, (ast.AnnAssign, ast.AugAssign)):
                                value = candidate.value
                                target = candidate.target if isinstance(candidate.target, ast.Subscript) else None
                            depends_on_parameter = value is not None and any(
                                isinstance(item, ast.Name) and item.id == argument.arg
                                for item in ast.walk(value)
                            )
                            if (
                                isinstance(target, ast.Name)
                                and target.id == expression.id
                                and depends_on_parameter
                            ):
                                container_items.update(sql_probe.dynamic_sql_container_items.get(expression.id, {}))
                            elif (
                                isinstance(target, ast.Subscript)
                                and isinstance(target.value, ast.Name)
                                and target.value.id == expression.id
                                and isinstance(target.slice, ast.Constant)
                                and isinstance(target.slice.value, (str, int))
                                and depends_on_parameter
                            ):
                                kind = sql_probe.dynamic_sql_container_items.get(expression.id, {}).get(target.slice.value)
                                if kind:
                                    container_items[target.slice.value] = kind
                    container_items.update(sql_probe.dynamic_sql_container_items.get(expression.id, {}))
                elif isinstance(expression, ast.Call):
                    if any(isinstance(item, ast.Name) and item.id == argument.arg for item in ast.walk(expression)):
                        container_items.update(sql_probe._container_sql_items(expression))
            sql_constructed = bool(container_items) or any(
                _sql_expression_kind(expr) is not None
                or any(
                    isinstance(item, ast.Call)
                    and isinstance(item.func, ast.Name)
                    and any(summary.get("sql_constructed") for summary in self.function_return_summaries.get(item.func.id, []))
                    for item in ast.walk(expr)
                )
                for expr in expressions
            )
            if path_tainted or sql_tainted or container_items or container_passthrough:
                sql_kind = "f-string" if (
                    any(isinstance(item, ast.JoinedStr) or (isinstance(item, ast.Name) and sql_probe.dynamic_sql_names.get(item.id) == "f-string") for expr in expressions for item in ast.walk(expr))
                    or any(
                        isinstance(item, ast.Call) and isinstance(item.func, ast.Name)
                        and any(summary.get("sql_kind") == "f-string" for summary in self.function_return_summaries.get(item.func.id, []))
                        for expr in expressions for item in ast.walk(expr)
                    )
                ) else "concaténation/formatage"
                summaries.append({"index": index, "name": argument.arg, "path_tainted": path_tainted, "sql_tainted": sql_tainted, "sql_constructed": sql_constructed, "sql_kind": sql_kind, "container_items": container_items, "container_passthrough": container_passthrough})
        direct = _Visitor(self.filename, ScanResult())
        direct.module_aliases = self.module_aliases.copy()
        direct.imported_names = self.imported_names.copy()
        direct.function_return_summaries = self.function_return_summaries.copy()
        for statement in node.body:
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                direct.visit(statement)
        direct_path = any(direct._contains_request_path(expr) for expr in expressions)
        direct_sql = any(direct._contains_dynamic_sql(expr) for expr in expressions)
        direct_container_items: dict[str | int, str] = {}
        # For parameterized helpers, container taint must be attributed to the
        # parameter that produced it; a parameter-free summary would taint even
        # calls made with literal arguments.
        if not arguments:
            for expression in expressions:
                direct_container_items.update(direct._container_sql_items(expression))
        direct_sql_constructed = bool(direct_container_items) or any(
            _sql_expression_kind(expr) is not None
            or any(isinstance(item, ast.Name) and item.id in direct.dynamic_sql_names for item in ast.walk(expr))
            for expr in expressions
        )
        if direct_path or direct_sql or direct_container_items:
            direct_sql_kind = "f-string" if any(
                isinstance(item, ast.JoinedStr) or (isinstance(item, ast.Name) and direct.dynamic_sql_names.get(item.id) == "f-string")
                for expr in expressions for item in ast.walk(expr)
            ) else "concaténation/formatage"
            summaries.append({"index": None, "name": None, "path_tainted": direct_path, "sql_tainted": direct_sql, "sql_constructed": direct_sql_constructed, "sql_kind": direct_sql_kind, "container_items": direct_container_items})
        if summaries:
            self.function_return_summaries[node.name] = summaries
        else:
            self.function_return_summaries.pop(node.name, None)

    def visit_With(self, node: ast.With) -> None:  # noqa: N802
        """Track TarFile context managers so extract/extractall calls are recognized."""
        tracked = []
        for item in node.items:
            if not isinstance(item.context_expr, ast.Call) or item.optional_vars is None:
                continue
            module, method = self._call_target(item.context_expr.func)
            if module == "tarfile" and method == "open" and isinstance(item.optional_vars, ast.Name):
                name = item.optional_vars.id
                self.tar_archive_names.add(name)
                tracked.append(name)
        for item in node.items:
            self.visit(item.context_expr)
        for statement in node.body:
            self.visit(statement)
        for name in tracked:
            self.tar_archive_names.discard(name)

    def visit_Import(self, node: ast.Import) -> None:  # noqa: N802
        for alias in node.names:
            self.module_aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:  # noqa: N802
        module = node.module or ""
        for alias in node.names:
            self.imported_names[alias.asname or alias.name] = f"{module}.{alias.name}".strip(".")
        self.generic_visit(node)

    def _call_target(self, func: ast.AST) -> tuple[str | None, str | None]:
        if isinstance(func, ast.Name):
            imported = self.imported_names.get(func.id)
            if imported:
                module, _, member = imported.rpartition(".")
                return module, member
            return None, func.id
        if isinstance(func, ast.Attribute):
            dotted = ast.unparse(func.value)
            parts = dotted.split(".")
            root = parts[0]
            if root in self.imported_names:
                module = self.imported_names[root]
                if len(parts) > 1:
                    module += "." + ".".join(parts[1:])
                return module, func.attr
            mapped_root = self.module_aliases.get(root, root)
            module = mapped_root if mapped_root == dotted else mapped_root + (
                "." + ".".join(parts[1:]) if len(parts) > 1 else ""
            )
            return module, func.attr
        return None, None

    def _http_client_type(self, expression: ast.AST) -> str | None:
        """Retourne le type d'un client HTTP créé via une API reconnue."""
        if not isinstance(expression, ast.Call):
            return None
        module, method = self._call_target(expression.func)
        supported = {
            ("requests", "Session"),
            ("httpx", "Client"), ("httpx", "AsyncClient"),
            ("aiohttp", "ClientSession"),
            ("urllib3", "PoolManager"),
        }
        if (module, method) in supported:
            return f"{module}.{method}"
        return None

    def _flag(self, node: ast.AST, rule: str, severity: str, message: str, fix: str) -> None:
        self.result.add(self.filename, getattr(node, "lineno", 0), rule, severity, message, fix)

    def _check_secret_assignment(self, target: ast.AST, value: ast.AST, node: ast.AST) -> None:
        name = target.id if isinstance(target, ast.Name) else (
            target.attr if isinstance(target, ast.Attribute) else (
                target.slice.value if isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and isinstance(target.slice.value, str) else None
            )
        )
        if name and SECRET_NAMES.fullmatch(name) and isinstance(value, ast.Constant):
            secret_value = value.value
            if isinstance(secret_value, str) and len(secret_value) >= 4 and not re.match(r"https?://", secret_value):
                self._flag(
                    node, "SEC-001", SEV_CRITICAL,
                    f"Secret codé en dur dans « {name} ».",
                    "Déplacer le secret dans une variable d'environnement (os.environ / python-dotenv).",
                )

    def _check_django_security_setting(
        self, target: ast.AST, value: ast.AST, node: ast.AST
    ) -> None:
        """Flag explicitly unsafe Django deployment settings."""
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Constant) and isinstance(target.value, str):
            name = target.value
        elif (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
        ):
            name = target.slice.value
        if name in {
            "SECURE_SSL_REDIRECT",
            "SECURE_CONTENT_TYPE_NOSNIFF",
        } and isinstance(value, ast.Constant) and value.value is False:
            self._flag(
                node, "CFG-002", SEV_MEDIUM,
                f"Le paramètre Django {name} est explicitement désactivé.",
                "Activer ce paramètre en production afin de renforcer le transport HTTPS et les en-têtes de sécurité.",
            )
        elif name == "SECURE_HSTS_SECONDS":
            hsts_value = None
            if isinstance(value, ast.Constant):
                hsts_value = value.value
            elif (
                isinstance(value, ast.UnaryOp)
                and isinstance(value.op, ast.USub)
                and isinstance(value.operand, ast.Constant)
                and isinstance(value.operand.value, int)
                and not isinstance(value.operand.value, bool)
            ):
                hsts_value = -value.operand.value
            if (
                isinstance(hsts_value, int)
                and not isinstance(hsts_value, bool)
                and hsts_value <= 0
            ):
                self._flag(
                    node, "CFG-002", SEV_MEDIUM,
                    "SECURE_HSTS_SECONDS est nul ou négatif : le navigateur ne reçoit pas de politique HSTS effective.",
                    "Configurer une durée HSTS positive après avoir confirmé que tout le site fonctionne en HTTPS.",
                )
        elif name == "ALLOWED_HOSTS" and isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            if any(
                isinstance(item, ast.Constant) and item.value == "*"
                for item in value.elts
            ):
                self._flag(
                    node, "CFG-002", SEV_MEDIUM,
                    "ALLOWED_HOSTS autorise tous les hôtes avec le joker « * ».",
                    "Définir explicitement les noms d'hôte attendus dans ALLOWED_HOSTS.",
                )
        elif (
            name == "SECURE_REFERRER_POLICY"
            and isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value.strip().lower() == "unsafe-url"
        ):
            self._flag(
                node, "CFG-003", SEV_MEDIUM,
                "SECURE_REFERRER_POLICY utilise « unsafe-url » et peut transmettre l'URL complète à des sites tiers.",
                "Préférer une politique limitant les informations du référent, par exemple strict-origin-when-cross-origin ou no-referrer.",
            )
        elif (
            name == "SECURE_CROSS_ORIGIN_OPENER_POLICY"
            and isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value.strip().lower() == "unsafe-none"
        ):
            self._flag(
                node, "CFG-003", SEV_MEDIUM,
                "SECURE_CROSS_ORIGIN_OPENER_POLICY utilise « unsafe-none » et désactive l'isolation des contextes de navigation.",
                "Conserver same-origin lorsque l'application le permet, ou choisir une politique COOP adaptée après vérification des flux inter-fenêtres.",
            )

    def _check_django_cookie_setting(
        self, target: ast.AST, value: ast.AST, node: ast.AST
    ) -> None:
        """Detect Django session/CSRF cookies explicitly sent without Secure."""
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Constant) and isinstance(target.value, str):
            name = target.value
        elif (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
        ):
            name = target.slice.value
        if (
            name == "SESSION_COOKIE_HTTPONLY"
            and isinstance(value, ast.Constant)
            and value.value is False
        ):
            self._flag(
                node, "COOKIE-004", SEV_MEDIUM,
                "Le cookie de session Django est explicitement configuré sans l'attribut HttpOnly.",
                "Activer SESSION_COOKIE_HTTPONLY en production pour empêcher l'accès direct au cookie de session depuis JavaScript.",
            )
        if (
            name in {"SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE"}
            and isinstance(value, ast.Constant)
            and value.value is False
        ):
            cookie_type = "session" if name == "SESSION_COOKIE_SECURE" else "CSRF"
            self._flag(
                node, "COOKIE-003", SEV_MEDIUM,
                f"Le cookie Django {cookie_type} est explicitement configuré sans l'attribut Secure.",
                "Activer " + name + " en production et servir l'application exclusivement en HTTPS.",
            )

    def _check_debug_assignment(self, target: ast.AST, value: ast.AST, node: ast.AST) -> None:
        """Repère les paramètres DEBUG explicitement activés dans le code."""
        if not isinstance(value, ast.Constant) or value.value is not True:
            return
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Constant) and isinstance(target.value, str):
            name = target.value
        elif (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)
        ):
            name = target.slice.value
        if name == "DEBUG":
            self._flag(
                node, "CFG-001", SEV_MEDIUM,
                "Le paramètre DEBUG est explicitement activé ; cela peut exposer des informations sensibles si cette configuration est utilisée en production.",
                "Désactiver DEBUG dans les paramètres de production et vérifier que la configuration de déploiement remplace bien les valeurs de développement.",
            )

    def _check_secret_mapping_entry(self, key: ast.AST, value: ast.AST, node: ast.AST) -> None:
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            return
        name = key.value
        if not SECRET_NAMES.fullmatch(name) or not isinstance(value, ast.Constant):
            return
        secret_value = value.value
        if isinstance(secret_value, str) and len(secret_value) >= 4 and not re.match(r"https?://", secret_value):
            self._flag(
                node, "SEC-001", SEV_CRITICAL,
                f"Secret codé en dur dans la clé de dictionnaire « {name} ».",
                "Déplacer le secret dans une variable d'environnement (os.environ / python-dotenv).",
            )

    def visit_Constant(self, node: ast.Constant) -> None:  # noqa: N802
        if isinstance(node.value, str) and _has_database_url_credentials(node.value):
            self._flag(
                node, "SEC-002", SEV_CRITICAL,
                "Identifiants intégrés en clair dans une URL de base de données.",
                "Retirer les identifiants de l'URL codée en dur et les charger depuis une variable d'environnement ou un gestionnaire de secrets.",
            )
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:  # noqa: N802
        for key, value in zip(node.keys, node.values):
            if key is not None:
                self._check_secret_mapping_entry(key, value, node)
                self._check_debug_assignment(key, value, node)
                self._check_django_security_setting(key, value, node)
                self._check_django_cookie_setting(key, value, node)
        self.generic_visit(node)

    @staticmethod
    def _security_sensitive_target(target: ast.AST) -> bool:
        name = target.id if isinstance(target, ast.Name) else (
            target.attr if isinstance(target, ast.Attribute) else ""
        )
        return bool(re.search(
            r"(?:secret|token|password|passwd|session|csrf|api[_-]?key|private[_-]?key|signing[_-]?key|nonce)",
            name,
            re.IGNORECASE,
        ))

    def visit_Assign(self, node: ast.Assign) -> None:  # noqa: N802
        value_container_items = self._container_sql_items(node.value)
        kind = None if isinstance(node.value, (ast.Dict, ast.List, ast.Tuple)) or value_container_items else self._dynamic_sql_kind(node.value)
        is_untrusted_path = self._contains_request_path(node.value)
        is_tainted_pathlib_path = is_untrusted_path and self._is_pathlib_constructor(node.value)
        is_upload_file = self._contains_uploaded_file(node.value)
        is_uploaded_files_collection = self._is_uploaded_files_collection(node.value)
        is_unsafe_upload_filename = self._contains_unsafe_upload_filename(node.value)
        for target in node.targets:
            if isinstance(target, ast.Subscript):
                container = target.value
                key = self._constant_container_key(target)
                if isinstance(container, ast.Name) and key is not None:
                    items = self.dynamic_sql_container_items.setdefault(container.id, {})
                    if kind:
                        items[key] = kind
                    else:
                        items.pop(key, None)
                    self.known_sql_container_keys.setdefault(container.id, set()).add(key)
            if isinstance(target, ast.Name):
                if isinstance(node.value, ast.Name) and (
                    node.value.id in self.class_methods or node.value.id in self.class_aliases
                ):
                    self.class_aliases[target.id] = self.class_aliases.get(node.value.id, node.value.id)
                else:
                    self.class_aliases.pop(target.id, None)
                if isinstance(node.value, ast.Name) and node.value.id in self.instance_classes:
                    canonical = self._canonical_instance(node.value.id)
                    self.instance_aliases[target.id] = canonical
                    self.instance_classes[target.id] = self.instance_classes[canonical]
                    self.instance_path_attrs[target.id] = self.instance_path_attrs.get(canonical, set()).copy()
                    self.instance_sql_attrs[target.id] = self.instance_sql_attrs.get(canonical, {}).copy()
                elif isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name) and node.value.func.id in self.class_methods:
                    class_name = node.value.func.id
                    path_attrs, sql_attrs = self._constructor_taint(node.value, class_name)
                    self.instance_classes[target.id] = class_name
                    self.instance_aliases.pop(target.id, None)
                    self.instance_path_attrs[target.id] = path_attrs
                    self.instance_sql_attrs[target.id] = sql_attrs
                else:
                    self.instance_classes.pop(target.id, None)
                    self.instance_aliases.pop(target.id, None)
                    self.instance_path_attrs.pop(target.id, None)
                    self.instance_sql_attrs.pop(target.id, None)
                client_type = self._http_client_type(node.value)
                if client_type:
                    self.http_client_types[target.id] = client_type
                elif isinstance(node.value, ast.Name) and node.value.id in self.http_client_types:
                    self.http_client_types[target.id] = self.http_client_types[node.value.id]
                elif isinstance(node.value, ast.Attribute) and ast.unparse(node.value) in self.http_client_attrs:
                    self.http_client_types[target.id] = self.http_client_attrs[ast.unparse(node.value)]
                else:
                    self.http_client_types.pop(target.id, None)
                if kind:
                    self.dynamic_sql_names[target.id] = kind
                else:
                    self.dynamic_sql_names.pop(target.id, None)
                if isinstance(node.value, ast.Dict):
                    self.known_sql_container_keys[target.id] = {
                        key.value for key in node.value.keys
                        if isinstance(key, ast.Constant) and isinstance(key.value, (str, int))
                    }
                elif isinstance(node.value, ast.Name):
                    self.known_sql_container_keys[target.id] = self.known_sql_container_keys.get(node.value.id, set()).copy()
                elif isinstance(node.value, (ast.List, ast.Tuple)):
                    self.known_sql_container_keys[target.id] = set(range(len(node.value.elts)))
                else:
                    self.known_sql_container_keys.pop(target.id, None)
                container_items = value_container_items
                if container_items:
                    self.dynamic_sql_container_items[target.id] = container_items
                else:
                    self.dynamic_sql_container_items.pop(target.id, None)
                if is_untrusted_path:
                    self.untrusted_path_names.add(target.id)
                else:
                    self.untrusted_path_names.discard(target.id)
                if is_tainted_pathlib_path:
                    self.pathlib_path_names.add(target.id)
                else:
                    self.pathlib_path_names.discard(target.id)
                if is_upload_file:
                    self.upload_file_names.add(target.id)
                else:
                    self.upload_file_names.discard(target.id)
                if is_uploaded_files_collection:
                    self.uploaded_files_collection_names.add(target.id)
                else:
                    self.uploaded_files_collection_names.discard(target.id)
                if is_unsafe_upload_filename:
                    self.unsafe_upload_filename_names.add(target.id)
                else:
                    self.unsafe_upload_filename_names.discard(target.id)
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.static_template_names.add(target.id)
                    if re.search(r"\|\s*safe\b", node.value.value):
                        self.unsafe_template_names.add(target.id)
                    else:
                        self.unsafe_template_names.discard(target.id)
                else:
                    self.static_template_names.discard(target.id)
                    self.unsafe_template_names.discard(target.id)
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id in {"self", "cls"}:
                if is_untrusted_path:
                    self.untrusted_self_attrs.add(target.attr)
                else:
                    self.untrusted_self_attrs.discard(target.attr)
                if kind:
                    self.dynamic_sql_self_attrs[target.attr] = kind
                else:
                    self.dynamic_sql_self_attrs.pop(target.attr, None)
                client_type = self._http_client_type(node.value)
                if not client_type and isinstance(node.value, ast.Attribute):
                    client_type = self.http_client_attrs.get(ast.unparse(node.value))
                attribute_key = ast.unparse(target)
                if client_type:
                    self.http_client_attrs[attribute_key] = client_type
                else:
                    self.http_client_attrs.pop(attribute_key, None)
            elif (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id not in {"self", "cls"}
            ):
                # Transfère la contamination entre objets connus du même fichier,
                # par exemple destination.url = source.url.
                receiver_name = target.value.id
                canonical = self._canonical_instance(receiver_name)
                if canonical in self.instance_classes:
                    path_attrs = self.instance_path_attrs.setdefault(canonical, set())
                    sql_attrs = self.instance_sql_attrs.setdefault(canonical, {})
                    if is_untrusted_path:
                        path_attrs.add(target.attr)
                    else:
                        path_attrs.discard(target.attr)
                    if kind:
                        sql_attrs[target.attr] = kind
                    else:
                        sql_attrs.pop(target.attr, None)
            self._check_secret_assignment(target, node.value, node)
            self._check_debug_assignment(target, node.value, node)
            self._check_django_security_setting(target, node.value, node)
            self._check_django_cookie_setting(target, node.value, node)
        previous_sensitive = self._security_sensitive_assignment
        self._security_sensitive_assignment = any(
            self._security_sensitive_target(target) for target in node.targets
        )
        self.generic_visit(node)
        self._security_sensitive_assignment = previous_sensitive

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:  # noqa: N802
        previous_sensitive = self._security_sensitive_assignment
        self._security_sensitive_assignment = self._security_sensitive_target(node.target)
        # Couvre les déclarations annotées pour les mêmes flux que les affectations simples.
        if node.value is not None:
            self._check_django_security_setting(node.target, node.value, node)
            self._check_django_cookie_setting(node.target, node.value, node)
            if isinstance(node.target, ast.Name):
                name = node.target.id
                container_items = self._container_sql_items(node.value)
                kind = None if isinstance(node.value, (ast.Dict, ast.List, ast.Tuple)) or container_items else self._dynamic_sql_kind(node.value)
                if kind:
                    self.dynamic_sql_names[name] = kind
                else:
                    self.dynamic_sql_names.pop(name, None)
                if container_items:
                    self.dynamic_sql_container_items[name] = container_items
                else:
                    self.dynamic_sql_container_items.pop(name, None)
                if isinstance(node.value, ast.Dict):
                    self.known_sql_container_keys[name] = {
                        key.value for key in node.value.keys
                        if isinstance(key, ast.Constant) and isinstance(key.value, (str, int))
                    }
                elif isinstance(node.value, ast.Name):
                    self.known_sql_container_keys[name] = self.known_sql_container_keys.get(node.value.id, set()).copy()
                elif isinstance(node.value, (ast.List, ast.Tuple)):
                    self.known_sql_container_keys[name] = set(range(len(node.value.elts)))
                else:
                    self.known_sql_container_keys.pop(name, None)
                if self._contains_request_path(node.value):
                    self.untrusted_path_names.add(name)
                else:
                    self.untrusted_path_names.discard(name)
                if self._contains_request_path(node.value) and self._is_pathlib_constructor(node.value):
                    self.pathlib_path_names.add(name)
                else:
                    self.pathlib_path_names.discard(name)
                if self._contains_uploaded_file(node.value):
                    self.upload_file_names.add(name)
                else:
                    self.upload_file_names.discard(name)
                if self._is_uploaded_files_collection(node.value):
                    self.uploaded_files_collection_names.add(name)
                else:
                    self.uploaded_files_collection_names.discard(name)
                if self._contains_unsafe_upload_filename(node.value):
                    self.unsafe_upload_filename_names.add(name)
                else:
                    self.unsafe_upload_filename_names.discard(name)
                client_type = self._http_client_type(node.value)
                if client_type:
                    self.http_client_types[name] = client_type
                elif isinstance(node.value, ast.Name) and node.value.id in self.http_client_types:
                    self.http_client_types[name] = self.http_client_types[node.value.id]
                elif isinstance(node.value, ast.Attribute) and ast.unparse(node.value) in self.http_client_attrs:
                    self.http_client_types[name] = self.http_client_attrs[ast.unparse(node.value)]
                else:
                    self.http_client_types.pop(name, None)
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.static_template_names.add(name)
                    if re.search(r"\|\s*safe\b", node.value.value):
                        self.unsafe_template_names.add(name)
                    else:
                        self.unsafe_template_names.discard(name)
                else:
                    self.static_template_names.discard(name)
                    self.unsafe_template_names.discard(name)
            if isinstance(node.target, ast.Attribute) and isinstance(node.target.value, ast.Name):
                receiver = node.target.value.id
                if receiver in {"self", "cls"}:
                    if self._contains_request_path(node.value):
                        self.untrusted_self_attrs.add(node.target.attr)
                    else:
                        self.untrusted_self_attrs.discard(node.target.attr)
                    kind = self._dynamic_sql_kind(node.value)
                    if kind:
                        self.dynamic_sql_self_attrs[node.target.attr] = kind
                    else:
                        self.dynamic_sql_self_attrs.pop(node.target.attr, None)
                else:
                    canonical = self._canonical_instance(receiver)
                    if canonical in self.instance_classes:
                        if self._contains_request_path(node.value):
                            self.instance_path_attrs.setdefault(canonical, set()).add(node.target.attr)
                        else:
                            self.instance_path_attrs.setdefault(canonical, set()).discard(node.target.attr)
                        kind = self._dynamic_sql_kind(node.value)
                        sql_attrs = self.instance_sql_attrs.setdefault(canonical, {})
                        if kind:
                            sql_attrs[node.target.attr] = kind
                        else:
                            sql_attrs.pop(node.target.attr, None)
                if receiver in {"self", "cls"}:
                    client_type = self._http_client_type(node.value)
                    if not client_type and isinstance(node.value, ast.Attribute):
                        client_type = self.http_client_attrs.get(ast.unparse(node.value))
                    attribute_key = ast.unparse(node.target)
                    if client_type:
                        self.http_client_attrs[attribute_key] = client_type
                    else:
                        self.http_client_attrs.pop(attribute_key, None)
            self._check_secret_assignment(node.target, node.value, node)
            self._check_debug_assignment(node.target, node.value, node)
        self.generic_visit(node)
        self._security_sensitive_assignment = previous_sensitive

    def _scope_snapshot(self) -> dict[str, object]:
        """Copie les états locaux afin qu'une fonction n'empoisonne pas l'analyse d'une autre."""
        names = (
            "dynamic_sql_names", "dynamic_sql_container_items", "known_sql_container_keys", "module_aliases", "imported_names",
            "static_template_names", "unsafe_template_names",
            "untrusted_path_names", "pathlib_path_names", "upload_file_names",
            "uploaded_files_collection_names", "unsafe_upload_filename_names",
            "untrusted_self_attrs", "dynamic_sql_self_attrs",
            "instance_classes", "instance_aliases", "instance_path_attrs", "instance_sql_attrs",
            "http_client_types", "http_client_attrs",
        )
        return {
            name: deepcopy(getattr(self, name))
            for name in names
        }

    def _restore_scope(self, snapshot: dict[str, object]) -> None:
        for name, value in snapshot.items():
            setattr(self, name, value)

    def _clear_shadowed_names(self, arguments: ast.arguments) -> None:
        """Un paramètre local masque toute variable de même nom du module."""
        names = {
            arg.arg for arg in (
                list(arguments.posonlyargs) + list(arguments.args)
                + list(arguments.kwonlyargs)
                + ([arguments.vararg] if arguments.vararg else [])
                + ([arguments.kwarg] if arguments.kwarg else [])
            )
        }
        for name in names:
            self.dynamic_sql_names.pop(name, None)
            self.dynamic_sql_container_items.pop(name, None)
            self.known_sql_container_keys.pop(name, None)
            self.module_aliases.pop(name, None)
            self.imported_names.pop(name, None)
            self.http_client_types.pop(name, None)
            for collection in (
                self.static_template_names, self.unsafe_template_names,
                self.untrusted_path_names, self.pathlib_path_names,
                self.upload_file_names, self.uploaded_files_collection_names,
                self.unsafe_upload_filename_names,
            ):
                collection.discard(name)

    def _is_csrf_exempt_decorator(self, node: ast.AST) -> bool:
        target = node.func if isinstance(node, ast.Call) else node
        if isinstance(target, ast.Name):
            # Ne signaler que le décorateur réellement importé depuis Django ;
            # une fonction locale portant le même nom n'est pas une exemption CSRF.
            imported = self.imported_names.get(target.id)
            return imported is not None and imported.rsplit(".", 1)[-1] == "csrf_exempt"
        return isinstance(target, ast.Attribute) and target.attr == "csrf_exempt"

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        for decorator in node.decorator_list:
            if self._is_csrf_exempt_decorator(decorator):
                self._flag(
                    node, "CSRF-001", SEV_MEDIUM,
                    "Cette vue est exemptée du contrôle CSRF ; vérifier qu'une protection alternative couvre toutes les requêtes qui modifient l'état.",
                    "Éviter csrf_exempt lorsque c'est possible. Sinon, appliquer une authentification adaptée et une protection anti-CSRF ou un mécanisme de jetons approprié.",
                )
            self.visit(decorator)
        for default in list(node.args.defaults) + [
            value for value in node.args.kw_defaults if value is not None
        ]:
            self.visit(default)
        for argument in ast.walk(node.args):
            if isinstance(argument, ast.arg) and argument.annotation is not None:
                self.visit(argument.annotation)
        if node.returns is not None:
            self.visit(node.returns)
        snapshot = self._scope_snapshot()
        self._clear_shadowed_names(node.args)
        for statement in node.body:
            self.visit(statement)
        self._restore_scope(snapshot)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self.visit_FunctionDef(node)  # type: ignore[arg-type]

    def _compute_class_mro(self, class_name: str, bases: list[str]) -> list[str]:
        """Calcule une MRO C3 pour respecter l'ordre de résolution Python."""
        sequences = [list(self.class_mro.get(base, [base])) for base in bases]
        sequences.append(list(bases))
        result = [class_name]
        while any(sequences):
            sequences = [sequence for sequence in sequences if sequence]
            candidate = next(
                (
                    sequence[0]
                    for sequence in sequences
                    if all(sequence[0] not in other[1:] for other in sequences)
                ),
                None,
            )
            if candidate is None:
                # Une hiérarchie incohérente ne doit pas inventer un ordre :
                # conserver un parcours déterministe et prudent.
                for sequence in sequences:
                    for item in sequence:
                        if item not in result:
                            result.append(item)
                break
            result.append(candidate)
            for sequence in sequences:
                if sequence and sequence[0] == candidate:
                    sequence.pop(0)
        return result

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword.value)
        snapshot = self._scope_snapshot()
        methods = [statement for statement in node.body if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))]
        own_methods = {method.name: method for method in methods}
        self.class_methods[node.name] = own_methods
        self.class_bases[node.name] = [
            self.class_aliases.get(base.id, base.id)
            for base in node.bases
            if isinstance(base, ast.Name)
            and self.class_aliases.get(base.id, base.id) in self.class_methods
        ]
        self.class_mro[node.name] = self._compute_class_mro(node.name, self.class_bases[node.name])
        parent_class = self.class_bases[node.name][0] if self.class_bases[node.name] else None
        direct_path: set[str] = set()
        path_params: dict[str, set[int]] = {}
        direct_sql: dict[str, str] = {}
        sql_params: dict[str, dict[int, str]] = {}
        initializer = next((method for method in methods if method.name == "__init__"), None)
        if initializer is not None:
            arguments = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs)
            if arguments and arguments[0].arg in {"self", "cls"}:
                arguments = arguments[1:]
            direct_probe = _Visitor(self.filename, ScanResult())
            direct_probe.module_aliases = self.module_aliases.copy()
            direct_probe.imported_names = self.imported_names.copy()
            direct_probe.function_taint_summaries = self.function_taint_summaries.copy()
            direct_probe.function_return_summaries = self.function_return_summaries.copy()
            for statement in initializer.body:
                direct_probe.visit(statement)
            direct_path.update(direct_probe.untrusted_self_attrs)
            direct_sql.update(direct_probe.dynamic_sql_self_attrs)
            for index, argument in enumerate(arguments):
                path_probe = _Visitor(self.filename, ScanResult())
                path_probe.module_aliases = self.module_aliases.copy()
                path_probe.imported_names = self.imported_names.copy()
                path_probe.function_taint_summaries = self.function_taint_summaries.copy()
                path_probe.function_return_summaries = self.function_return_summaries.copy()
                path_probe.untrusted_path_names.add(argument.arg)
                sql_probe = _Visitor(self.filename, ScanResult())
                sql_probe.module_aliases = self.module_aliases.copy()
                sql_probe.imported_names = self.imported_names.copy()
                sql_probe.function_taint_summaries = self.function_taint_summaries.copy()
                sql_probe.function_return_summaries = self.function_return_summaries.copy()
                sql_probe.dynamic_sql_names[argument.arg] = "f-string"
                for statement in initializer.body:
                    path_probe.visit(statement)
                    sql_probe.visit(statement)
                for attr in path_probe.untrusted_self_attrs - direct_path:
                    path_params.setdefault(attr, set()).add(index)
                for attr, kind in sql_probe.dynamic_sql_self_attrs.items():
                    if attr not in direct_sql:
                        sql_params.setdefault(attr, {})[index] = kind
        # Héritage simple : les résumés du constructeur parent sont repris
        # si le constructeur est hérité ou si le constructeur enfant appelle super().__init__.
        # Le constructeur hérité est le premier __init__ rencontré après
        # la classe courante dans sa MRO C3, pas nécessairement celui de la
        # première base directe (qui peut ne pas définir __init__).
        inherited_init_owner = next(
            (
                owner for owner in self.class_mro[node.name][1:]
                if "__init__" in self.class_methods.get(owner, {})
            ),
            None,
        )
        parent_init = (
            self.class_methods.get(inherited_init_owner, {}).get("__init__")
            if inherited_init_owner else None
        )
        calls_parent_init = False
        parent_arg_to_child: dict[int, int] = {}
        if initializer is not None and parent_class:
            child_args = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs)
            if child_args and child_args[0].arg in {"self", "cls"}:
                child_args = child_args[1:]
            for item in ast.walk(initializer):
                if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Attribute) or item.func.attr != "__init__":
                    continue
                is_super_init = isinstance(item.func.value, ast.Call) and isinstance(item.func.value.func, ast.Name) and item.func.value.func.id == "super"
                is_direct_parent_init = isinstance(item.func.value, ast.Name) and item.func.value.id == parent_class
                if not (is_super_init or is_direct_parent_init):
                    continue
                calls_parent_init = True
                parent_args = list(parent_init.args.posonlyargs) + list(parent_init.args.args) + list(parent_init.args.kwonlyargs) if parent_init else []
                if parent_args and parent_args[0].arg in {"self", "cls"}:
                    parent_args = parent_args[1:]
                constructor_arguments = item.args if is_super_init else item.args[1:]
                for parent_index, expression in enumerate(constructor_arguments):
                    if isinstance(expression, ast.Name):
                        child_index = next((i for i, arg in enumerate(child_args) if arg.arg == expression.id), None)
                        if child_index is not None:
                            parent_arg_to_child[parent_index] = child_index
        if inherited_init_owner:
            if initializer is None:
                # Sans __init__ local, Python hérite du premier constructeur
                # résolu par la MRO C3, y compris depuis une base secondaire.
                direct_path.update(self.class_direct_path_attrs.get(inherited_init_owner, set()))
                direct_sql.update(self.class_direct_sql_attrs.get(inherited_init_owner, {}))
                for attr, indexes in self.class_path_attr_params.get(inherited_init_owner, {}).items():
                    path_params.setdefault(attr, set()).update(indexes)
                for attr, indexed in self.class_sql_attr_params.get(inherited_init_owner, {}).items():
                    sql_params.setdefault(attr, {}).update(indexed)
            elif calls_parent_init:
                direct_path.update(self.class_direct_path_attrs.get(inherited_init_owner, set()))
                direct_sql.update(self.class_direct_sql_attrs.get(inherited_init_owner, {}))
                for attr, indexes in self.class_path_attr_params.get(inherited_init_owner, {}).items():
                    for parent_index in indexes:
                        if parent_index in parent_arg_to_child:
                            path_params.setdefault(attr, set()).add(parent_arg_to_child[parent_index])
                for attr, indexed in self.class_sql_attr_params.get(inherited_init_owner, {}).items():
                    for parent_index, kind in indexed.items():
                        if parent_index in parent_arg_to_child:
                            sql_params.setdefault(attr, {})[parent_arg_to_child[parent_index]] = kind
        self.class_direct_path_attrs[node.name] = direct_path
        self.class_path_attr_params[node.name] = path_params
        self.class_direct_sql_attrs[node.name] = direct_sql
        self.class_sql_attr_params[node.name] = sql_params
        for statement in node.body:
            if statement not in methods:
                self.visit(statement)
        # Les clients HTTP de classe sont conservés comme métadonnées afin que
        # les sous-classes puissent hériter des attributs de leur parent.
        # Respecte l'ordre des bases Python : en cas de collision, la
        # première classe parente dans la liste des bases a priorité (MRO).
        class_http_clients: dict[str, str] = {}
        # Rejouer les métadonnées des ancêtres dans l'ordre inverse de la
        # MRO C3 afin que la première définition rencontrée par Python gagne.
        for base_class in reversed(self.class_mro[node.name][1:]):
            class_http_clients.update(self.class_http_client_attrs.get(base_class, {}))
        for class_statement in node.body:
            if isinstance(class_statement, ast.Assign):
                targets = class_statement.targets
                value = class_statement.value
            elif isinstance(class_statement, ast.AnnAssign):
                targets = [class_statement.target]
                value = class_statement.value
            else:
                continue
            if value is None:
                continue
            client_type = self._http_client_type(value)
            for target in targets:
                if isinstance(target, ast.Name):
                    if client_type:
                        class_http_clients[target.id] = client_type
                    else:
                        # Conserver un marqueur d'écrasement : un attribut non-client
                        # défini dans un parent masque bien le client d'un parent suivant.
                        class_http_clients[target.id] = ""
        self.class_http_client_attrs[node.name] = class_http_clients
        for attribute, client_type in class_http_clients.items():
            if not client_type:
                continue
            for receiver in ("self", "cls", node.name):
                self.http_client_attrs[f"{receiver}.{attribute}"] = client_type
        # Résout les clients HTTP construits dans __init__ pour analyser les
        # appels effectués depuis les méthodes de la même classe.
        if initializer is not None:
            for statement in initializer.body:
                for candidate in ast.walk(statement):
                    if isinstance(candidate, ast.Assign):
                        targets = candidate.targets
                        value = candidate.value
                    elif isinstance(candidate, ast.AnnAssign):
                        targets = [candidate.target]
                        value = candidate.value
                    else:
                        continue
                    if value is None:
                        continue
                    for target in targets:
                        if not (
                            isinstance(target, ast.Attribute)
                            and isinstance(target.value, ast.Name)
                            and target.value.id in {"self", "cls"}
                        ):
                            continue
                        client_type = self._http_client_type(value)
                        if not client_type and isinstance(value, ast.Attribute):
                            client_type = self.http_client_attrs.get(ast.unparse(value))
                        attribute_key = ast.unparse(target)
                        if client_type:
                            self.http_client_attrs[attribute_key] = client_type
                        else:
                            self.http_client_attrs.pop(attribute_key, None)
        # Les méthodes sont visitées sans contamination globale : leur analyse
        # contextuelle sera déclenchée à l'appel d'une instance précise.
        for method_node in methods:
            self.visit(method_node)
        self._restore_scope(snapshot)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:  # noqa: N802
        if isinstance(node.target, ast.Subscript) and isinstance(node.op, ast.Add):
            container = node.target.value
            key = self._constant_container_key(node.target)
            if isinstance(container, ast.Name) and key is not None:
                items = self.dynamic_sql_container_items.setdefault(container.id, {})
                previous_kind = items.get(key)
                added_kind = self._dynamic_sql_kind(node.value)
                if previous_kind or added_kind:
                    items[key] = (
                        "f-string"
                        if "f-string" in {previous_kind, added_kind}
                        else "concaténation/formatage"
                    )
        if isinstance(node.target, ast.Name):
            if self._contains_request_path(node.value) or node.target.id in self.untrusted_path_names:
                self.untrusted_path_names.add(node.target.id)
            if isinstance(node.op, ast.Add):
                previous_kind = self.dynamic_sql_names.get(node.target.id)
                added_kind = self._dynamic_sql_kind(node.value)
                if previous_kind or added_kind:
                    self.dynamic_sql_names[node.target.id] = (
                        "f-string"
                        if "f-string" in {previous_kind, added_kind}
                        else "concaténation/formatage"
                    )
        elif (
            isinstance(node.target, ast.Attribute)
            and isinstance(node.target.value, ast.Name)
            and isinstance(node.op, ast.Add)
        ):
            receiver = node.target.value.id
            added_kind = self._dynamic_sql_kind(node.value)
            if receiver in {"self", "cls"}:
                previous_kind = self.dynamic_sql_self_attrs.get(node.target.attr)
                if previous_kind or added_kind:
                    self.dynamic_sql_self_attrs[node.target.attr] = (
                        "f-string"
                        if "f-string" in {previous_kind, added_kind}
                        else "concaténation/formatage"
                    )
            else:
                canonical = self._canonical_instance(receiver)
                if canonical in self.instance_classes:
                    sql_attrs = self.instance_sql_attrs.setdefault(canonical, {})
                    previous_kind = sql_attrs.get(node.target.attr)
                    if previous_kind or added_kind:
                        sql_attrs[node.target.attr] = (
                            "f-string"
                            if "f-string" in {previous_kind, added_kind}
                            else "concaténation/formatage"
                        )
        self.generic_visit(node)

    def _is_uploaded_files_collection(self, node: ast.AST) -> bool:
        """Repère request.files, y compris lorsqu'une variable en conserve l'alias."""
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.uploaded_files_collection_names:
                return True
            if (
                isinstance(item, ast.Attribute)
                and item.attr in {"files", "FILES"}
                and isinstance(item.value, ast.Name)
                and item.value.id == "request"
            ):
                return True
        return False

    def _contains_uploaded_file(self, node: ast.AST) -> bool:
        """Repère un objet fichier provenant de request.files ou d'un alias local."""
        for item in ast.walk(node):
            if isinstance(item, ast.Name):
                if item.id in self.upload_file_names or item.id in self.uploaded_files_collection_names:
                    return True
            if (
                isinstance(item, ast.Attribute)
                and item.attr in {"files", "FILES"}
                and isinstance(item.value, ast.Name)
                and item.value.id == "request"
            ):
                return True
        return False

    def _is_secure_filename_call(self, node: ast.Call) -> bool:
        if isinstance(node.func, ast.Name):
            imported = self.imported_names.get(node.func.id, "")
            return node.func.id == "secure_filename" or imported.endswith(".secure_filename")
        return isinstance(node.func, ast.Attribute) and node.func.attr == "secure_filename"

    def _contains_unsafe_upload_filename(self, node: ast.AST) -> bool:
        """Repère filename issu d'un upload, sauf s'il est passé par secure_filename()."""
        def visit(item: ast.AST) -> bool:
            if isinstance(item, ast.Call) and self._is_secure_filename_call(item):
                return False
            if isinstance(item, ast.Name) and item.id in self.unsafe_upload_filename_names:
                return True
            if (
                isinstance(item, ast.Attribute)
                and item.attr == "filename"
                and self._contains_uploaded_file(item.value)
            ):
                return True
            return any(visit(child) for child in ast.iter_child_nodes(item))

        return visit(node)

    def _is_pathlib_constructor(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Name):
            return self.imported_names.get(node.func.id) == "pathlib.Path"
        return (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "Path"
            and isinstance(node.func.value, ast.Name)
            and self.module_aliases.get(node.func.value.id, node.func.value.id) == "pathlib"
        )

    def _resolve_class_method_owner(self, class_name: str, method_name: str, seen: set[str] | None = None):
        """Résout une méthode dans l'ordre C3 exact de Python."""
        for owner in self.class_mro.get(class_name, [class_name]):
            method = self.class_methods.get(owner, {}).get(method_name)
            if method is not None:
                return method, owner
        return None, None

    def _resolve_class_method(self, class_name: str, method_name: str, seen: set[str] | None = None):
        """Retourne la première méthode définie selon la MRO C3."""
        method, _owner = self._resolve_class_method_owner(class_name, method_name)
        return method

    def _canonical_instance(self, name: str) -> str:
        seen: set[str] = set()
        while name in self.instance_aliases and name not in seen:
            seen.add(name)
            name = self.instance_aliases[name]
        return name

    def _constructor_taint(self, call: ast.Call, class_name: str) -> tuple[set[str], dict[str, str]]:
        path_attrs = set(self.class_direct_path_attrs.get(class_name, set()))
        sql_attrs = dict(self.class_direct_sql_attrs.get(class_name, {}))
        for attr, indexes in self.class_path_attr_params.get(class_name, {}).items():
            for index in indexes:
                argument = call.args[index] if index < len(call.args) else None
                if argument is None:
                    initializer = self._resolve_class_method(class_name, "__init__")
                    params = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs) if initializer is not None else []
                    if params and params[0].arg in {"self", "cls"}:
                        params = params[1:]
                    if index < len(params):
                        argument = next((kw.value for kw in call.keywords if kw.arg == params[index].arg), None)
                if argument is not None and self._contains_request_path(argument):
                    path_attrs.add(attr)
        for attr, indexed_kinds in self.class_sql_attr_params.get(class_name, {}).items():
            for index, kind in indexed_kinds.items():
                argument = call.args[index] if index < len(call.args) else None
                if argument is None:
                    initializer = self._resolve_class_method(class_name, "__init__")
                    params = list(initializer.args.posonlyargs) + list(initializer.args.args) + list(initializer.args.kwonlyargs) if initializer is not None else []
                    if params and params[0].arg in {"self", "cls"}:
                        params = params[1:]
                    if index < len(params):
                        argument = next((kw.value for kw in call.keywords if kw.arg == params[index].arg), None)
                if argument is not None and (not isinstance(argument, ast.Constant) or self._contains_dynamic_sql(argument) or self._contains_request_path(argument) or _sql_expression_kind(argument)):
                    sql_attrs[attr] = kind
        return path_attrs, sql_attrs

    def _analyze_instance_method(self, call: ast.Call) -> None:
        if not isinstance(call.func, ast.Attribute):
            return
        receiver = call.func.value
        class_name = None
        path_attrs: set[str] = set()
        sql_attrs: dict[str, str] = {}
        if isinstance(receiver, ast.Name):
            canonical = self._canonical_instance(receiver.id)
            class_name = self.instance_classes.get(canonical)
            path_attrs = set(self.instance_path_attrs.get(canonical, set()))
            sql_attrs = dict(self.instance_sql_attrs.get(canonical, {}))
        elif isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name):
            if receiver.func.id == "super" and self._active_class:
                bases = self.class_bases.get(self._active_class, [])
                class_name = bases[0] if bases else None
                path_attrs = self.untrusted_self_attrs.copy()
                sql_attrs = self.dynamic_sql_self_attrs.copy()
            else:
                class_name = receiver.func.id
                if class_name in self.class_methods:
                    path_attrs, sql_attrs = self._constructor_taint(receiver, class_name)
        if not class_name or class_name not in self.class_methods:
            return
        method_node, method_owner = self._resolve_class_method_owner(class_name, call.func.attr)
        if method_node is None or (not path_attrs and not sql_attrs):
            return
        previous_path = self.untrusted_self_attrs.copy()
        previous_sql = self.dynamic_sql_self_attrs.copy()
        previous_active = self._active_class
        self.untrusted_self_attrs.update(path_attrs)
        self.dynamic_sql_self_attrs.update(sql_attrs)
        self._active_class = method_owner or class_name
        try:
            self.visit(method_node)
        finally:
            self.untrusted_self_attrs = previous_path
            self.dynamic_sql_self_attrs = previous_sql
            self._active_class = previous_active

    def _contains_request_path(self, node: ast.AST, _seen: set[str] | None = None) -> bool:
        """Repère une donnée de requête directe, propagée ou retournée par un helper local."""
        request_fields = {"args", "form", "values", "GET", "POST", "FILES", "json", "body", "data", "headers", "COOKIES", "query", "query_params", "params", "match_info"}
        seen = set() if _seen is None else _seen
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.untrusted_path_names:
                return True
            if isinstance(item, ast.Attribute) and item.attr in self.untrusted_self_attrs and isinstance(item.value, ast.Name) and item.value.id in {"self", "cls"}:
                return True
            if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name):
                canonical = self._canonical_instance(item.value.id)
                if item.attr in self.instance_path_attrs.get(canonical, set()):
                    return True
            if isinstance(item, ast.Attribute) and item.attr in request_fields and isinstance(item.value, ast.Name):
                request_name = item.value.id
                imported_request = self.imported_names.get(request_name)
                if request_name == "request" or imported_request == "flask.request":
                    return True
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Name):
                target = item.func.id
                if target in seen:
                    continue
                for summary in self.function_return_summaries.get(target, []):
                    if not summary["path_tainted"]:
                        continue
                    index = summary["index"]
                    if index is None:
                        return True
                    argument = item.args[index] if index < len(item.args) else None
                    if argument is None:
                        argument = next((kw.value for kw in item.keywords if kw.arg == summary["name"]), None)
                    if argument is not None and self._contains_request_path(argument, seen | {target}):
                        return True
        return False

    def _container_sql_items(self, node: ast.AST) -> dict[str | int, str]:
        """Extrait les éléments SQL dynamiques d'un dict ou d'une séquence littérale."""
        items: dict[str | int, str] = {}
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                    kind = self._dynamic_sql_kind(value)
                    if kind:
                        items[key.value] = kind
        elif isinstance(node, (ast.List, ast.Tuple)):
            for index, value in enumerate(node.elts):
                kind = self._dynamic_sql_kind(value)
                if kind:
                    items[index] = kind
        elif isinstance(node, ast.Name):
            items = self.dynamic_sql_container_items.get(node.id, {}).copy()
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            for summary in self.function_return_summaries.get(node.func.id, []):
                returned_items = summary.get("container_items", {})
                if summary.get("container_passthrough"):
                    index = summary.get("index")
                    parameter_name = summary.get("name")
                    argument = node.args[index] if isinstance(index, int) and index < len(node.args) else None
                    if argument is None and parameter_name:
                        argument = next((kw.value for kw in node.keywords if kw.arg == parameter_name), None)
                    if argument is not None:
                        items.update(self._container_sql_items(argument))
                    continue
                if not returned_items:
                    continue
                index = summary.get("index")
                parameter_name = summary.get("name")
                argument = node.args[index] if isinstance(index, int) and index < len(node.args) else None
                if argument is None and parameter_name:
                    argument = next((kw.value for kw in node.keywords if kw.arg == parameter_name), None)
                if argument is None or isinstance(argument, ast.Constant):
                    continue
                if isinstance(argument, (ast.Dict, ast.List, ast.Tuple)) and not self._container_sql_items(argument):
                    continue
                if summary.get("sql_constructed"):
                    # The summarized parameter is the source of this return.
                    # At the call site, an unknown variable/expression may carry
                    # user input even when it is not already tainted in this scope.
                    items.update(returned_items)
                    continue
                if self._contains_dynamic_sql(argument):
                    items.update(returned_items)
        return items

    def _constant_container_key(self, node: ast.AST) -> str | int | None:
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            key = node.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                return key.value
        return None

    def _sql_container_item_kind(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Subscript):
            key = node.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, (str, int)):
                if isinstance(node.value, ast.Name):
                    return self.dynamic_sql_container_items.get(node.value.id, {}).get(key.value)
                if isinstance(node.value, ast.Call):
                    return self._container_sql_items(node.value).get(key.value)
        return None

    def _contains_dynamic_sql(self, node: ast.AST, _seen: set[str] | None = None) -> bool:
        """Repère du SQL dynamique, y compris les valeurs retournées par un helper."""
        if _sql_expression_kind(node) is not None:
            return True
        if self._sql_container_item_kind(node):
            return True
        seen = set() if _seen is None else _seen
        for item in ast.walk(node):
            if isinstance(item, ast.Name) and item.id in self.dynamic_sql_names:
                return True
            if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name) and item.value.id in {"self", "cls"} and item.attr in self.dynamic_sql_self_attrs:
                return True
            if isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name):
                canonical = self._canonical_instance(item.value.id)
                if item.attr in self.instance_sql_attrs.get(canonical, {}):
                    return True
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Name):
                target = item.func.id
                if target in seen:
                    continue
                for summary in self.function_return_summaries.get(target, []):
                    if not summary["sql_tainted"]:
                        continue
                    index = summary["index"]
                    if index is None:
                        return True
                    argument = item.args[index] if index < len(item.args) else None
                    if argument is None:
                        argument = next((kw.value for kw in item.keywords if kw.arg == summary["name"]), None)
                    if argument is None or isinstance(argument, ast.Constant):
                        continue
                    if isinstance(argument, (ast.Dict, ast.List, ast.Tuple)) and not self._container_sql_items(argument):
                        continue
                    if summary.get("sql_constructed"):
                        return True
                    if self._contains_dynamic_sql(argument, seen | {target}):
                        return True
        return False

    def _dynamic_sql_kind(self, node: ast.AST) -> Optional[str]:
        container_kind = self._sql_container_item_kind(node)
        if container_kind:
            return container_kind
        if isinstance(node, ast.Name) and node.id in self.dynamic_sql_names:
            return self.dynamic_sql_names[node.id]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"} and node.attr in self.dynamic_sql_self_attrs:
            return self.dynamic_sql_self_attrs[node.attr]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            canonical = self._canonical_instance(node.value.id)
            instance_kind = self.instance_sql_attrs.get(canonical, {}).get(node.attr)
            if instance_kind:
                return instance_kind

        # Preserve the most specific construction type when an f-string is
        # nested inside a larger concatenation (including loop accumulators).
        if any(isinstance(item, ast.JoinedStr) for item in ast.walk(node)):
            return "f-string"

        # Appending a literal fragment to a known static query is not itself
        # dynamic SQL. Keep the exclusion for parameterized query builders.
        if (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Add)
            and isinstance(node.left, ast.Name)
            and node.left.id not in self.dynamic_sql_names
            and isinstance(node.right, ast.Constant)
            and isinstance(node.right.value, str)
            and not self._contains_dynamic_sql(node.left)
            and not self._contains_dynamic_sql(node.right)
        ):
            return None

        kind = _sql_expression_kind(node)
        if kind:
            return kind
        for item in ast.walk(node):
            if isinstance(item, ast.Call) and isinstance(item.func, ast.Name):
                for summary in self.function_return_summaries.get(item.func.id, []):
                    if not summary["sql_tainted"] or not summary.get("sql_constructed"):
                        continue
                    index = summary["index"]
                    if index is None:
                        return summary.get("sql_kind", "concaténation/formatage")
                    argument = item.args[index] if index < len(item.args) else None
                    if argument is None:
                        argument = next((kw.value for kw in item.keywords if kw.arg == summary["name"]), None)
                    if argument is None or isinstance(argument, ast.Constant):
                        continue
                    if isinstance(argument, (ast.Dict, ast.List, ast.Tuple)) and not self._container_sql_items(argument):
                        continue
                    return summary.get("sql_kind", "concaténation/formatage")
        return "concaténation/formatage" if self._contains_dynamic_sql(node) else None

    def _check_untrusted_file_path(self, node: ast.Call, module: str | None, method: str | None) -> None:
        # Les opérations de fichier ci-dessous consomment un chemin ; les répertoires
        # statiques et les chemins provenant d'autres sources ne sont pas signalés.
        is_builtin_open = (
            isinstance(node.func, ast.Name) and module is None and method == "open"
        )
        is_os_open = module == "os" and method == "open"
        is_send_file = (
            module in {"flask", "werkzeug"} and method == "send_file"
        ) or (
            module in {"starlette.responses", "fastapi.responses"} and method == "FileResponse"
        )
        is_async_file_open = (
            (module == "aiofiles" and method == "open")
            or (module == "anyio" and method == "open_file")
        )
        is_pathlib_method = False
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "open", "read_text", "read_bytes", "write_text", "write_bytes"
        }:
            receiver = node.func.value
            if isinstance(receiver, ast.Name):
                is_pathlib_method = receiver.id in self.pathlib_path_names
            elif isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Name):
                imported = self.imported_names.get(receiver.func.id)
                is_pathlib_method = imported == "pathlib.Path"
            elif (
                isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Attribute)
                and isinstance(receiver.func.value, ast.Name)
                and self.module_aliases.get(receiver.func.value.id, receiver.func.value.id) == "pathlib"
                and receiver.func.attr == "Path"
            ):
                is_pathlib_method = True
        if not (
            is_builtin_open or is_os_open or is_send_file
            or is_async_file_open or is_pathlib_method
        ):
            return
        expressions = list(node.args[:1])
        if is_send_file or is_async_file_open:
            for keyword in node.keywords:
                if keyword.arg in {"path", "filename", "file"}:
                    expressions.append(keyword.value)
                    break
        if isinstance(node.func, ast.Attribute):
            expressions.append(node.func.value)
        if any(self._contains_request_path(expr) for expr in expressions):
            self._flag(
                node, "PATH-001", SEV_HIGH,
                "Un chemin de fichier dépend directement d'une donnée fournie par une requête web : traversée de répertoires possible.",
                "Valider le nom de fichier, résoudre le chemin avec pathlib.Path.resolve(), puis vérifier qu'il reste dans le répertoire autorisé avant toute lecture ou écriture.",
            )

    def _is_external_entity_feature(self, node: ast.AST) -> bool:
        """Reconnaît les options SAX qui activent les entités XML externes."""
        feature_names = {"feature_external_ges", "feature_external_pes"}
        feature_urls = {
            "http://xml.org/sax/features/external-general-entities",
            "http://xml.org/sax/features/external-parameter-entities",
        }
        if isinstance(node, ast.Name):
            imported = self.imported_names.get(node.id, node.id)
            return imported.rsplit(".", 1)[-1] in feature_names
        if isinstance(node, ast.Attribute):
            return node.attr in feature_names
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value in feature_urls
        return False

    def _uses_client_upload_mime(self, node: ast.AST) -> bool:
        """Repère une décision conditionnelle fondée sur le MIME déclaré par le client."""
        for item in ast.walk(node):
            if (
                isinstance(item, ast.Attribute)
                and item.attr in {"content_type", "mimetype"}
                and self._contains_uploaded_file(item.value)
            ):
                return True
        return False

    def visit_If(self, node: ast.If) -> None:  # noqa: N802
        """Analyse les branches séparément puis fusionne les états de façon conservative."""
        self.visit(node.test)
        if self._uses_client_upload_mime(node.test):
            self._flag(
                node, "UPLOAD-002", SEV_MEDIUM,
                "Une condition utilise le type MIME déclaré par le client, qui ne prouve pas le format réel du fichier.",
                "Vérifier le contenu réel (signature binaire) indépendamment du MIME client, appliquer une liste d'autorisations et stocker le fichier hors du répertoire public.",
            )

        baseline = self._scope_snapshot()
        for statement in node.body:
            self.visit(statement)
        body_state = self._scope_snapshot()

        self._restore_scope(baseline)
        for statement in node.orelse:
            self.visit(statement)
        else_state = self._scope_snapshot()

        for name in baseline:
            before = baseline[name]
            body = body_state[name]
            otherwise = else_state[name]
            if name == "instance_path_attrs":
                merged_path_attrs: dict[str, set[str]] = {}
                for branch in (body, otherwise):
                    for instance, attrs in branch.items():
                        merged_path_attrs.setdefault(instance, set()).update(attrs)
                self.instance_path_attrs = merged_path_attrs
                continue
            if name == "instance_sql_attrs":
                merged_sql_attrs: dict[str, dict[str, str]] = {}
                for branch in (body, otherwise):
                    for instance, attrs in branch.items():
                        target_attrs = merged_sql_attrs.setdefault(instance, {})
                        for attribute, kind in attrs.items():
                            previous = target_attrs.get(attribute)
                            target_attrs[attribute] = (
                                "f-string"
                                if "f-string" in {previous, kind}
                                else "concaténation/formatage"
                            )
                self.instance_sql_attrs = merged_sql_attrs
                continue
            if isinstance(before, set):
                if name == "static_template_names":
                    # Un modèle n'est statique après la condition que s'il l'est
                    # dans les deux chemins d'exécution.
                    merged = body.intersection(otherwise)
                else:
                    # Une source non fiable dans un seul chemin suffit à conserver
                    # le marquage après la condition.
                    merged = body.union(otherwise)
                setattr(self, name, merged)
            elif isinstance(before, dict):
                merged = dict(before)
                for branch in (body, otherwise):
                    for key, value in branch.items():
                        if key not in merged:
                            merged[key] = value
                        elif (
                            name != "dynamic_sql_names"
                            and key not in before
                            and merged[key] != value
                        ):
                            # Alias ambigus créés différemment selon la branche :
                            # ne pas leur attribuer arbitrairement une origine.
                            # Pour SQL, deux constructions différentes restent
                            # toutes deux dynamiques : conserver le signal.
                            merged.pop(key, None)
                setattr(self, name, merged)

    def _is_html_escaped(self, node: ast.AST) -> bool:
        """Recognizes common HTML-escaping wrappers around a response value."""
        if not isinstance(node, ast.Call):
            return False
        module, method = self._call_target(node.func)
        if module == "django.utils.html" and method == "format_html":
            # format_html échappe les arguments de substitution ; la chaîne
            # de format doit rester statique et contrôlée par le développeur.
            return bool(
                node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            )
        if method != "escape":
            return False
        if module in {"html", "markupsafe", "django.utils.html"}:
            return True
        imported = self.imported_names.get(method, "")
        return imported in {"html.escape", "markupsafe.escape", "django.utils.html.escape"}

    def _contains_unescaped_request_path(self, node: ast.AST) -> bool:
        """Checks tainted expressions while honoring an escaping wrapper around each one."""
        if self._is_html_escaped(node):
            return False
        if isinstance(node, (ast.Name, ast.Attribute, ast.Call)) and self._contains_request_path(node):
            return True
        return any(
            self._contains_unescaped_request_path(child)
            for child in ast.iter_child_nodes(node)
        )

    def _check_call_crypto_archive(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
        # Python's pseudo-random generator is predictable and must not create
        # authentication credentials, session identifiers or security nonces.
        if (
            self._security_sensitive_assignment
            and module == "random"
            and method in {"random", "randint", "randrange", "choice", "choices", "getrandbits", "uniform"}
        ):
            self._flag(
                node, "CRYPTO-002", SEV_HIGH,
                f"random.{method}() est utilisé pour produire une valeur liée à la sécurité ; le générateur n'est pas cryptographiquement sûr.",
                "Utiliser secrets.token_urlsafe(), secrets.token_bytes(), secrets.randbelow() ou os.urandom() selon le besoin.",
            )

        # MD5 and SHA-1 are unsuitable for security-sensitive hashing.
        # hashlib exposes usedforsecurity=False for legitimate compatibility uses.
        if module == "hashlib" and method in {"md5", "sha1"}:
            used_for_security = next(
                (keyword.value for keyword in node.keywords if keyword.arg == "usedforsecurity"),
                None,
            )
            explicitly_non_security = (
                isinstance(used_for_security, ast.Constant)
                and used_for_security.value is False
            )
            if not explicitly_non_security:
                self._flag(
                    node, "CRYPTO-001", SEV_MEDIUM,
                    f"Utilisation de hashlib.{method} : cet algorithme n'est pas adapté à un usage cryptographique de sécurité.",
                    "Pour les empreintes de sécurité, préférer SHA-256 ou SHA-3. Pour les mots de passe, utiliser une fonction dédiée comme Argon2id, scrypt ou PBKDF2.",
                )

        # Reject explicitly obsolete TLS protocol versions when constructing a context.
        if module == "ssl" and method == "SSLContext":
            legacy_protocols = {
                "PROTOCOL_SSLv2", "PROTOCOL_SSLv3",
                "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1",
            }

            def is_legacy_protocol(argument: ast.AST) -> bool:
                if isinstance(argument, ast.Attribute) and argument.attr in legacy_protocols:
                    return (
                        isinstance(argument.value, ast.Name)
                        and self.module_aliases.get(argument.value.id, argument.value.id) == "ssl"
                    )
                if isinstance(argument, ast.Name):
                    return self.imported_names.get(argument.id) in {
                        f"ssl.{protocol}" for protocol in legacy_protocols
                    }
                return False

            if any(is_legacy_protocol(argument) for argument in node.args[:1]):
                self._flag(
                    node, "TLS-003", SEV_HIGH,
                    "Création d'un contexte avec une version SSL/TLS obsolète et vulnérable.",
                    "Utiliser ssl.create_default_context() ou ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) et définir une version minimale moderne si nécessaire.",
                )

        # JWT verification must never be disabled for untrusted tokens.
        if module == "jwt" and method == "decode":
            verify_disabled = any(
                keyword.arg == "verify"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in node.keywords
            )
            options = next(
                (keyword.value for keyword in node.keywords if keyword.arg == "options"),
                None,
            )
            if isinstance(options, ast.Dict):
                verify_disabled = verify_disabled or any(
                    isinstance(key, ast.Constant)
                    and key.value == "verify_signature"
                    and isinstance(value, ast.Constant)
                    and value.value is False
                    for key, value in zip(options.keys, options.values)
                )
            if verify_disabled:
                self._flag(
                    node, "JWT-001", SEV_CRITICAL,
                    "Le décodage JWT désactive explicitement la vérification de signature.",
                    "Ne jamais désactiver verify_signature pour un jeton non fiable ; vérifier la signature avec une liste d'algorithmes autorisés et une clé de confiance.",
                )

        # The unsecured JWT algorithm "none" must not be accepted or emitted.
        if module == "jwt" and method in {"encode", "decode"}:
            for keyword in node.keywords:
                if keyword.arg not in {"algorithm", "algorithms"}:
                    continue
                value = keyword.value
                candidates = (
                    value.elts if isinstance(value, (ast.List, ast.Tuple))
                    else [value]
                )
                if any(
                    isinstance(candidate, ast.Constant)
                    and isinstance(candidate.value, str)
                    and candidate.value.lower() == "none"
                    for candidate in candidates
                ):
                    self._flag(
                        node, "JWT-002", SEV_HIGH,
                        "L'algorithme JWT non signé « none » est explicitement configuré.",
                        "Refuser l'algorithme none et imposer un algorithme de signature fort et explicitement autorisé, par exemple HS256 ou RS256 selon votre gestion des clés.",
                    )
                    break

        # Tar archives can write outside the extraction directory when the
        # legacy fully-trusted extraction behavior is used (notably Python < 3.14).
        is_tar_extraction = (
            module == "tarfile" and method in {"extract", "extractall"}
        ) or (
            isinstance(func, ast.Attribute)
            and func.attr in {"extract", "extractall"}
            and isinstance(func.value, ast.Name)
            and func.value.id in self.tar_archive_names
        ) or (
            isinstance(func, ast.Attribute)
            and func.attr in {"extract", "extractall"}
            and isinstance(func.value, ast.Call)
            and self._call_target(func.value.func) == ("tarfile", "open")
        )
        if is_tar_extraction:
            extraction_filter = next(
                (keyword.value for keyword in node.keywords if keyword.arg == "filter"),
                None,
            )
            safe_filter = (
                isinstance(extraction_filter, ast.Constant)
                and extraction_filter.value == "data"
            )
            if not safe_filter:
                self._flag(
                    node, "ARCHIVE-001", SEV_HIGH,
                    "Extraction TAR sans filtre de sécurité explicite : des chemins ou liens malveillants peuvent écrire hors du dossier cible sur les versions Python concernées.",
                    "Utiliser extractall(..., filter='data') ou extract(..., filter='data') et valider séparément la destination d'extraction.",
                )



    def _check_call_data_flow_network(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
        # Suit les mutations explicites des dictionnaires qui stockent des fragments SQL.
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            container_name = func.value.id
            if func.attr == "update":
                updated_keys: set[str | int] = set()
                items = self.dynamic_sql_container_items.setdefault(container_name, {})
                if node.args:
                    source = node.args[0]
                    if isinstance(source, ast.Dict):
                        for key_node, value in zip(source.keys, source.values):
                            if isinstance(key_node, ast.Constant) and isinstance(key_node.value, (str, int)):
                                key = key_node.value
                                updated_keys.add(key)
                                kind = self._dynamic_sql_kind(value)
                                if kind:
                                    items[key] = kind
                                else:
                                    items.pop(key, None)
                    elif isinstance(source, ast.Name):
                        updated_keys.update(self.known_sql_container_keys.get(source.id, set()))
                        for key in updated_keys:
                            kind = self.dynamic_sql_container_items.get(source.id, {}).get(key)
                            if kind:
                                items[key] = kind
                            else:
                                items.pop(key, None)
                for keyword in node.keywords:
                    if keyword.arg is not None:
                        updated_keys.add(keyword.arg)
                        kind = self._dynamic_sql_kind(keyword.value)
                        if kind:
                            items[keyword.arg] = kind
                        else:
                            items.pop(keyword.arg, None)
                if updated_keys:
                    self.known_sql_container_keys.setdefault(container_name, set()).update(updated_keys)
            elif func.attr == "setdefault" and len(node.args) >= 1:
                key_node = node.args[0]
                if isinstance(key_node, ast.Constant) and isinstance(key_node.value, (str, int)):
                    key = key_node.value
                    known_keys = self.known_sql_container_keys.setdefault(container_name, set())
                    if key not in known_keys:
                        known_keys.add(key)
                        if len(node.args) >= 2:
                            kind = self._dynamic_sql_kind(node.args[1])
                            if kind:
                                self.dynamic_sql_container_items.setdefault(container_name, {})[key] = kind

        # Une fonction locale peut transmettre un paramètre à un sink.
        # Le signal n'est propagé que si l'argument réel est lui-même contaminé.
        imported_summaries = self.external_function_taint_summaries.get((module or "", method or ""), [])
        local_summaries = self.function_taint_summaries.get(method or "", []) if module is None else []
        for summary in [*local_summaries, *imported_summaries]:
            index = summary["index"]
            parameter_name = summary["name"]
            argument = node.args[index] if index < len(node.args) else None
            if argument is None:
                argument = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == parameter_name),
                    None,
                )
            if argument is None:
                continue
            if self._contains_request_path(argument):
                for finding in summary["path_findings"]:
                    self._flag(node, finding.rule, finding.severity, finding.message, finding.fix)
            is_dynamic_sql = self._contains_dynamic_sql(argument)
            if is_dynamic_sql:
                for finding in summary["sql_findings"]:
                    self._flag(node, finding.rule, finding.severity, finding.message, finding.fix)
        self._check_untrusted_file_path(node, module, method)

        # SSRF : une URL issue d'une requête est transmise directement à un client HTTP.
        url_expression = None
        is_http_sink = False
        if module in {"requests", "requests.api", "httpx"} and method in {
            "get", "post", "put", "patch", "delete", "head", "options", "request"
        }:
            is_http_sink = True
            url_index = 1 if method == "request" else 0
            url_expression = node.args[url_index] if len(node.args) > url_index else None
        elif module == "urllib.request" and method in {"urlopen", "urlretrieve"}:
            is_http_sink = True
            url_expression = node.args[0] if node.args else None
        elif module == "http.client" and method in {"HTTPConnection", "HTTPSConnection"}:
            # Le nom d'hôte est une destination réseau contrôlable, même sans URL complète.
            is_http_sink = True
            url_expression = node.args[0] if node.args else next(
                (keyword.value for keyword in node.keywords if keyword.arg == "host"),
                None,
            )
        elif module == "aiohttp" and method in {"request", "get", "post", "put", "patch", "delete", "head", "options"}:
            is_http_sink = True
            url_index = 1 if method == "request" else 0
            url_expression = node.args[url_index] if len(node.args) > url_index else None
        elif module == "urllib3" and method in {"request", "urlopen"}:
            is_http_sink = True
            # PoolManager.request/urlopen prennent (method, url, ...).
            url_expression = node.args[1] if len(node.args) > 1 else None
        elif module == "socket" and method == "create_connection":
            # socket.create_connection() reçoit (host, port) ; le tuple doit
            # être inspecté pour suivre une destination contrôlée par la requête.
            is_http_sink = True
            url_expression = node.args[0] if node.args else None

        # Couvre les appels chaînés aiohttp.ClientSession().get(...) et
        # urllib3.PoolManager().request(...), sans supposer le type de tout objet.
        if (
            not is_http_sink
            and isinstance(func, ast.Attribute)
            and (
                (isinstance(func.value, ast.Name) and func.value.id in self.http_client_types)
                or (isinstance(func.value, ast.Attribute) and ast.unparse(func.value) in self.http_client_attrs)
            )
        ):
            client_type = (
                self.http_client_types[func.value.id]
                if isinstance(func.value, ast.Name)
                else self.http_client_attrs[ast.unparse(func.value)]
            )
            supported_methods = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
            if (
                method in supported_methods and client_type != "urllib3.PoolManager"
            ) or (
                method in {"request", "urlopen"} and client_type == "urllib3.PoolManager"
            ):
                is_http_sink = True
                url_index = 1 if method in {"request", "urlopen"} else 0
                url_expression = node.args[url_index] if len(node.args) > url_index else None

        if (
            not is_http_sink
            and isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Call)
        ):
            receiver_module, receiver_method = self._call_target(func.value.func)
            if (
                receiver_module in {"requests", "httpx"}
                and receiver_method in {"Session", "Client", "AsyncClient"}
                and method in {"get", "post", "put", "patch", "delete", "head", "options", "request"}
            ):
                is_http_sink = True
                url_index = 1 if method == "request" else 0
                url_expression = node.args[url_index] if len(node.args) > url_index else None
            elif receiver_module == "aiohttp" and receiver_method == "ClientSession" and method in {
                "get", "post", "put", "patch", "delete", "head", "options", "request"
            }:
                is_http_sink = True
                url_index = 1 if method == "request" else 0
                url_expression = node.args[url_index] if len(node.args) > url_index else None
            elif receiver_module == "urllib3" and receiver_method == "PoolManager" and method in {"request", "urlopen"}:
                is_http_sink = True
                url_expression = node.args[1] if len(node.args) > 1 else None
        if is_http_sink:
            for keyword in node.keywords:
                if keyword.arg in {"url", "uri", "host"}:
                    url_expression = keyword.value
                    break
            if url_expression is not None and self._contains_request_path(url_expression):
                self._flag(
                    node, "SSRF-001", SEV_HIGH,
                    "Une URL contrôlée par une donnée de requête est transmise à un client HTTP ; une requête vers un service interne ou une adresse non prévue est possible.",
                    "Appliquer une liste d'hôtes autorisés, valider le schéma et l'adresse résolue, bloquer les plages privées/métadonnées selon le besoin et contrôler les redirections.",
                )

        # Open redirect : une destination issue d'une requête est transmise à redirect().
        if (
            (module in {"flask", "django.shortcuts"} and method == "redirect")
            or (module == "django.http" and method == "HttpResponseRedirect")
            or (module in {"starlette.responses", "fastapi.responses"} and method == "RedirectResponse")
        ):
            destination = node.args[0] if node.args else None
            for keyword in node.keywords:
                if keyword.arg in {"location", "url"}:
                    destination = keyword.value
                    break
            local_route_builder = (
                isinstance(destination, ast.Call)
                and self._call_target(destination.func) in {
                    ("flask", "url_for"),
                    ("django.urls", "reverse"),
                }
            )
            if (
                destination is not None
                and not local_route_builder
                and self._contains_request_path(destination)
            ):
                self._flag(
                    node, "REDIR-001", SEV_MEDIUM,
                    "La destination d'une redirection dépend d'une donnée de requête ; un contrôle du seul netloc ne valide pas le schéma et peut laisser passer une destination dangereuse.",
                    "Pour une redirection relative, vérifier que scheme et netloc sont tous deux vides après parsing ; sinon, n'accepter que http/https et des hôtes explicitement autorisés avant la redirection.",
                )


    def _check_call_xml_cookie_command(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
        # XXE : activation explicite des entités générales ou paramétriques SAX.
        if method == "setFeature" and len(node.args) >= 2:
            feature, enabled = node.args[0], node.args[1]
            if (
                self._is_external_entity_feature(feature)
                and isinstance(enabled, ast.Constant)
                and enabled.value is True
            ):
                self._flag(
                    node, "XXE-001", SEV_HIGH,
                    "Le parseur XML active les entités externes SAX ; un document XML non fiable peut provoquer une lecture de ressources locales ou des requêtes externes.",
                    "Désactiver les entités externes et utiliser un parseur durci, par exemple defusedxml, pour traiter les documents non fiables.",
                )

        # XXE : options dangereuses déclarées directement dans XMLParser(...).
        if method in {"XMLParser", "XMLPullParser"} and module in {"lxml.etree", "etree"}:
            enabled_options = {"resolve_entities", "load_dtd"}
            if any(
                keyword.arg in enabled_options
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            ):
                self._flag(
                    node, "XXE-001", SEV_HIGH,
                    "Le parseur lxml active explicitement la résolution d'entités ou le chargement des DTD ; un XML non fiable peut accéder à des ressources locales ou externes.",
                    "Désactiver resolve_entities et load_dtd, activer no_network et utiliser defusedxml lorsque c'est possible.",
                )

        # Cookies d'authentification : les attributs Secure et HttpOnly doivent être explicites.
        if method == "set_cookie":
            cookie_key = node.args[0] if node.args else None
            secure = False
            httponly = False
            samesite_none = False
            for keyword in node.keywords:
                if keyword.arg in {"key", "name"}:
                    cookie_key = keyword.value
                elif keyword.arg == "secure":
                    secure = isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                elif keyword.arg == "httponly":
                    httponly = isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                elif keyword.arg == "samesite":
                    samesite_none = (
                        isinstance(keyword.value, ast.Constant)
                        and isinstance(keyword.value.value, str)
                        and keyword.value.value.lower() == "none"
                    )
            if isinstance(cookie_key, ast.Constant) and isinstance(cookie_key.value, str):
                cookie_name = cookie_key.value.lower()
                sensitive_cookie = any(
                    marker in cookie_name
                    for marker in ("session", "auth", "token", "userid", "user_id", "jwt", "admin", "access", "refresh")
                )
            elif isinstance(cookie_key, ast.Attribute):
                sensitive_cookie = cookie_key.attr.upper() in {"SESSION_COOKIE_NAME", "SESSION_COOKIE"}
            elif isinstance(cookie_key, ast.Name):
                sensitive_cookie = any(
                    marker in cookie_key.id.lower()
                    for marker in ("session", "auth", "token", "jwt", "access", "refresh")
                )
            else:
                sensitive_cookie = False
            if sensitive_cookie and samesite_none and not secure:
                self._flag(
                    node, "COOKIE-002", SEV_MEDIUM,
                    f"Le cookie sensible « {ast.unparse(cookie_key) if cookie_key is not None else 'inconnu'} » utilise SameSite=None sans Secure.",
                    "Définir secure=True lorsque SameSite=None est nécessaire ; sinon préférer SameSite=Lax ou Strict.",
                )
            if sensitive_cookie and (not secure or not httponly):
                missing = []
                if not secure:
                    missing.append("Secure")
                if not httponly:
                    missing.append("HttpOnly")
                self._flag(
                    node, "COOKIE-001", SEV_MEDIUM,
                    f"Le cookie sensible « {ast.unparse(cookie_key) if cookie_key is not None else 'inconnu'} » ne définit pas explicitement les attributs {' et '.join(missing)}.",
                    "Définir secure=True et httponly=True pour les cookies d'authentification, puis choisir un SameSite adapté (Lax ou Strict lorsque possible).",
                )

        if (
            isinstance(func, ast.Attribute)
            and func.attr == "save"
            and self._contains_uploaded_file(func.value)
            and node.args
            and self._contains_unsafe_upload_filename(node.args[0])
        ):
            self._flag(
                node, "UPLOAD-001", SEV_HIGH,
                "Un fichier téléversé est enregistré avec un nom fourni par l'utilisateur sans assainissement détecté.",
                "Appliquer werkzeug.utils.secure_filename() au nom, générer si possible un nom de stockage côté serveur et vérifier que le chemin final reste dans le répertoire autorisé.",
            )

        if method in SQL_SINKS:
            # DB-API, SQLAlchemy and local wrappers do not all use the same
            # parameter name for their SQL statement argument.
            arg = node.args[0] if node.args else next(
                (
                    keyword.value for keyword in node.keywords
                    if keyword.arg in {"sql", "query", "statement", "operation", "raw_query"}
                ),
                None,
            )
            kind = self._dynamic_sql_kind(arg) if arg is not None else None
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

        if module == "os" and method == "system":
            command = node.args[0] if node.args else None
            # Une chaîne littérale ne peut pas contenir de donnée contrôlée par
            # l'appelant ; conserver l'alerte pour les variables et expressions.
            if not (isinstance(command, ast.Constant) and isinstance(command.value, str)):
                self._flag(
                    node, "CMD-001", SEV_CRITICAL,
                    "os.system() exécute une commande shell dynamique : risque d'injection de commandes.",
                    "Préférer subprocess.run([...], shell=False) avec une liste d'arguments.",
                )

        if module == "subprocess" and method in {"run", "Popen", "call", "check_call", "check_output"}:
            shell_enabled = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            command = node.args[0] if node.args else next(
                (kw.value for kw in node.keywords if kw.arg == "args"),
                None,
            )
            # A fixed string cannot carry attacker-controlled shell metacharacters.
            # Keep conservative reporting for variables, expressions and unknown values.
            if shell_enabled and not (
                isinstance(command, ast.Constant) and isinstance(command.value, str)
            ):
                self._flag(
                    node, "CMD-002", SEV_HIGH,
                    "subprocess avec shell=True et commande dynamique : injection de commandes possible.",
                    "Garder shell=False et passer les arguments sous forme de liste.",
                )

        if (module == "os" and method == "popen") or (
            module == "asyncio" and method == "create_subprocess_shell"
        ):
            api_name = "os.popen()" if module == "os" else "asyncio.create_subprocess_shell()"
            self._flag(
                node, "CMD-003", SEV_HIGH,
                f"{api_name} lance une commande via un shell : risque d'injection de commandes.",
                "Éviter les API qui invoquent un shell ; préférer subprocess avec une liste d'arguments et shell=False.",
            )


    def _check_call_output_deserialization(self, node: ast.Call, func: ast.AST, module: str | None, method: str | None) -> None:
        # Reflected XSS: framework response objects generally serve strings as HTML.
        # JSON response helpers are intentionally excluded because their content type is JSON.
        response_sink = (
            (module == "django.http" and method == "HttpResponse")
            or (module == "flask" and method in {"Response", "make_response"})
            or (module in {"starlette.responses", "fastapi.responses"} and method == "HTMLResponse")
            or (
                module in {"starlette.responses", "fastapi.responses"}
                and method == "Response"
                and any(
                    keyword.arg == "media_type"
                    and isinstance(keyword.value, ast.Constant)
                    and isinstance(keyword.value.value, str)
                    and keyword.value.value.lower().startswith("text/html")
                    for keyword in node.keywords
                )
            )
        )
        if response_sink:
            response_body = node.args[0] if node.args else None
            for keyword in node.keywords:
                if keyword.arg in {"content", "response"}:
                    response_body = keyword.value
                    break
            response_type = next(
                (keyword.value for keyword in node.keywords if keyword.arg in {"content_type", "mimetype", "media_type"}),
                None,
            )
            explicit_non_html = (
                isinstance(response_type, ast.Constant)
                and isinstance(response_type.value, str)
                and (response_type.value.lower().startswith("text/plain")
                     or response_type.value.lower().startswith("application/json"))
            )
            if (
                response_body is not None
                and self._contains_unescaped_request_path(response_body)
                and not explicit_non_html
            ):
                self._flag(
                    node, "XSS-003", SEV_HIGH,
                    "Une donnée contrôlée par une requête est renvoyée directement dans une réponse susceptible d'être interprétée comme du HTML (XSS réfléchie).",
                    "Échapper le contenu avec html.escape() ou markupsafe.escape(), ou utiliser un template avec échappement automatique ; définir un type de contenu non HTML si la réponse n'est pas destinée à afficher du HTML.",
                )

        if method == "mark_safe":
            self._flag(
                node, "XSS-001", SEV_HIGH,
                "mark_safe() désactive l'échappement automatique : XSS possible si le contenu est dynamique.",
                "Échapper les données ; utiliser format_html() lorsque c'est adapté.",
            )

        if method == "Markup" and module in {"markupsafe", "markupsafe._speedups"}:
            self._flag(
                node, "XSS-001", SEV_HIGH,
                "Markup() marque le contenu comme HTML sûr et désactive son échappement ; une donnée non fiable peut provoquer une XSS.",
                "Ne pas envelopper de données non fiables dans Markup(). Utiliser markupsafe.escape() ou laisser l'échappement automatique actif.",
            )

        if method == "render_template_string":
            template_arg = node.args[0] if node.args else None
            is_static_template = (
                isinstance(template_arg, ast.Constant) and isinstance(template_arg.value, str)
            ) or (
                isinstance(template_arg, ast.Name) and template_arg.id in self.static_template_names
            )
            has_safe_filter = (
                isinstance(template_arg, ast.Constant)
                and isinstance(template_arg.value, str)
                and re.search(r"\|\s*safe\b", template_arg.value) is not None
            )
            if isinstance(template_arg, ast.Name) and template_arg.id in self.static_template_names:
                has_safe_filter = template_arg.id in self.unsafe_template_names
            if not is_static_template or has_safe_filter:
                message = (
                    "Filtre |safe dans un modèle : contenu potentiellement non échappé (XSS)."
                    if has_safe_filter else
                    "Modèle de render_template_string() construit dynamiquement : injection de template (SSTI) possible."
                )
                self._flag(
                    node, "XSS-002", SEV_HIGH, message,
                    "Utiliser render_template() avec un fichier de template statique ; ne jamais construire le modèle à partir de données non fiables ni désactiver l'échappement.",
                )

        # Jinja2 n'active pas automatiquement l'échappement HTML lorsqu'il
        # est utilisé directement : une configuration explicitement désactivée
        # doit donc être signalée, y compris avec l'environnement sandboxé.
        if module in {"jinja2", "jinja2.environment", "jinja2.sandbox"} and method in {
            "Environment", "SandboxedEnvironment", "NativeEnvironment"
        }:
            autoescape = next(
                (keyword.value for keyword in node.keywords if keyword.arg == "autoescape"),
                None,
            )
            if isinstance(autoescape, ast.Constant) and autoescape.value is False:
                self._flag(
                    node, "XSS-010", SEV_MEDIUM,
                    "L'environnement Jinja2 désactive explicitement l'auto-échappement HTML.",
                    "Activer autoescape=True ou utiliser select_autoescape pour les templates HTML/XML.",
                )

        if module == "yaml" and method in {"load", "load_all", "unsafe_load", "unsafe_load_all"}:
            safe_loader_names = {("yaml", "SafeLoader"), ("yaml", "CSafeLoader")}
            is_safe = any(
                keyword.arg == "Loader"
                and self._call_target(keyword.value) in safe_loader_names
                for keyword in node.keywords
            )
            if method in {"unsafe_load", "unsafe_load_all"} or not is_safe:
                self._flag(
                    node, "DESER-001", SEV_HIGH,
                    "Chargement YAML avec un chargeur non sûr ou sans Loader sûr : un document malveillant peut provoquer une désérialisation dangereuse.",
                    "Utiliser yaml.safe_load() ou yaml.load(..., Loader=yaml.SafeLoader).",
                )

        # tempfile.mktemp() only chooses a name; it does not create the file.
        # Another process can claim the path before the caller opens it.
        if module == "tempfile" and method == "mktemp":
            self._flag(
                node, "TMP-001", SEV_MEDIUM,
                "tempfile.mktemp() crée un nom temporaire sans réserver le fichier : une course peut permettre une substitution ou un accès à un fichier inattendu.",
                "Utiliser tempfile.mkstemp() ou tempfile.NamedTemporaryFile() afin de créer le fichier de manière atomique.",
            )

        # Désérialiseurs compatibles pickle : leurs formats peuvent exécuter du
        # code lors du chargement d'un contenu contrôlé par un tiers.
        unsafe_deserializers = {
            "pickle": {"load", "loads"},
            "marshal": {"load", "loads"},
            "dill": {"load", "loads"},
            "cloudpickle": {"load", "loads"},
            "joblib": {"load"},
            "shelve": {"open"},
            # jsonpickle peut reconstruire des objets Python arbitraires ;
            # son décodeur ne doit pas recevoir de données non fiables.
            "jsonpickle": {"decode"},
        }
        if module in unsafe_deserializers and method in unsafe_deserializers[module]:
            api = f"{module}.{method}()"
            self._flag(
                node, "DESER-002", SEV_HIGH,
                f"{api} charge un format de sérialisation non sûr : un fichier ou flux malveillant peut provoquer l'exécution de code.",
                "Ne charger que des données provenant d'une source de confiance ; préférer JSON ou un format de données sans exécution d'objets.",
            )

        # PyTorch : weights_only=True limite le chargement aux tenseurs et types
        # autorisés. Sans cette option, le comportement dépend de la version.
        if module == "torch" and method == "load":
            weights_only = next(
                (keyword.value for keyword in node.keywords if keyword.arg == "weights_only"),
                None,
            )
            if not (isinstance(weights_only, ast.Constant) and weights_only.value is True):
                self._flag(
                    node, "DESER-002", SEV_HIGH,
                    "torch.load() peut désérialiser des objets Python et exécuter du code lorsque weights_only n'est pas activé explicitement.",
                    "Utiliser torch.load(..., weights_only=True) lorsque le format du modèle le permet et ne charger que des fichiers de confiance.",
                )

        # NumPy autorise le pickle uniquement lorsque allow_pickle=True est activé.
        if module == "numpy" and method == "load":
            allow_pickle = next(
                (keyword.value for keyword in node.keywords if keyword.arg == "allow_pickle"),
                None,
            )
            if isinstance(allow_pickle, ast.Constant) and allow_pickle.value is True:
                self._flag(
                    node, "DESER-002", SEV_HIGH,
                    "numpy.load(..., allow_pickle=True) active le chargement d'objets pickle non sûrs.",
                    "Utiliser allow_pickle=False et ne charger que des tableaux provenant de sources de confiance.",
                )

        for kw in node.keywords:
            if (
                kw.arg and SECRET_NAMES.fullmatch(kw.arg)
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
                and len(kw.value.value) >= 4
                and not re.match(r"https?://", kw.value.value)
            ):
                self._flag(
                    node, "SEC-001", SEV_CRITICAL,
                    f"Secret codé en dur dans l'argument « {kw.arg} ».",
                    "Déplacer le secret dans une variable d'environnement.",
                )
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self._flag(
                    node, "TLS-001", SEV_HIGH,
                    "verify=False désactive la vérification du certificat TLS.",
                    "Garder verify=True et configurer correctement les certificats si nécessaire.",
                )
            is_config_update = (
                isinstance(func, ast.Attribute)
                and func.attr == "update"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "config"
            )
            if (
                kw.arg in {"debug", "DEBUG"}
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                and (method == "run" or is_config_update)
            ):
                self._flag(
                    node, "CFG-001", SEV_MEDIUM,
                    "Le mode debug est explicitement activé ; cela peut exposer des informations sensibles si cette configuration est utilisée en production.",
                    "Désactiver DEBUG dans les paramètres de production et vérifier la configuration effective au déploiement.",
                )

        # ssl._create_unverified_context disables certificate and hostname checks.
        if module == "ssl" and method == "_create_unverified_context":
            self._flag(
                node, "TLS-002", SEV_HIGH,
                "Création d'un contexte SSL sans vérification des certificats : l'identité du serveur distant n'est pas authentifiée.",
                "Utiliser ssl.create_default_context() et conserver la vérification des certificats et des noms d'hôte.",
            )

        if module is None and isinstance(func, ast.Name) and method in {"eval", "exec"}:
            self._flag(
                node, "EVAL-001" if method == "eval" else "EVAL-002", SEV_HIGH,
                f"Utilisation de {method}() : exécution de code potentiellement arbitraire.",
                "Supprimer eval/exec ; utiliser ast.literal_eval() pour les données simples.",
            )


    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        func = node.func
        module, method = self._call_target(func)
        self._analyze_instance_method(node)
        self._check_call_crypto_archive(node, func, module, method)
        self._check_call_data_flow_network(node, func, module, method)
        self._check_call_xml_cookie_command(node, func, module, method)
        self._check_call_output_deserialization(node, func, module, method)
        self.generic_visit(node)

def scan_python_file(
    path: Path,
    result: ScanResult,
    external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None = None,
) -> None:
    finding_start = len(result.findings)
    try:
        source = path.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(source, filename=str(path))
        _Visitor(str(path), result, external_function_taint_summaries).visit(tree)
    except (SyntaxError, UnicodeError, RecursionError, MemoryError) as exc:
        # Un fichier pathologique ne doit ni interrompre le projet ni laisser
        # des résultats partiels qui pourraient être pris pour une analyse complète.
        del result.findings[finding_start:]
        result.add(
            str(path), getattr(exc, "lineno", 0) or 0, "PARSE-001", SEV_INFO,
            "Fichier non analysable (syntaxe, encodage ou limites de ressources).", "-",
        )
    except OSError:
        del result.findings[finding_start:]
        result.add(
            str(path), 0, "SCAN-IO-001", SEV_INFO,
            "Fichier Python inaccessible ; son contenu n'a pas pu être analysé.",
            "Vérifier les droits de lecture et relancer l'analyse.",
        )


def scan_template_file(path: Path, result: ScanResult) -> None:
    """Détecte quelques motifs XSS simples dans les templates HTML."""
    try:
        content = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return
    unsafe_template_patterns = (
        re.compile(r"\{\{.*\|\s*safe\b", re.IGNORECASE),
        re.compile(r"\{%[-+]?\s*filter\s+safe\s*[-+]?%\}", re.IGNORECASE),
        re.compile(r"\{%[-+]?\s*autoescape\s+false\s*[-+]?%\}", re.IGNORECASE),
    )
    for line_number, line in enumerate(content.splitlines(), start=1):
        if any(pattern.search(line) for pattern in unsafe_template_patterns):
            result.add(
                str(path), line_number, "XSS-010", SEV_MEDIUM,
                "Le template désactive l'échappement HTML ou marque explicitement un contenu comme sûr (XSS possible).",
                "Conserver l'auto-échappement et retirer |safe / le filtre safe, sauf pour du HTML de confiance assaini avec une bibliothèque adaptée.",
            )


CONFIG_SECRET_LINE = re.compile(
    r"""^\s*(?:export\s+)?(?P<key>"[^"]+"|'[^']+'|[A-Za-z_][A-Za-z0-9_-]*)\s*(?P<separator>=|:)\s*(?P<value>.*?)\s*$"""
)
PLACEHOLDER_SECRET = re.compile(
    r"^(?:your[_ -].*|change[_ -]?me|replace[_ -].*|placeholder|example|<.*>|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)$",
    re.IGNORECASE,
)


def _config_secret_value(raw_value: str) -> str | None:
    """Retourne une valeur de secret exploitable, sans commentaires ni placeholders."""
    value = raw_value.strip().rstrip(",").strip()
    if not value:
        return None
    if value.startswith(('"', "'")):
        quote = value[0]
        end = value.rfind(quote)
        if end <= 0:
            return None
        value = value[1:end]
    else:
        value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    if len(value) < 4 or value.lower() in {"null", "none", "true", "false"}:
        return None
    if re.match(r"https?://", value, re.IGNORECASE) or PLACEHOLDER_SECRET.fullmatch(value):
        return None
    return value


def scan_config_file(path: Path, result: ScanResult) -> None:
    """Recherche les secrets évidents dans .env, YAML et JSON sans exécuter le contenu."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    is_env = path.name.startswith(".env") or path.suffix.lower() == ".env"
    is_json = path.suffix.lower() == ".json"
    json_pair = re.compile(r'"(?P<key>[^"\\]+)"\s*:\s*(?P<value>"(?:\\.|[^"\\])*")')
    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        if is_json:
            for match in json_pair.finditer(line):
                key = match.group("key")
                if _has_database_url_credentials(match.group("value")):
                    result.add(
                        str(path), line_number, "SEC-002", SEV_CRITICAL,
                        "Identifiants intégrés en clair dans une URL de base de données.",
                        "Retirer les identifiants de l'URL codée en dur et les charger depuis une variable d'environnement ou un gestionnaire de secrets.",
                    )
                if SECRET_NAMES.fullmatch(key) and _config_secret_value(match.group("value")) is not None:
                    result.add(
                        str(path), line_number, "SEC-001", SEV_CRITICAL,
                        f"Secret potentiellement codé en dur dans le fichier de configuration (« {key} »).",
                        "Remplacer cette valeur par une variable d'environnement ou un gestionnaire de secrets.",
                    )
            continue
        match = CONFIG_SECRET_LINE.match(line)
        if not match:
            continue
        key = match.group("key").strip("\"'")
        separator = match.group("separator")
        if (is_env and separator != "=") or (not is_env and separator != ":"):
            continue
        if _has_database_url_credentials(match.group("value")):
            result.add(
                str(path), line_number, "SEC-002", SEV_CRITICAL,
                "Identifiants intégrés en clair dans une URL de base de données.",
                "Retirer les identifiants de l'URL codée en dur et les charger depuis une variable d'environnement ou un gestionnaire de secrets.",
            )
        if not SECRET_NAMES.fullmatch(key):
            continue
        if _config_secret_value(match.group("value")) is None:
            continue
        result.add(
            str(path), line_number, "SEC-001", SEV_CRITICAL,
            f"Secret potentiellement codé en dur dans le fichier de configuration (« {key} »).",
            "Remplacer cette valeur par une variable d'environnement ou un gestionnaire de secrets.",
        )


def _flask_upload_size_limit_status(path: Path) -> tuple[bool, bool, int | None]:
    """Retourne si le fichier contient un upload Flask et une limite applicative."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
    except (SyntaxError, UnicodeError, OSError):
        return False, False, None

    has_upload = any(
        isinstance(node, ast.Attribute)
        and node.attr == "files"
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
        for node in ast.walk(tree)
    )
    def is_disabled(value: ast.AST | None) -> bool:
        return isinstance(value, ast.Constant) and (
            value.value is None
            or isinstance(value.value, bool)
            or (isinstance(value.value, (int, float)) and value.value <= 0)
        )

    limit_declared = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                is_named_setting = isinstance(target, ast.Name) and target.id == "MAX_CONTENT_LENGTH"
                is_config_key = (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Attribute)
                    and target.value.attr == "config"
                    and isinstance(target.slice, ast.Constant)
                    and target.slice.value == "MAX_CONTENT_LENGTH"
                )
                is_attribute_setting = isinstance(target, ast.Attribute) and target.attr == "MAX_CONTENT_LENGTH"
                if is_named_setting or is_config_key or is_attribute_setting:
                    if not is_disabled(value):
                        limit_declared = True
        elif isinstance(node, ast.Call):
            func = node.func
            is_config_update = (
                isinstance(func, ast.Attribute)
                and func.attr == "update"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr == "config"
            )
            if is_config_update:
                for keyword in node.keywords:
                    if keyword.arg == "MAX_CONTENT_LENGTH" and not is_disabled(keyword.value):
                        limit_declared = True
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "MAX_CONTENT_LENGTH"
                    and not is_disabled(value)
                ):
                    limit_declared = True

    upload_nodes = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr == "files"
        and isinstance(node.value, ast.Name)
        and node.value.id == "request"
    ]
    first_line = min((getattr(node, "lineno", 1) for node in upload_nodes), default=1)
    return has_upload, limit_declared, first_line if has_upload else None



def scan_directory(root: Path) -> ScanResult:
    """Analyse un fichier unique ou récursivement un répertoire."""
    result = ScanResult()
    root = Path(root)
    # Refuser explicitement une racine symbolique : elle peut rediriger
    # l'analyse vers un fichier ou un répertoire extérieur au périmètre choisi.
    if root.is_symlink() or not root.exists():
        return result

    directory_scan = root.is_dir()
    paths = [root] if root.is_file() else sorted(root.rglob("*"))
    python_paths = []
    for path in paths:
        if directory_scan and path.is_symlink():
            continue
        if not path.is_file():
            continue
        parts = {part.lower() for part in path.parts}
        if parts.intersection({
            ".git", "node_modules", "venv", ".venv", "__pycache__",
            ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
            ".cache", ".eggs", "build", "dist",
        }):
            continue
        if path.suffix.lower() == ".py":
            python_paths.append(path)
        elif path.suffix.lower() in {".html", ".htm", ".jinja", ".jinja2", ".j2"}:
            scan_template_file(path, result)
        elif (
            path.name.startswith(".env")
            or path.suffix.lower() in {".env", ".yaml", ".yml", ".json"}
        ):
            scan_config_file(path, result)

    # Premier passage : calcule les résumés de fonctions pour chaque module.
    # Deuxième passage : applique ces résumés aux appels importés du projet.
    external_summaries: dict[tuple[str, str], list[dict[str, object]]] = {}
    for python_path in python_paths:
        relative = python_path.relative_to(root) if directory_scan else Path(python_path.name)
        module_name = ".".join(relative.with_suffix("").parts)
        if module_name.endswith(".__init__"):
            module_name = module_name[:-9]
        try:
            tree = ast.parse(
                python_path.read_text(encoding="utf-8-sig", errors="replace"),
                filename=str(python_path),
            )
        except (SyntaxError, UnicodeError, OSError, RecursionError, MemoryError):
            continue
        summary_visitor = _Visitor(str(python_path), ScanResult())
        try:
            summary_visitor.visit(tree)
        except (RecursionError, MemoryError):
            # Le passage de résumé est facultatif : le passage principal
            # signalera proprement PARSE-001 pour ce fichier.
            continue
        for function_name, summaries in summary_visitor.function_taint_summaries.items():
            external_summaries[(module_name, function_name)] = summaries

    for python_path in python_paths:
        scan_python_file(python_path, result, external_summaries)

    # Une limite Flask peut être définie dans un autre module du projet.
    # On vérifie donc l'ensemble des fichiers Python analysés avant de signaler.
    upload_location = None
    has_size_limit = False
    for python_path in python_paths:
        has_upload, limit_declared, upload_line = _flask_upload_size_limit_status(python_path)
        if has_upload and upload_line is not None and upload_location is None:
            upload_location = (python_path, upload_line)
        if limit_declared:
            has_size_limit = True

    if upload_location is not None and not has_size_limit:
        upload_path, upload_line = upload_location
        result.add(
            str(upload_path), upload_line, "UPLOAD-003", SEV_INFO,
            "Aucune déclaration de limite Flask MAX_CONTENT_LENGTH n'a été repérée dans les fichiers Python analysés pour ce téléversement.",
            "Définir une limite positive avec app.config['MAX_CONTENT_LENGTH'] (par exemple en octets) et appliquer également une limite au niveau du serveur ou du proxy. Une protection externe peut déjà exister ; vérifiez la configuration complète du déploiement.",
        )
    return result
