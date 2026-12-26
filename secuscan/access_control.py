"""Conservative, function-local access-control candidate checks.

This is deliberately not a general IDOR proof. It only reports straight-line
functions where a request-derived identifier selects an ORM object that is
returned or mutated, without a recognized owner scope or explicit permission
check in the same function.
"""
from __future__ import annotations

import ast


_ID_SUFFIXES = ("_id", "_pk")
_OWNER_KEYS = {
    "owner", "owner_id", "user", "user_id", "created_by",
    "account_id", "tenant_id",
}
_AUTH_CALLS = {
    "has_perm", "has_permission", "check_permission", "authorize",
    "ensure_access", "can_access", "is_authorized",
}
_LOOKUP_METHODS = {"get", "get_or_404", "first", "first_or_404"}
_MUTATION_METHODS = {"save", "delete", "update", "bulk_update"}


def _name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    return None


def _contains_request_input(node: ast.AST, tainted_names: set[str]) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Name) and item.id in tainted_names:
            return True
        if isinstance(item, ast.Attribute) and item.attr in {
            "args", "form", "values", "GET", "POST", "query_params",
            "view_args", "params", "data",
        } and isinstance(item.value, ast.Name) and item.value.id == "request":
            return True
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute):
            if item.func.attr in {"get", "getlist"} and any(
                isinstance(child, ast.Attribute)
                and child.attr in {"args", "form", "GET", "POST", "query_params", "view_args"}
                for child in ast.walk(item.func.value)
            ):
                return True
    return False


def _is_owner_scoped(call: ast.Call) -> bool:
    for item in ast.walk(call):
        if isinstance(item, ast.Call):
            if any(keyword.arg in _OWNER_KEYS for keyword in item.keywords):
                return True
            if any(
                keyword.arg in {"is_public", "public"}
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in item.keywords
            ):
                return True
    return False


def _lookup_call(node: ast.Call) -> bool:
    if isinstance(node.func, ast.Name):
        return node.func.id == "get_object_or_404"
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in _LOOKUP_METHODS:
        return False
    # Flask-SQLAlchemy exposes these two ORM lookup helpers directly on db.
    # Keep the exception narrow: request.args.get()/dict.get() must never
    # become an ORM lookup merely because their method is named "get".
    if (
        isinstance(node.func.value, ast.Name)
        and node.func.value.id == "db"
        and node.func.attr in {"get_or_404", "first_or_404"}
    ):
        return True
    # Other supported lookups must be visibly rooted in a common
    # Django/SQLAlchemy manager or query object.
    return any(
        isinstance(item, ast.Attribute) and item.attr in {"query", "objects"}
        for item in ast.walk(node.func.value)
    )


def _authorization_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and (
        (isinstance(node.func, ast.Attribute) and node.func.attr in _AUTH_CALLS)
        or (isinstance(node.func, ast.Name) and node.func.id in _AUTH_CALLS)
    )


def _terminates_guard_body(statements: list[ast.stmt]) -> bool:
    # The denial branch must terminate before execution can reach the sink.
    for statement in statements:
        if isinstance(statement, (ast.Return, ast.Raise)):
            return True
        if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            if isinstance(statement.value.func, ast.Name) and statement.value.func.id in {
                "abort", "deny", "forbidden",
            }:
                return True
    return False


def _is_dominating_authorization_guard(item: ast.If) -> bool:
    # Support only: if not permission_check(...): return/raise/abort(...)
    # More complex branches remain outside the rule's confidence boundary.
    test = item.test
    return (
        isinstance(test, ast.UnaryOp)
        and isinstance(test.op, ast.Not)
        and _authorization_call(test.operand)
        and _terminates_guard_body(item.body)
        and not item.orelse
    )


def _function_has_unsupported_control_flow(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.If):
            if not _is_dominating_authorization_guard(item):
                return True
        elif isinstance(item, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.Match, ast.With)):
            return True
    return False


def _function_has_authorization_call(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    # A standalone/custom authorization call is treated as unresolved and suppresses
    # a confident finding. Validated dominating guards are handled explicitly above.
    guarded_calls = {
        id(item.test.operand)
        for item in ast.walk(node)
        if isinstance(item, ast.If) and _is_dominating_authorization_guard(item)
    }
    for item in ast.walk(node):
        if _authorization_call(item) and id(item) not in guarded_calls:
            return True
    return False


def _function_access_findings(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    filename: str,
) -> list[tuple[int, str, str, str, str, str]]:
    if _function_has_unsupported_control_flow(node) or _function_has_authorization_call(node):
        return []

    tainted_names = {
        arg.arg for arg in (
            list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        )
        if arg.arg.lower() in {"id", "pk"} or arg.arg.lower().endswith(_ID_SUFFIXES)
    }
    object_names: dict[str, ast.Call] = {}
    findings = []

    # Straight-line assignments only: no inferred state across branches.
    for statement in node.body:
        if isinstance(statement, ast.Assign):
            targets = [target for target in statement.targets if isinstance(target, ast.Name)]
            value = statement.value
            if isinstance(value, ast.Call) and _lookup_call(value):
                if _contains_request_input(value, tainted_names) and not _is_owner_scoped(value):
                    for target in targets:
                        object_names[target.id] = value
            elif isinstance(value, ast.Name) and value.id in object_names:
                for target in targets:
                    object_names[target.id] = object_names[value.id]
            elif targets:
                for target in targets:
                    object_names.pop(target.id, None)

            # Propagate direct request values into local aliases.
            for target in targets:
                if _contains_request_input(value, tainted_names):
                    tainted_names.add(target.id)

        elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            if isinstance(statement.value, ast.Call) and _lookup_call(statement.value):
                if _contains_request_input(statement.value, tainted_names) and not _is_owner_scoped(statement.value):
                    object_names[statement.target.id] = statement.value
            elif statement.value is not None and _contains_request_input(statement.value, tainted_names):
                tainted_names.add(statement.target.id)

    if not object_names:
        return []

    # Any use in a returned expression or object mutation is a relevant sink.
    guards = [
        item for item in ast.walk(node)
        if isinstance(item, ast.If) and _is_dominating_authorization_guard(item)
    ]
    for object_name, lookup in object_names.items():
        exposed = False
        sink_line = None
        for statement in node.body:
            for item in ast.walk(statement):
                if isinstance(item, ast.Return) and item.value is not None and any(
                    isinstance(child, ast.Name) and child.id == object_name
                    for child in ast.walk(item.value)
                ):
                    exposed = True
                    sink_line = min(sink_line or item.lineno, item.lineno)
                elif isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute):
                    if item.func.attr in _MUTATION_METHODS and isinstance(item.func.value, ast.Name) and item.func.value.id == object_name:
                        exposed = True
                        sink_line = min(sink_line or item.lineno, item.lineno)
                elif isinstance(item, ast.Assign):
                    if any(
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == object_name
                        for target in item.targets
                    ):
                        exposed = True
                        sink_line = min(sink_line or item.lineno, item.lineno)
                elif isinstance(item, ast.AnnAssign):
                    if (
                        isinstance(item.target, ast.Attribute)
                        and isinstance(item.target.value, ast.Name)
                        and item.target.value.id == object_name
                    ):
                        exposed = True
                        sink_line = min(sink_line or item.lineno, item.lineno)
        protected = sink_line is not None and any(
            lookup.lineno < guard.lineno < sink_line for guard in guards
        )
        if exposed and not protected:
            findings.append((
                getattr(lookup, "lineno", getattr(node, "lineno", 0)),
                "IDOR-001",
                "moyenne",
                "Accès à un objet potentiellement contrôlé par l’identifiant fourni, sans contrôle de propriété reconnu dans cette fonction.",
                "Vérifier l’autorisation au niveau de l’objet : limiter la requête au propriétaire/tenant courant ou appliquer un contrôle de permission avant toute lecture ou modification.",
            ))
    return findings


def scan_access_control(tree: ast.Module, filename: str, result) -> None:
    """Append narrowly scoped potential object-level authorization findings."""
    class FunctionCollector(ast.NodeVisitor):
        def __init__(self):
            self.functions = []

        def visit_FunctionDef(self, node):
            self.functions.append(node)
            # Do not analyze nested functions as part of the outer function.
            for statement in node.body:
                if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    self.visit(statement)

        def visit_AsyncFunctionDef(self, node):
            self.visit_FunctionDef(node)

        def visit_Lambda(self, node):
            return

    collector = FunctionCollector()
    collector.visit(tree)
    for function in collector.functions:
        for line, rule, severity, message, fix in _function_access_findings(function, filename):
            result.add(filename, line, rule, severity, message, fix)
