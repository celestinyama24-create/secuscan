"""Structural checks for the intentionally vulnerable/safe IDOR benchmark corpus."""
import ast
from pathlib import Path


ROOT = Path(__file__).parents[1] / "examples" / "access_control"


def _source(framework: str, filename: str) -> str:
    return (ROOT / framework / filename).read_text(encoding="utf-8")


def test_access_control_benchmark_fixtures_are_valid_python():
    for path in ROOT.rglob("*.py"):
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_flask_vulnerable_fixture_contains_unscoped_lookup_and_response():
    tree = ast.parse(_source("flask", "vulnerable.py"))
    calls = [
        (
            node.func.attr
            if isinstance(node.func, ast.Attribute)
            else node.func.id
        )
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, (ast.Attribute, ast.Name))
    ]
    assert "get" in calls
    assert "jsonify" in calls
    assert "save" in calls


def test_flask_safe_fixture_contains_owner_scoping_and_public_endpoint():
    source = _source("flask", "safe.py")
    assert "owner_id=current_user.id" in source
    assert "def read_public_catalogue_item" in source
    assert "CatalogueItem.query.get_or_404" in source


def test_django_vulnerable_fixture_contains_unscoped_object_retrieval():
    source = _source("django", "vulnerable.py")
    assert "get_object_or_404(Document, pk=document_id)" in source
    assert "Document.objects.get(pk=document_id)" in source
    assert "document.delete()" in source


def test_django_safe_fixture_contains_owner_and_permission_guards():
    source = _source("django", "safe.py")
    assert "owner=request.user" in source
    assert "request.user.has_perm" in source
    assert "is_public=True" in source
