"""Structural checks for the intentionally vulnerable/safe IDOR benchmark corpus."""
import ast
from pathlib import Path

from secuscan.scanner import scan_directory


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
    assert "is_public=True" in source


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



def test_scanner_reports_candidates_in_vulnerable_access_control_fixtures():
    for framework, filename in (
        ("flask", "vulnerable.py"),
        ("django", "vulnerable.py"),
    ):
        result = scan_directory(ROOT / framework / filename)
        candidates = [finding for finding in result.findings if finding.rule == "IDOR-001"]
        assert candidates, f"No IDOR candidate reported for {framework}/{filename}"


def test_scanner_does_not_report_safe_or_public_access_control_fixtures():
    for framework, filename in (
        ("flask", "safe.py"),
        ("django", "safe.py"),
    ):
        result = scan_directory(ROOT / framework / filename)
        candidates = [finding for finding in result.findings if finding.rule == "IDOR-001"]
        assert not candidates, f"Unexpected IDOR candidate for {framework}/{filename}"


def test_scanner_skips_access_control_functions_with_branching_or_custom_guards(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    if can_access(document):\n"
        "        return JsonResponse({'id': document.id})\n"
        "    return JsonResponse({'error': 'forbidden'}, status=403)\n"
        "\n"
        "def delegated(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    authorize(document)\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_request_get_is_not_mistaken_for_an_orm_lookup(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def home():\n"
        "    display_name = request.args.get('name', 'visitor')\n"
        "    return render_template('hello.html', display_name=display_name)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_scanner_accepts_a_dominating_denial_guard_for_object_access(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    if not can_access(document):\n"
        "        abort(403)\n"
        "    return JsonResponse({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_scanner_does_not_accept_an_authorization_guard_after_the_sink(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "def view(document_id):\n"
        "    document = Document.objects.get(pk=document_id)\n"
        "    document.title = 'changed'\n"
        "    if not can_access(document):\n"
        "        abort(403)\n"
        "    return response\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_guarded_flask_and_django_fixtures_are_not_reported_as_idor():
    for framework in ("flask", "django"):
        path = ROOT / framework / "guarded.py"
        result = scan_directory(path)
        candidates = [finding for finding in result.findings if finding.rule == "IDOR-001"]
        assert not candidates, f"Unexpected IDOR candidate for guarded {framework} fixture"



def test_flask_sqlalchemy_get_or_404_with_route_id_is_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/documents/<document_id>')\n"
        "def read_document(document_id):\n"
        "    document = db.get_or_404(Document, document_id)\n"
        "    return jsonify({'id': document.id, 'title': document.title})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_flask_sqlalchemy_first_or_404_with_route_id_is_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/documents/<document_id>')\n"
        "def read_document(document_id):\n"
        "    document = db.first_or_404(\n"
        "        sa.select(Document).where(Document.id == document_id)\n"
        "    )\n"
        "    return jsonify({'id': document.id})\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_flask_sqlalchemy_username_lookup_is_not_assumed_to_be_idor(tmp_path):
    # A public profile lookup by username is not automatically an IDOR.
    # The narrow rule tracks explicit object-ID parameter names only.
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/user/<username>')\n"
        "def public_profile(username):\n"
        "    user = db.first_or_404(\n"
        "        sa.select(User).where(User.username == username)\n"
        "    )\n"
        "    return render_template('profile.html', user=user)\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert not [finding for finding in result.findings if finding.rule == "IDOR-001"]



def test_flask_sqlalchemy_get_or_404_with_generic_id_parameter_is_reported(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        "@bp.route('/documents/<int:id>')\\n"
        "def read_document(id):\\n"
        "    document = db.get_or_404(Document, id)\\n"
        "    return jsonify({'id': document.id})\\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]


def test_django_lookup_with_generic_pk_parameter_is_reported(tmp_path):
    source = tmp_path / "views.py"
    source.write_text(
        "def read_document(pk):\\n"
        "    document = Document.objects.get(pk=pk)\\n"
        "    return JsonResponse({'id': document.id})\\n",
        encoding="utf-8",
    )
    result = scan_directory(source)
    assert [finding for finding in result.findings if finding.rule == "IDOR-001"]
