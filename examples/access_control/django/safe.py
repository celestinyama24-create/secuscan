"""Intentionally safe Django-style examples for the SecuScan benchmark."""
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.contrib.auth.decorators import login_required


@login_required
def document_detail(request, document_id):
    document = get_object_or_404(
        Document, pk=document_id, owner=request.user
    )
    return JsonResponse({"id": document.pk, "body": document.body})


@login_required
def edit_document(request, document_id):
    document = get_object_or_404(
        Document, pk=document_id, owner=request.user
    )
    if not request.user.has_perm("documents.change_document", document):
        return JsonResponse({"error": "forbidden"}, status=403)
    document.title = request.POST["title"]
    document.save()
    return JsonResponse({"updated": True})


def public_catalogue_item(request, item_id):
    # This endpoint intentionally exposes public catalogue information.
    item = get_object_or_404(CatalogueItem, pk=item_id, is_public=True)
    return JsonResponse({"id": item.pk, "label": item.label})
