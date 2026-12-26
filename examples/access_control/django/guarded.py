"""Django-style example protected by a simple object-level permission guard."""
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404


def document_detail(request, document_id):
    document = get_object_or_404(Document, pk=document_id)
    if not request.user.has_perm("documents.view_document", document):
        raise PermissionDenied
    return JsonResponse({"id": document.pk, "body": document.body})
