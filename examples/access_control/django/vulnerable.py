"""Intentionally vulnerable Django-style examples for the SecuScan benchmark.

Do not deploy this fixture. It demonstrates missing object-level authorization.
"""
from django.http import JsonResponse
from django.shortcuts import get_object_or_404


def document_detail(request, document_id):
    # Authentication is not checked and the object is not owner-scoped.
    document = get_object_or_404(Document, pk=document_id)
    return JsonResponse({"id": document.pk, "body": document.body})


def delete_document(request, document_id):
    # A direct identifier lookup is followed by a destructive operation.
    document = Document.objects.get(pk=document_id)
    document.delete()
    return JsonResponse({"deleted": True})
