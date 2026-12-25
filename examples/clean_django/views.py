"""Example Django view using ordinary safe request and template patterns."""

from django.shortcuts import render
from django.views.decorators.http import require_GET


@require_GET
def greeting(request):
    display_name = request.GET.get("name", "visitor")
    return render(request, "greeting.html", {"display_name": display_name})
