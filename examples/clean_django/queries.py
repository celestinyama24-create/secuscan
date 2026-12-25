"""Representative safe Django ORM query patterns."""

from django.db.models import Q


def find_products(Product, search_term: str, category_id: int):
    # ORM parameters are values, not SQL fragments.
    return Product.objects.filter(
        Q(name__icontains=search_term) & Q(category_id=category_id)
    ).order_by("name")


def find_recent_orders(Order, customer_id: int):
    return Order.objects.filter(customer_id=customer_id).order_by("-created_at")[:25]
