"""Tests des constantes de gravité partagées."""

from secuscan.scanner import (
    SEV_CRITICAL,
    SEV_HIGH,
    SEV_INFO,
    SEV_LOW,
    SEV_MEDIUM,
)
from secuscan.severity import SEVERITY_ORDER


def test_severity_order_is_centralized_and_highest_first():
    assert SEVERITY_ORDER == (
        SEV_CRITICAL,
        SEV_HIGH,
        SEV_MEDIUM,
        SEV_LOW,
        SEV_INFO,
    )
