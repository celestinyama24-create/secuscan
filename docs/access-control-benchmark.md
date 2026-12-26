# Access-control / IDOR benchmark corpus

## Purpose

This corpus gives SecuScan paired, intentionally vulnerable and intentionally safe
Flask- and Django-style examples. It is a controlled regression benchmark for the experimental `IDOR-001` candidate heuristic, not a claim of general IDOR coverage.

**Never deploy the vulnerable examples.** They are deliberately insecure static
fixtures and do not include a runnable application or real data.

## Corpus matrix

| Framework | Vulnerable examples | Safe examples |
|---|---|---|
| Flask | Unscoped profile read; unscoped profile update | Owner-scoped profile read/update; public catalogue read; simple dominating object guard |
| Django | Unscoped document read; unscoped document deletion | Owner-scoped document read/update; explicit object permission; public catalogue read; simple dominating permission guard |

## Current expected interpretation

The benchmark asserts that the vulnerable fixtures produce `IDOR-001`, while owner-scoped, public, and simple dominating-guard fixtures do not. This validates only these controlled patterns. It does not establish that arbitrary IDORs are detected or that unflagged code is safe.

The safe examples are equally important: a future detector must not flag owner-scoped
queries, explicit object permission checks, or intentionally public catalogue data
merely because they contain object identifiers or lack an authentication decorator.

## Validation

- `tests/test_access_control_fixtures.py` parses every fixture as Python and checks
  that the vulnerable and safe examples retain their intended structural properties.
- The GitHub Actions workflow scans all six fixture files, stores JSON reports, and
  publishes finding counts. It asserts positive findings on vulnerable examples and
  negative findings on owner-scoped, public, and guarded examples.
- The guard-specific tests verify that a simple denial check occurs after lookup and before the sensitive operation. A guard placed after a mutation must not suppress the candidate. This remains a narrow static-analysis test, not an end-to-end authorization proof.

## Limitations

These fixtures are framework-shaped code snippets. They are not end-to-end Flask or
Django applications, and no cross-user HTTP exploit is executed. Every `IDOR-001` finding is a potential object-level authorization gap until independently verified. The detector does not execute cross-user HTTP exploits.
