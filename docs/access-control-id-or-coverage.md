# Access-control and IDOR coverage

## Current status

SecuScan provides an **experimental, narrow candidate rule** named `IDOR-001`.
It does not prove exploitability and is not general IDOR coverage. Findings mean
that a request-controlled identifier appears to select an unscoped object that is
returned or modified without a recognized object-level authorization guard.

The rule is deliberately conservative:

- Recognizes common Django ORM lookup expressions, `get_object_or_404`, and
  Flask-SQLAlchemy's `db.get_or_404()` / `db.first_or_404()` helpers when an
  explicit route/function parameter ending in `_id` or `_pk` reaches the lookup.
- Tracks common route parameters ending in `_id` or `_pk`, and selected direct
  request-input expressions.
- Recognizes owner/tenant query keywords and explicit `is_public=True` scopes.
- Recognizes a narrow dominating denial guard:
  `if not permission_check(object): return/raise/abort(...)`.
  The guard must occur after the lookup and before the detected sensitive sink.
- Suppresses confident findings when an unrecognized/standalone authorization
  helper is present, rather than assuming that helper is ineffective.
- Skips loops, exception handling, context managers, match statements, and
  conditional structures outside the supported denial-guard shape.

Authentication decorators alone do not establish object-level authorization.
Public routes and public records must not be reported solely for lacking login
requirements.

## Known limitations

This is a function-local AST heuristic. It does not comprehensively model:

- Multi-function or interprocedural data flow.
- Custom ORM managers, repository layers, aliases, or policy engines.
- Flask-SQLAlchemy lookups keyed by arbitrary route values such as `username`;
  these are not assumed to be IDORs because public profile/resource routes are common.
- Positive-branch authorization patterns, complex `else`/nested branches, or
  guards whose behavior cannot be inferred statically.
- All possible read sinks, indirect mutations, or framework response APIs.
- Runtime identity, tenant boundaries, or whether a record is actually reachable
  by another user.

A missing finding is not evidence that an endpoint is safe. A finding is a
potential object-level authorization gap, not a confirmed vulnerability.

## Validation corpus

The controlled Flask and Django fixtures cover:

| Case | Expected result |
|---|---|
| Unscoped lookup followed by object response | `IDOR-001` candidate |
| Unscoped lookup followed by object mutation | `IDOR-001` candidate |
| Lookup constrained by owner/tenant | No `IDOR-001` |
| Explicit public-record scope | No `IDOR-001` |
| Recognized permission helper in a dominating denial guard | No `IDOR-001` |
| Custom/standalone authorization helper | No confident finding; unresolved |
| Guard after the sensitive operation | Candidate remains |
| Branch structures outside the supported guard shape | Skipped conservatively |

The CI benchmark asserts positive findings on the two vulnerable fixture files
and no IDOR findings on the two safe fixture files. This validates only those
controlled patterns; it does not establish general detection accuracy.

## Next validation requirements

Before treating access-control coverage as production-ready:

1. Expand positive and negative fixtures for Flask, Django, and additional
   supported frameworks.
2. Validate branch dominance, aliases, object read sinks, and indirect mutation
   sinks against independently reviewed examples.
3. Benchmark more pinned public projects and manually review every IDOR candidate.
4. Measure both false positives and missed vulnerabilities; do not infer either
   rate from the small fixture corpus.
5. Keep unresolved custom authorization logic explicitly outside the confident
   detection boundary.

## Audit conclusion

`IDOR-001` is an experimental candidate detector with limited straight-line and
simple dominating-guard support. SecuScan must not be described as providing
complete IDOR or broken-access-control protection.
