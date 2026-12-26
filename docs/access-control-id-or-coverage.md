# Access-control and IDOR coverage audit

## Current status

**Not implemented.** The current scanner has no dedicated rule for broken access
control, insecure direct object references (IDOR), missing object ownership checks,
or missing role/permission checks.

The current AST rules cover other security categories, but their presence must not
be interpreted as access-control coverage. In particular:

- Detecting a request parameter or a database lookup is not enough to establish IDOR.
- The absence of `login_required`, `permission_required`, `is_authenticated`,
  `has_perm`, or a custom authorization decorator is not, by itself, a vulnerability.
- Public routes, health checks, login pages, public catalogue records, and other
  intentionally public resources must not be reported merely because they have no
  authentication decorator.
- A lookup such as `Model.objects.get(pk=request.args["id"])` is only a candidate
  when the resulting object is exposed or modified without a relevant authorization
  decision. The scanner must not claim exploitability from the lookup alone.

This is an explicit coverage gap, not a claim that every application scanned by
SecuScan is vulnerable.

## Current experimental rule scope\n\n`IDOR-001` currently looks for a request-derived identifier (including common `*_id` / `*_pk` route parameters) used in a recognized ORM lookup, followed by a direct return of the object or a mutation call/attribute assignment. It suppresses cases with recognized owner/tenant query keywords, explicit `is_public=True` scope, or a recognized permission/helper call in the same function.\n\nThe implementation deliberately skips functions containing branching, loops, exception handling, context managers, or match statements because it does not yet prove that a guard dominates every sensitive sink. Authentication decorators alone do not count as object-level authorization. This is a function-local heuristic; aliases, custom query abstractions, indirect sinks, multi-function flows, and framework-specific authorization policies are not comprehensively modeled.\n\n## Required validation cases before enabling broader coverage

| Case | Example shape | Expected result |
|---|---|---|
| Direct object access candidate | User-controlled object ID is used in an unscoped lookup and the object is returned or modified without an observed authorization guard | Candidate finding, not confirmed exploit |
| Owner-scoped query | Query is constrained by the authenticated principal, e.g. `owner_id=request.user.id` | No finding |
| Explicit permission check | A relevant `has_perm`, role check, policy call, or recognized authorization guard dominates the sensitive operation | No finding |
| Public endpoint | Public route returns intentionally public data and has no auth decorator | No finding |
| Login-protected route | Authentication decorator exists, but object ownership is not checked | Still requires object-level authorization analysis; authentication alone is not sufficient |
| Custom authorization helper | Route delegates access checks to an unresolved project-specific helper | No confident finding; report uncertainty only if a future diagnostic supports it |
| Mutation endpoint | User-controlled identifier selects an object that is updated or deleted | Candidate only when no ownership/permission guard can be established |
| Branching guard | Ownership or role check occurs on only one branch | Finding only if control-flow analysis proves the unguarded path reaches the sensitive operation |

## Framework scope to validate

The first implementation should be deliberately narrow and tested separately for:

- Flask route functions using request arguments, path parameters, and authenticated
  principals such as `current_user`.
- Django views using URL parameters, `request.user`, ORM object retrieval, and
  permission checks.
- Common object retrieval patterns such as `get()`, `filter()`,
  `get_object_or_404()`, and direct model-manager access.
- Read sinks (rendering, JSON responses, response construction) and mutation sinks
  (`save()`, `update()`, `delete()`).

Framework-specific aliases and imported helpers must be included in the test matrix.
A first release must not imply support for every ORM, policy engine, decorator, or
authorization library.

## Detection design constraints

A useful IDOR rule needs more than token matching. It must establish, as far as the
static model permits:

1. A route or request handler boundary.
2. A user-controlled identifier reaching an object lookup.
3. The retrieved object reaching a read or mutation sink.
4. Whether an ownership or permission check protects that sink on every reachable
   path.
5. Whether a recognized authorization helper is local, imported, or unresolved.

The implementation should use conservative, explicit rule semantics. A finding
should be described as a **potential object-level authorization gap** and include
the lookup and exposure/mutation locations. It must not label the issue a confirmed
IDOR unless a dynamic reproducer or manual review demonstrates cross-user access.

Do not add a heuristic that flags every route without an authentication decorator.
Do not treat authentication as equivalent to object-level authorization. Do not
silently interpret an unknown custom helper as an absent authorization check.

## Validation gate

Before enabling a production rule, add positive and negative regression fixtures
for every case in the table above, then run:

- the complete unit test suite on every supported Python version;
- the clean Flask and Django fixtures;
- the pinned public-project benchmark;
- at least one intentionally vulnerable access-control fixture with an independently
  reviewed expected result.

Record false positives, missed cases, and unsupported patterns. If reliable control-flow
or interprocedural analysis is not yet available, keep this category documented as
unsupported rather than shipping a misleading detector.

## Audit conclusion

As of this audit, SecuScan does **not** provide IDOR or broken-access-control
detection. Access-control coverage remains a phase-three validation gap and must be
closed with a narrowly scoped, evidence-based implementation and regression corpus.
