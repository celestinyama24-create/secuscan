# Real-project access-control review: Flask Microblog

## Scope and reproducibility

This is a manual source review of the Flask application already included in the
public-project benchmark. The source is pinned to:

- Repository: `miguelgrinberg/microblog`
- Commit: `a975ef64864354867c88e0ed3a17ba7d17dca752`
- Reviewed files: `app/main/routes.py`, `app/api/users.py`, and
  `app/models.py`
- Benchmark scan target: `app/`

The review is static. No application was deployed, no requests were sent, and no
cross-user exploit was attempted. A route that requires authentication is not
automatically object-authorized, but the absence of an ownership check is not
automatically an IDOR either: the intended visibility policy matters.

## Manually reviewed patterns

| Route / behavior | Source-level control | Review interpretation |
|---|---|---|
| `GET /user/<username>` and `/user/<username>/popup` | `@login_required`; loads a user by username and renders the public-facing profile | No IDOR conclusion. The profile is designed to be visible to authenticated users; this is not an owner-only resource. |
| `GET /api/users/<id>` | `@token_auth.login_required`; loads a user and returns `to_dict()` | Authentication is required, but no same-user check is present. The returned representation contains profile/social metadata; whether this is appropriate is a product privacy-policy question, not a confirmed IDOR. |
| `PUT /api/users/<id>` | Compares `token_auth.current_user().id` with the route `id` and aborts before loading/updating the user when they differ | A direct identity/ownership guard is present before the sensitive update. |
| `GET /api/users/<id>/followers` and `/following` | Requires token authentication, then reads the selected user's social graph | Appears intentionally readable to authenticated users; no owner-only policy is evident in this source context. |
| `GET /messages` | Queries through `current_user.messages_received` | The relationship scopes the query to the current user; this is a positive owner-scoped pattern. |
| `POST /follow/<username>` and `/unfollow/<username>` | Requires login, rejects following/unfollowing oneself, and changes the current user's relationship | The mutation is performed through `current_user`; the selected target is not the object being modified. |

## What this says about SecuScan

The pinned public-project benchmark previously reported command-injection and
redirect-validation candidates in this project, but no `IDOR-001` candidate.
The source review explains an important coverage boundary: several real routes
use route parameters such as `id` or `username` and Flask-SQLAlchemy helpers
such as `db.get_or_404()` / `db.first_or_404()`. The current experimental
IDOR detector is intentionally narrower: it primarily recognizes request-derived
identifiers and ORM lookups rooted in `.query` or `.objects`.

It would be unsafe to broaden the rule by simply treating every route parameter
and every `get_or_404()` result as an IDOR. This application includes legitimate
authenticated access to public profiles and social-graph data, plus a guarded
same-user update route. A future enhancement must distinguish:

1. route parameters from ordinary function arguments;
2. owner-only resources from intentionally public or authenticated-readable data;
3. guards that compare the current principal with the requested object identifier;
4. relationship-scoped queries such as `current_user.messages_received`;
5. mutations of the current principal's own relationships from mutations of a
   separately retrieved target object.

## Validation decision

- **Confirmed IDORs from this review:** none.
- **Potential IDORs confirmed by this review:** none.
- **Policy-dependent access-control observations:** authenticated access to
  user profiles and social-graph data; their acceptability depends on the
  application's intended privacy policy.
- **Scanner coverage gap:** route-parameter plus Flask-SQLAlchemy helper patterns
  are not currently modeled by `IDOR-001`.
- **Next safe engineering step:** add isolated regression fixtures for route
  parameters, `db.get_or_404()`, explicit same-user guards, and relationship-
  scoped queries before extending the detector. Keep public-readable examples
  as negative controls.

This document is a source-review record, not a security certification of the
application or a claim that unflagged code is safe.
