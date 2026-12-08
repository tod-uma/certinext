---
status: accepted
date: 2026-12-08
---

# Never follow redirects; endpoints must be absolute HTTPS URLs

## Context and problem statement

Every API request carries `Authorization: Bearer <token>`, and the token
request carries the client secret. The phase-2 httpx migration (archived
plan `docs/plans/archive/pydantic-typer-refactor/phase-2-httpx-transport.md`)
set `follow_redirects=True` on the API client, only to match the
`requests.Session` default the client was built on. Nobody chose it on its merits.

Following redirects lets a response pick the next destination of an
authenticated request. httpx drops the `Authorization` header when a
redirect changes the origin. Following still allows a same-origin redirect to
another route, a scheme downgrade where the target allows it, and a
second request the caller never asked for (a write replayed as a `GET`
after a 302/303). None of these is a feature CertiNext's API needs: its
paths are fixed and documented.

Endpoints were also unchecked: `base_url` and `token_url` were used as
given, so `http://`, a query string or a fragment in configuration would
have sent credentials in clear text or to a mangled URL.

The stable-1.5.0 review (`.review/STABLE-RELEASE-REVIEW-2026-12-04.md`)
raised both points.

## Decision outcome

- **`CertiNextClient` never follows redirects** (`follow_redirects=False`).
  The token request (`OAuth2ClientCredentials`) already used httpx's
  default, which doesn't follow them either. A 3xx is a non-2xx, so it raises
  `CertiNextAPIError` with its status. The message names the `Location`
  target, without its query or fragment because a redirect URL can carry
  tokens: `HTTP 302: (redirect to https://host/path, not followed)`.
- **`base_url` and `token_url` must be absolute `https://` URLs** with a
  host, no query, no fragment, and no whitespace or control characters
  (`_validate_endpoint`); anything else raises `ValueError` when the
  client is built.

### Consequences

- Good: a server or anything in front of it can no longer steer an
  authenticated request elsewhere, and a misconfigured endpoint fails at
  construction rather than on the wire.
- Good: a redirect now says where it pointed, so a moved endpoint is
  diagnosable from the error alone.
- Bad: if the vendor starts redirecting a path (a trailing-slash
  canonicalisation, a host move), requests that used to succeed now fail.
  The fix is to update the path or `base_url`, which is the right fix anyway.
- Neutral: `http://` endpoints (a local mock server, say) are refused.
  Tests use `httpx.MockTransport`, which needs no real endpoint.

### Confirmation

- `tests/test_client.py::test_client_does_not_follow_redirects` and the
  endpoint-validation tests; `tests/test_api_error_message.py` pins the
  redirect message and the query/fragment stripping.
- 2026-12-08: a sandbox healthcheck and a read-only production
  healthcheck from the branch both passed 15/15. A redirect on any probed
  path would have shown up there as a 3xx failure.

## Pros and cons of the options

### Never follow, name the target in the error (chosen)

Safe by default, and the error says what happened.

### Follow redirects only within the same origin

Keeps tolerance for path canonicalisation. It still lets the server re-route
an authenticated write, and it needs custom redirect handling that httpx
doesn't provide directly. That is a lot of code to protect against a
problem the API hasn't been seen to have.

### Keep following redirects (the phase-2 default)

Tolerant, but it was only ever chosen to match `requests`, and it leaves the
destination of authenticated requests up to the response.

## More information

- Supersedes the `follow_redirects=True` bullet in the archived phase-2
  plan.
- MR !183 (stable-1.5.0 review).
