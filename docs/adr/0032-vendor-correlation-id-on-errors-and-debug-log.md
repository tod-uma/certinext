---
status: accepted
date: 2026-11-30
---

# Record the vendor's `x-correlation-id` on API errors and on every response at DEBUG

## Context and problem statement

CertiNext puts an `x-correlation-id` header on its API responses, and vendor
support asks for it to trace a call in their logs (vendor ticket #191815).
The library kept the response on `CertiNextAPIError.response` but never
showed the header, so answering the vendor meant re-running the call by hand
([IDEA-017](../wishlist/IDEA-017-vendor-correlation-id.md), #45).

As far as we know the ID is per response, not per session: the corpus
capture script drops it as "volatile per response", and the four calls in
the 11-25 trace each had their own. Only successful v3 responses have been
checked so far. Whether v2 responses, error responses and the token endpoint
send it is still open.

Two questions: where should the ID appear, and should calls that succeed be
recorded too? A call that succeeds but returns wrong data, like the empty
`reports/certificates` body, is exactly what the vendor needs to trace.

## Considered options

- On failures only: an attribute and the message of `CertiNextAPIError`,
  plus the retry warning
- Also on every response, at DEBUG

## Decision outcome

Chosen: **also on every response, at DEBUG.**

- `CertiNextAPIError.vendor_correlation_id` returns the header, or None when
  there is no response or no header. The message ends with
  `[x-correlation-id: …]` when it is present, so every failure logged by the
  CLI, certinext-zabbix or ums-certinext-scripts (ADRs
  [0013](0013-shared-log-caught-exception-helper.md)/[0014](0014-traceback-on-the-operational-log-line.md))
  carries it with no change in those repos.
- The "CertiNext read failed; retrying" warning has a
  `vendor_correlation_id` field.
- `CertiNextClient` logs "CertiNext API response" at DEBUG for every
  response: method, path (never the query string, headers or body), status,
  and `vendor_correlation_id`. DEBUG, not INFO: a Zabbix run makes hundreds
  of calls, and the CLI already silences httpx's per-request INFO line for
  that reason. At DEBUG the line lands in the always-on debug log
  ([ADR 0011](0011-always-on-json-debug-log-sidecar.md)) and not on the
  operational stderr line.
- The field is named `vendor_correlation_id` so it cannot be confused with
  our own per-run `correlation_id` (ADR 0011).

Worth noting: the attribute is public API under
[ADR 0028](0028-public-api-surface.md). Debug-log volume grows by one line
per API call, and only where the debug log is enabled.

## More information

- Issue #45; [IDEA-017](../wishlist/IDEA-017-vendor-correlation-id.md).
- [httpx: `Response.headers`](https://www.python-httpx.org/api/#response)

---
> **AI-assistant disclaimer:** Drafted by Claude Code (Claude Opus 5.5,
> `claude-opus-5-5`) from a conversation with Tod Detre. May contain
> inaccuracies or hallucinated details; verify specifics against current
> sources before relying on them.
