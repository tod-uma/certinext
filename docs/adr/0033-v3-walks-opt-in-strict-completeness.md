---
status: accepted
date: 2026-11-30
---

# v3 list walks stay lenient by default; `require_complete=True` raises a typed error

## Context and problem statement

The v3 pager (`certinext._v3.iter_v3_rows`, behind every v3 `get_list`)
treats `totalResults` as a hint. When a walk stops early, on an empty page
below the total or on a page that repeats the previous one, it logs
`v3_walk_incomplete` / `v3_page_repeated` and returns the rows it got. A caller
gets no completeness signal.

UMS_certinext advances its audit checkpoint to the newest day it saw. A
truncated first-run backfill would therefore record an `ok` run and never
re-request the older rows (app R4 external review, finding R2; a server-fault
edge case, not seen live). The app's order-history plan (D10) needs the same
signal before it emits `removed` events. Issue #48. Tod decided on 2026-11-30
that this blocks the app's production deploy, not its S6 merge.

How should a caller require a complete walk without changing what existing
consumers (pinned `certinext>=1.4,<2`) get?

## Considered options

- A keyword-only `require_complete: bool = False` on each v3 list method,
  raising one new error class whose `reason` attribute says why.
- The same keyword, raising one of two exception subclasses (short of the
  total versus repeated page).
- A typed result (`rows`, `complete`, `rows_seen`, `total`) from new methods,
  with no exception.

## Decision outcome

Chosen: **the keyword plus one error class**, `CertiNextIncompleteListError`
in `certinext.exceptions` (public under ADR 0028, exported from the root). It
carries `path`, `reason`, `rows_seen`, `total` and `pages`.

- `reason="short_of_total"`: an empty page ended the walk below a known
  `totalResults`. The total is advisory, so this may only mean it was stale.
- `reason="repeated_page"`: the server repeated a page before the total was
  reached, or when it sent no total. This is detected from the rows, not the
  total. A repeated page before the total reports `repeated_page`, not
  `short_of_total`.
- `reason="unexpected_envelope"`: a 200 in an unexpected shape (what
  `unwrap_v3` logs as `v3_envelope_unexpected`) ended the walk before the
  total was reached, or when no total had been sent. Without this, a changed
  envelope on the first page passed as a complete empty list. It wins over
  `short_of_total`, as `repeated_page` does. Added after external review R6.
- A repeated page or an unexpected envelope after the total is reached
  remains a normal end and does not raise.
- "The total" is the newest `totalResults` any page of the walk reported, so
  a final page that drops it cannot hide a short walk. The page-by-page stop
  rule is unchanged.
- The default (`False`) returns exactly the rows it returned before. Its logs
  gained one case: `v3_walk_incomplete` now also fires when an earlier page's
  total is not reached and the last page dropped the total. Strict mode
  raises where the default logs.

The keyword is on `AuditAccessor.get_list`, `V3OrderAccessor.get_list`,
`UserAccessor.get_list`, `UserAccessor.list_roles` and
`ApiCredentialAccessor.get_list`. `UserAccessor.group_members` reads a single
page and is out of scope.

### Consequences

- Good: no change for current callers; a checkpointing caller opts in with
  one argument and one `except`.
- Good: a consumer can decide whether a stale total alone is fatal by
  checking `reason`.
- Bad: with no `totalResults`, strict mode cannot tell a server that repeats
  its last page past the end from one that repeats mid-walk, so it raises.
  The orders, audit and users paths were seen sending a total, so we judged
  this unlikely. It is not proven for every path.
- Neutral: strict mode cannot see rows inserted or removed during the walk.
  Callers still de-duplicate on the row id and re-read an overlapping window.

### Confirmation

`tests/test_v3_accessors.py::TestRequireComplete` covers every reason, the
clean-end cases, the unchanged default, and the pass-through on each accessor.

## Pros and cons of the options

### Keyword plus one error class

- Good, because existing return types and call sites are unchanged.
- Good, because it fits the consumer's plan: refuse to advance the checkpoint
  on the error, as on any API error.
- Bad, because telling the reasons apart needs an attribute check, not
  an `except` clause.

### Keyword plus two subclasses

- Good, because a caller can catch only the reason it cares about.
- Bad, because it adds two public classes to the stable surface for a
  distinction one attribute already carries.

### Typed result

- Good, because the caller sees the partial rows along with the verdict.
- Bad, because it changes the return type, so it needs a second method per
  accessor, and a caller can ignore `complete` without noticing.

## More information

- Issue #48; ADR 0028 (public API surface); ADR 0030 (v3 accessors).
- [Python built-in exceptions: `RuntimeError`](https://docs.python.org/3/library/exceptions.html#RuntimeError)

---
> **AI-assistant disclaimer:** Drafted by Claude Code (Claude Opus 5.5,
> `claude-opus-5-5`) from a conversation with Tod Detre. May contain
> inaccuracies or hallucinated details; verify specifics against current
> sources before relying on them.
