---
status: accepted
date: 2026-12-08
---

# The caller supplies every reason the API requires; spec-invalid calls may become errors within 1.x

## Context and problem statement

The vendor spec requires a request body with `reason` for
`POST /ssl-certificates/{orderId}/revoke` (`SslRevokeRequest`, an enum) and
requires `mode` and `reason` for `POST /ssl-certificates/{orderId}/reissue`
(`ReissueRequest`, free text, at most 500 characters). Through 1.4,
`SslOrder.revoke()` sent no body at all when called without a reason, and its
docstring promised an "API default (`unspecified`)" that was never verified.
`SslOrder.reissue()` left `reason` out. Issue #51 records this.

A reason is not plumbing. A revocation reason ends up in CRLs and OCSP
responses, and a reissue reason in the vendor's audit trail. Who decides what
it says?

Fixing this changes the behaviour of stable 1.x methods, which ADR 0028
otherwise keeps stable. The same question came up in !184 (#34), where
`RevocationReason` dropped `privilegeWithdrawn`, a value the revoke endpoint
does not accept.

## Decision drivers

- The library must not make a decision that belongs to the caller (Tod,
  2026-12-08).
- Stay inside ADR 0028 wherever possible: break only calls that could not
  have worked.

## Considered options

- Default a missing reason to `"unspecified"` in the library.
- Treat a missing required reason as an error (chosen).
- For reissue specifically: make `reason` required and keyword-only, versus
  keep its 1.4 position and `None` default and raise when it is missing
  (the latter chosen).
- For reissue's `revoke_reason`, which the spec makes optional: require it
  whenever `revoke_previous` is set, versus leave it optional and document
  that the vendor picks the reason (the latter chosen).

## Decision outcome

1. **A reason the API requires must come from the caller.** The library never
   fills one in. A missing reason raises before any request is sent:
   `revoke()` has no default (a bare call is a type error), and an explicit
   `None` raises `ValueError` naming `"unspecified"` as the explicit choice.
   `reissue()` raises `ValueError` for a missing or over-long (more than 500
   characters) reason. A blank reissue reason is sent as given, because the
   schema allows one (`minLength: 0`) and no server rejection has been seen.
   `cancel()` is stricter: it also refuses a blank reason, because the server
   has been seen rejecting one (`422 Cancellation Remarks cannot be empty`)
   even though the spec does not require a cancel reason at all. The library
   refuses only what the spec or an observed server rejection rules out.
2. **A reason the API makes optional stays optional**, and the docs say plainly
   that leaving it out lets the **vendor** choose (today: reissue's
   `revoke_reason`).
3. **Within 1.x, a call the vendor spec says cannot succeed may start raising
   instead of being sent.** This qualifies ADR 0028. It applies only to calls
   that violate the spec, and each one is listed in the release's tag
   changelog. Calls that could have worked keep working: that is why
   `reissue()` keeps its 1.4 parameter order instead of becoming keyword-only.

### Consequences

- Good: what a CRL or audit record says is always the caller's choice, and
  a reason-less call fails fast with a clear message instead of an opaque
  vendor 400/422.
- Good: the rule settles future cases. A new required field the caller must
  decide gets no library default.
- Bad: two stable methods changed behaviour within 1.x. Mitigated: only calls
  without a reason break, and no known consumer makes one.
- Bad: `reissue(reason=None)` remains the declared default, so a type checker
  cannot catch a missing reissue reason. Only the runtime check does. That is
  the price of not breaking positional 1.4 calls.
- Neutral: whether the live API would have defaulted a missing revoke reason
  is unverified. The decision does not depend on it.

### Confirmation

`tests/test_ssl_certificates.py`: `test_revoke_without_reason_is_a_type_error`,
`test_revoke_with_none_reason_raises`, `test_reissue_without_reason_raises`,
`test_reissue_bad_reason_raises`, `test_reissue_blank_reason_is_sent_as_given`,
`test_reissue_positional_reason_still_works`,
and the pinned `cancel()` messages.

## Pros and cons of the options

### Library default `"unspecified"`

- Good, because no caller breaks.
- Bad, because the library would be deciding what a revocation record says.
  Rejected for that reason.

### Error on a missing required reason (chosen)

- Good, because the caller's intent is explicit and the spec is honoured.
- Bad, because it is a behaviour change within 1.x (see outcome 3).

### Required, keyword-only `reissue(reason)`

- Good, because type checkers would catch a missing reason.
- Bad, because it also breaks 1.4 calls that pass the reason positionally.
  Those calls work today. Dropped after an independent review of the #51 branch.

### Require `revoke_reason` when `revoke_previous` is set

- Good, because the caller would also decide the reason for the old
  certificate's revocation.
- Bad, because the spec allows leaving it out, so this would break spec-valid
  calls. Not chosen. The vendor default is documented instead.

## More information

- Issue #51; MR !184 / issue #34 (`privilegeWithdrawn` narrowing).
- [ADR 0028](0028-public-api-surface.md): public API surface, qualified by outcome 3.
- Vendor OpenAPI spec, tracked in `certinext-spec-snapshots`
  (`SslRevokeRequest`, `ReissueRequest`).
- [MADR](https://adr.github.io/madr/)

---

> **AI-assistant disclaimer:** Drafted by Claude Code (Claude Opus 5.5,
> `claude-opus-5-5`) from a conversation with Tod Detre. May contain inaccuracies
> or hallucinated details; verify specifics against current sources before
> relying on them.
