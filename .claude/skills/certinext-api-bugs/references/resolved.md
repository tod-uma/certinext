# Resolved domain-listing bugs (history)

Moved out of `SKILL.md` on 2026-11-30 to keep it under the size cap. Both are closed and need no
workaround; they explain why the code looks the way it does.

**`search` on `GET /api/certinext/v2/domains`** — [GitLab issue #2](https://gitlab.its.maine.edu/sysadmin/python-libs/certinext/-/issues/2),
closed. History: returned everything regardless of value until ~2026-05;
exact-FQDN fixed 2026-06-05; substring matching fixed in sandbox 2026-07-02;
confirmed fixed in **production** too 2026-07-08 (probe R01). `search` is
now reliable server-side for exact-FQDN and substring (LIKE) matching in
both environments. It's still substring-only, not regex — `get_list()`'s
`pattern` param stays for cases `search` can't express (alternation,
anchoring, wildcards); that's a deliberate feature now, not a workaround for
this bug.

**`dcvStatus`/`domainStatus` enum discrepancies** — [GitLab issue #6](https://gitlab.its.maine.edu/sysadmin/python-libs/certinext/-/issues/6),
closed 2026-07-10. Not vendor bugs: the Postman collection (hand-maintained)
had `EXPIRED` listed as a valid `dcvStatus` and `DEACTIVATED` as a valid
`domainStatus` — both wrong. Vendor confirmed the OpenAPI spec at
`/v3/api-docs/certinext-v2` (generated from source, always matches the
running service) is canonical: `dcvStatus` is `PENDING`/`VERIFIED`/`REJECTED`
only, `domainStatus` is `ACTIVE`/`INACTIVE`/`EXPIRED` only. The 400s on
`dcvStatus=EXPIRED` and `domainStatus=DEACTIVATED` are correct, permanent
behavior — do not treat them as bugs to watch for a fix. `DcvStatus`/
`DomainStatus` in `certinext/models/domains.py` were tightened to match
(also dropped `REVOKED` from `DomainStatus`, which the spec never listed —
a discrepancy the vendor ticket didn't cover but the spec settles directly).
Whenever Postman and the OpenAPI spec disagree on this API going forward,
trust the OpenAPI spec.
