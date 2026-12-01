# v3 CLM writes: custom roles, REST keys, the sandbox redesign (2026-12-01)

Found while copying prod's read-only role ("Service Account View Only") to
sandbox and making a sandbox read-only REST credential. Vendor follow-up
drafted on #191815 with the correlation ids below.

## Custom roles

- **`POST users/roles` works only with `customRoleName` alone.** It returns
  `{"customRoleId": "..."}` (sandbox, 2026-12-01). Add `permissionIds`, even
  12 ids another sandbox role already holds, and it returns **500** and creates
  nothing (`e906793ccf494cd2050deaae35d7bb75`,
  `d38c1c9b6d82747e78c97113e6b0e064`).
- **`PUT users/roles/{id}` with `addPermissionIds` returns 500 for every id**,
  even one id at a time, sent as a string (`3ea83b7f…`) or an integer
  (`0582c754…`). Nothing is added. A bisection sent about 100 PUTs. Don't
  repeat it: when one known-good id fails alone, the endpoint is broken.
- **There is no role DELETE in the API.** A test create leaves a role behind
  that only the portal can remove, so don't probe the create endpoint with
  throwaway names.
- **Workaround:** create the role by name (API or portal), tick the
  permissions in the portal, then check with `role_permissions()` against the
  source role, matching on (`module`, `name`). The portal grant worked, and
  52/52 matched prod.
- **Permission ids are the same in prod and sandbox.** All 52 ids of the
  copied role matched by name and id. Once the grant works, copy prod ids
  straight across, but still diff by name afterwards.
- A role created with only a name came back with `description` equal to the
  name.
- The library wraps only role reads. Don't add `create_role` until the grant
  works, because an empty role is all it could deliver.

## REST credentials

- **A REST key has no role of its own; it gets the role of the user it is
  issued to** (`restAccountUserId`, renamed from `acmeAccountUserId` in the
  2026-12-01 sandbox spec). A key for an admin user is an admin key.
- **Create read-only keys in the portal.** `POST apis/rest` very likely
  returns the secret, and printing it puts the secret in the transcript.
  Store it with `uv run certinext --profile <name> setup keyring` and then
  `uv run certinext --profile <name> setup defaults --sandbox` (with a
  profile, `setup keyring` ignores `--sandbox` and stores no URL).
- **Sandbox profile `sandbox-readonly` (verified 2026-12-01):**
  `probe_access.py --sandbox --profile sandbox-readonly` matched the admin
  credential on 27/28 probes (253 orders v2 and v3, 321 domains, 697 audit
  rows). `v3 apis` gives **403** here, where prod's view-only role got 200
  with 0 rows. Both are expected, because the role has no credential-view
  permission.

## The sandbox v3 redesign (spec captured 2026-12-01; prod unchanged)

certinext-spec-snapshots commit "capture sandbox spec 2026-12-01" has the
full list. What breaks callers:

- **Every v3 write dropped the `requestDetails` wrapper**: 76 bodies, fields
  now at the top level. Sending the wrapper returns 400 "The requestDetails
  wrapper is no longer accepted". Snapshots from 2026-11-16 and earlier still
  show it, so check the live spec before writing a v3 body.
- Creates answer **201** (30 ops; `Location` names the new resource) and
  updates **204** with no body (53 ops). `client.post()`/`put()` already
  return `{}` for an empty body.
- Verb-style action paths became resources (`…/revoke` → `…/revocation`,
  `import` → `imports`, `test-connection` → `connection-tests`), and
  activate/deactivate/ignore moved into `PATCH` on the resource. When this
  reaches prod, any v3 write the library makes will need re-checking. None
  exists as of 1.5.0rc3.
