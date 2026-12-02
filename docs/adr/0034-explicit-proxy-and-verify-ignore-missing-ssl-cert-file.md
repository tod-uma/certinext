---
status: accepted
date: 2026-12-01
---

# Explicit `proxy=` / `verify=`; an `SSL_CERT_FILE` naming a missing file is ignored with a warning

## Context and problem statement

The first real-Splunk run of UMS_certinext (2026-12-01) found
two gaps (issue #49):

1. Splunk 10.2 exports `SSL_CERT_FILE=$SPLUNK_HOME/openssl/cert.pem` to
   every process it starts but doesn't ship the file. httpx, with its
   default `trust_env=True`, calls
   `ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])`, which
   raises `FileNotFoundError: [Errno 2] No such file or directory` with no
   filename. `certinext.session()` failed before any request was made.
   `requests`-based add-ons never see this, because `requests` ignores
   `SSL_CERT_FILE`.
2. There was no way to pass a proxy. A caller whose proxy comes from
   configuration (UMS_certinext's settings page) could only set the
   environment, which in Splunk applies to the whole host.

A third problem sat behind the first. The OAuth token request was a
separate `httpx.post()` with its own client, so a fix applied only to
`CertiNextClient`'s `httpx.Client` would still fail at the first token
fetch, and the token request would ignore any proxy.

httpx 0.28 also reads `SSL_CERT_DIR` when `SSL_CERT_FILE` is unset. A
missing directory doesn't fail when the client is built; every request then
fails with `CERTIFICATE_VERIFY_FAILED` (checked 2026-12-01). That is the
same misconfiguration with a worse symptom.

## Decision outcome

`certinext.session()`, `CertiNextSession` and `CertiNextClient` take two
keyword-only arguments, and `OAuth2ClientCredentials` takes the same two:

- **`proxy=`** (anything `httpx.Client(proxy=...)` takes) is passed to the
  API client and the token request. An explicit proxy replaces the
  environment's proxy settings, `NO_PROXY` included. That is how httpx
  behaves, and it matches the caller's intent: "use this proxy".
- **`verify=`** (`ssl.SSLContext` or a CA bundle path) is resolved once
  per client by `certinext._tls.resolve_verify`, and the same value is
  given to the API client and the token request. In order of precedence:
  1. An explicit value wins. A path becomes an `SSLContext` here, because
     httpx 0.28 deprecates `verify=<str>`. A path that doesn't exist
     raises `FileNotFoundError`, a directory raises `IsADirectoryError`,
     and a FIFO, socket or device raises `OSError` (`EINVAL`), all with
     `filename` set. Only a path that is a regular file when stat'ed is
     handed to OpenSSL: OpenSSL opening a FIFO with no writer blocks
     forever, and no request timeout covers client construction. OpenSSL
     opens the path by name afterwards, so a file swapped or a symlink
     retargeted between the two isn't caught; the check is for a
     misconfigured path, not a hostile filesystem.
  2. `SSL_CERT_FILE` (else `SSL_CERT_DIR`, httpx's own order) naming an
     existing file (directory) becomes an `SSLContext` right then
     (`cafile=` / `capath=`, as httpx does). A file's certificates are read
     then; a directory is registered by its path (a relative one prefixed
     with the current directory, without collapsing `..`, which on POSIX
     would change which directory a `link/..` names) and OpenSSL looks
     its certificates up as verifications need them. A TLS-inspecting proxy's CA is
     a legitimate use. Loading it once, rather than handing httpx `True`,
     means a later token request (a fresh `httpx.post()`) can't pick up a
     changed environment and trust a different store from the API client.
  3. Such a variable naming a missing path (a dangling symlink included)
     logs one WARNING
     (`SSL_CERT_FILE names a missing file; using the certifi CA bundle`,
     fields `variable` and `path`), and the bundled `certifi` store is used.
  4. Such a variable naming an existing path of the wrong type (a directory
     or special file in `SSL_CERT_FILE`, anything but a directory in
     `SSL_CERT_DIR`) raises `IsADirectoryError` / `OSError` (`EINVAL`) /
     `NotADirectoryError` naming the variable and path. A path that can't
     be stat'ed for a reason other than not existing (for example
     `PermissionError` on a parent directory) raises too, as the OS error
     (naming the path, not the variable): only a missing path falls back. Somebody set that on purpose and got it wrong; falling back to
     `certifi` would quietly drop the trust they meant to configure. Before
     this change httpx failed too, only less legibly: a bare
     `PermissionError` at build for the first, `CERTIFICATE_VERIFY_FAILED`
     on every request for the second.
  5. Neither variable set (an empty value counts as unset, as in httpx):
     `True`, which gives httpx's default `certifi` store.

`certifi` becomes a declared dependency, since the library now imports it.
It was already installed through httpx.

There is deliberately no `verify=False`. Nobody needs it, and it would be
the easiest way to misconfigure the client.

### Consequences

- Good, because certinext works inside Splunk 10.2 with no environment
  workaround, and the token request can no longer bypass the settings the
  API requests use.
- Good, because the warning names the variable and the path. The original
  failure named neither.
- Good, because existing callers see no change in which CAs they trust
  unless their environment names a missing CA path, and in that case they
  previously crashed. A wrong-type path still fails, now at build with a
  message naming it.
- Good, because the API client and every token request share one trust
  store for the client's lifetime.
- Bad, because an `SSL_CERT_FILE` whose contents change on disk is not
  re-read until a new client is built. (An `SSL_CERT_DIR` is not a
  snapshot: OpenSSL looks certificates up in it as needed and caches what
  it has loaded, now in one context shared by the API and token requests.) httpx re-read it per
  client, and the token request built a client per fetch, so a rotated CA
  bundle used to reach token fetches (only) without a restart.
- Bad, because a deployment that deliberately pointed `SSL_CERT_FILE` at a
  path that doesn't exist *yet* now connects with `certifi` trust instead
  of failing. That's a narrow case, and the WARNING records it.
- Neutral: the token request still uses a short-lived `httpx.post()`
  rather than the API client's connection pool, which keeps the
  token-fetch tests and the IDEA-006 caching seam unchanged.

### Confirmation

`tests/test_tls.py`: a missing `SSL_CERT_FILE` warns once and both requests
use the same `certifi` context; an existing one is honoured (an empty
bundle fails the build, so the file really was loaded) and the same
context reaches both, even after the environment changes; a wrong-type
path in either variable, or a directory as `verify=`, raises naming it; an
explicit `verify=` wins; a missing `SSL_CERT_DIR` falls back; `proxy=`
reaches the API transport and the token request; with no `proxy=`,
`HTTPS_PROXY` still applies.

## Pros and cons of the options

### Resolve `verify` in the library (chosen)

- Good, because the caller doesn't need to know about the Splunk quirk.
- Good, because existing `SSL_CERT_FILE` users are unaffected.

### `trust_env=False` when the file is missing

- Bad, because it also turns off environment proxies, which #49 requires
  to keep working.

### Only accept `verify=`; let callers work around it

- Bad, because every embedder (each Splunk add-on) would have to rediscover
  the quirk from an error message that names no file.

### Treat a missing `SSL_CERT_FILE` as a hard error with a better message

- Good, because it never quietly changes the trust store.
- Bad, because inside Splunk the caller can't fix the environment, so the
  library would stay unusable there without `verify=`.

## More information

- Issue #49; plan D12 in Splunk/apps-meta `docs/plans/ums-certinext-app.md`.
- App side: apps-meta ADR 0021 (the proxy configuration page that feeds
  `proxy=`).
