# certinext

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Python library and CLI scripts for managing your [CertiNext](https://us.certinext.io) environment via the REST API.

## Contents

- [Requirements](#requirements)
- [AI-agent quickstart](#ai-agent-quickstart)
- [Installation](#installation)
- [Credentials](#credentials)
  - [Storing credentials in the OS keychain](#storing-credentials-in-the-os-keychain-recommended)
  - [Prevetting token](#prevetting-token-optional-ovev-orders)
  - [Storing issue-cert defaults](#storing-issue-cert-defaults-optional)
  - [Sandbox environment](#sandbox-environment)
  - [Integration tests](#integration-tests)
- [Using the CLI tools](#using-the-cli-tools)
  - [Old command names (aliases)](#old-command-names-aliases)
  - [Shell completion](#shell-completion)
  - [certinext setup keyring](#certinext-setup-keyring)
  - [certinext setup defaults](#certinext-setup-defaults)
  - [certinext accounts](#certinext-accounts)
  - [certinext ca-validation](#certinext-ca-validation)
  - [certinext domains](#certinext-domains)
  - [certinext ledger](#certinext-ledger)
  - [certinext list-certificates](#certinext-list-certificates)
  - [certinext pending-dcv](#certinext-pending-dcv)
  - [certinext domain-cert-count](#certinext-domain-cert-count)
  - [certinext issue-cert](#certinext-issue-cert)
  - [certinext parent-dcv-status](#certinext-parent-dcv-status)
  - [certinext healthcheck](#certinext-healthcheck)
- [Log output](#log-output)
- [Python library](#python-library)
  - [Working with domains](#working-with-domains)
  - [Working with orders](#working-with-orders)
  - [Working with accounts](#working-with-accounts)
  - [Working with the catalog](#working-with-the-catalog)
  - [Working with the ledger](#working-with-the-ledger)
  - [Working with v3 CLM data](#working-with-v3-clm-data)
  - [Working with SSL/TLS certificates](#working-with-ssltls-certificates)
  - [Error handling](#error-handling)
- [Examples](#examples)
- [API documentation](#api-documentation)
- [Project structure](#project-structure)
- [Migrating from 0.3.x to 1.0](docs/migrating-to-1.0.md)

## Requirements

- Python 3.10+ (installed automatically when using uv — see [Installation](#installation)).
  Tested on 3.10 through 3.15. **Python 3.10 is deprecated:** it still works and is
  still tested, but importing certinext on it emits a `FutureWarning`, and support
  will be removed in a future release
  ([ADR 0027](docs/adr/0027-python-version-support-policy.md)). Use 3.11 or newer for
  new deployments.
- A CertiNext account with OAuth API credentials (account number + client secret)

**Runtime dependencies** (`httpx`, `pydantic`, `pydantic-settings`, `structlog`) are installed automatically. The command-line tools also need `typer`, `rich` and `tomlkit`, which come with the `cli` extra (`certinext[cli]`; [ADR 0026](docs/adr/0026-cli-dependencies-in-an-extra.md)). `structlog` provides structured logging for the CLI tools and library internals — in cron or redirected contexts output is `key=value` (logfmt) by default (JSON is available via `--log-format json`); in a terminal it uses a human-readable format. If you use certinext purely as a library and have a strong reason to exclude `structlog`, open an issue and we'll consider making it optional.

## AI-agent quickstart

The short version, for an agent wiring up certinext without reading the
whole README:

```bash
uv tool install "certinext[cli,csr,keyring]"   # CLI
uv add certinext                                # or, as a library dependency
```

```python
import certinext

sess = certinext.session(client_id="ACCOUNT_NUMBER", client_secret="CLIENT_SECRET")
domain = sess.domain.get("example.com")
```

- **Run `certinext healthcheck` (or `--sandbox`) first**, before assuming any
  endpoint works for a given account — it's read-only, safe against
  production, and tells you in one shot what's reachable and what's returning
  vendor errors right now. See [certinext healthcheck](#certinext-healthcheck).
- **All API errors are `CertiNextAPIError`** (`.status_code`, `.body`); network
  failures are `httpx.HTTPError`. See [Error handling](#error-handling).
- **Known vendor API quirks** (broken filters, pagination gotchas, chain
  ordering) are documented inline next to the affected calls — search this
  README for "Note:" — and tracked as GitLab issues; see the in-repo
  `.claude/skills/certinext-api-bugs/SKILL.md` for the current list if you
  have repo access.
- **Migrating code written against 0.3.x?** See
  [Migrating from 0.3.x to 1.0](docs/migrating-to-1.0.md) — it's short; almost
  nothing changed except one exception base class and one internal import path.
- Full operational facts (config file, keyring, CI, release process) also
  live in [AGENTS.md](AGENTS.md); a machine-readable index of this README's
  sections is in [llms.txt](llms.txt).

## Installation

Instructions below default to [uv](https://docs.astral.sh/uv/)
([Install uv](#install-uv) if you don't have it yet).
You don't need Python installed first — uv downloads and manages Python for you.

To install the `certinext` CLI (issuing certificates, listing
domains, etc.):

```bash
uv tool install "certinext[cli,csr,keyring]"
```

That's the whole install — the command now works from any terminal. (If a
command isn't found, run `uv tool update-shell` and open a new terminal.)
The `cli` extra is required for the commands: since 1.5 the library alone
does not pull in typer, rich or tomlkit ([ADR 0026](docs/adr/0026-cli-dependencies-in-an-extra.md)).
The other two are recommended: `csr` enables CSR parsing for
`certinext issue-cert`, and `keyring` lets the commands store and read
credentials in the OS keychain.

Everything else — installing uv itself, library use, pre-releases, the UMS
GitLab registry, development installs, and pip/pipx equivalents — is in the
collapsible sections below.

<a id="install-uv"></a>
<details>
<summary>Install uv (one-time, Windows / macOS / Linux)</summary>

**Windows** (PowerShell):

```powershell
winget install --id=astral-sh.uv -e
```

**macOS / Linux**:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

(On macOS, `brew install uv` also works.)

Then open a **new** terminal so `uv` is on your PATH. The first time a
command needs Python, uv downloads a suitable version automatically.

</details>

<details>
<summary>All uv install variants (library use, pre-releases, UMS GitLab registry, development)</summary>

**Library in your project** — if you want `import certinext` in your own
code, add it as a dependency of your uv-managed project:

```bash
uv add certinext
```

Add extras only if your code uses them: `certinext[csr]` (CSR parsing),
`certinext[keyring]` (OS keychain credential lookup), `certinext[dns]`
(DNS lookups), `certinext[cli]` (building on `certinext.cli_options` or the
typer app, or saving stored defaults).

**Pre-releases** — to get the latest alpha/beta/rc ahead of the next stable
release, add `--prerelease=allow`:

```bash
uv tool install --prerelease=allow "certinext[cli,csr,keyring]"   # CLI tools
uv add certinext --prerelease=allow                           # library
```

**From the UMS GitLab package registry** — releases are also published to
the UMS GitLab package registry:

```bash
uv tool install "certinext[cli]" \
  --extra-index-url https://gitlab.its.maine.edu/api/v4/groups/2236/-/packages/pypi/simple
```

**Development install** — clone the repository, then create a venv and
install in editable mode with the `dev` extra (test and lint toolchain plus
all runtime extras):

```bash
uv venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # macOS / Linux

uv pip install -e ".[dev]"
```

</details>

<details>
<summary>Using pip or pipx instead of uv</summary>

All of the above with pip or pipx (both require Python 3.10+ already
installed).

**CLI tools** — with [pipx](https://pipx.pypa.io/) (isolated install, like
`uv tool`):

```bash
pipx install "certinext[cli,csr,keyring]"
```

Or with plain pip (installs into the active Python environment, not
isolated):

```bash
pip install "certinext[cli,csr,keyring]"
```

**Library in your project**:

```bash
pip install certinext
```

**Optional extras** — add any of `cli`, `csr`, `keyring`, or `dns` after the fact,
e.g. the `keyring` extra needed by `certinext setup keyring`:

```bash
pip install "certinext[keyring]"
```

**Pre-releases** — to get the latest alpha/beta/rc ahead of the next stable
release, add `--pre`/`--pip-args=--pre`:

```bash
pipx install --pip-args=--pre "certinext[cli,csr,keyring]"
pip install --pre certinext
```

**From the UMS GitLab package registry**:

```bash
pip install certinext \
  --extra-index-url https://gitlab.its.maine.edu/api/v4/groups/2236/-/packages/pypi/simple
```

**Development install**:

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # macOS / Linux

pip install -e ".[dev]"
```

</details>

## Credentials

The CLI tools and Python library both talk to the CertiNext **REST API**,
so you need REST API (OAuth) credentials — your portal username and
password won't work. Generate the two required values in the CertiNext
portal under **Integrations → APIs → OAuth mode**:

| Value | Description |
|---|---|
| Account number | Your CertiNext account number (used as the OAuth `client_id`) |
| Client secret | The OAuth access key generated in the portal |
| Prevetting token | Optional, for auto-approving OV/EV orders — see [Prevetting token](#prevetting-token-optional-ovev-orders) |

The token endpoint defaults to `https://us-api.certinext.io/oauth/token`. If you
pass `--base-url` (or store one in a profile), the token endpoint is derived from
it as `<base_url>/oauth/token` instead, so credentials follow the deployment you
named rather than going to the US production endpoint. Override with
`--token-url` if yours differs.

### Storing credentials in the OS keychain (recommended)

Run the setup command once to store your credentials securely in the system
keychain (Windows Credential Manager on Windows, Keychain on macOS,
libsecret/SecretService on Linux):

```bash
certinext setup keyring
```

This needs the `keyring` extra. It's included in the recommended install
command from [Installation](#installation); pip users can add it with
`pip install "certinext[keyring]"`.

Scripts read credentials from the keychain automatically — no CLI flags or
environment variables needed for day-to-day use.

<details>
<summary>Named profiles and credential resolution order</summary>

#### Named profiles

Use `--profile NAME` to store multiple credential sets (e.g. different
accounts or environments):

```bash
certinext setup keyring --profile prod
```

Select a profile at runtime with `--profile` or the `CERTINEXT_PROFILE`
environment variable:

```bash
certinext domains --profile prod list
CERTINEXT_PROFILE=prod certinext pending-dcv
```

#### Credential resolution order

All scripts resolve credentials in this priority order:

1. Explicit CLI argument (`--account-number`, `--client-secret`)
2. OS keychain (active profile; see above)
3. For the secret only: the file named by `CERTINEXT_CLIENT_SECRET_FILE`
   (see [Secret file](#secret-file) below)
4. Environment variables (`CERTINEXT_CLIENT_ID`, `CERTINEXT_CLIENT_SECRET`)
5. Interactive prompt (falls back to `getpass` for secrets)

</details>

<details>
<summary>WSL and headless Linux (no keyring backend)</summary>

#### WSL and headless Linux

On Linux, `keyring` needs a running Secret Service daemon (gnome-keyring or
KWallet). WSL and headless servers usually have none, so `certinext setup keyring`
reports that no usable OS keyring backend was found. Options:

- **Skip the keyring.** All scripts fall back to the `CERTINEXT_CLIENT_ID` and
  `CERTINEXT_CLIENT_SECRET` environment variables (see the resolution order
  above).

- <a id="secret-file"></a>**Secret file (recommended for services).** Put the
  secret in a file only the service account can read and point
  `CERTINEXT_CLIENT_SECRET_FILE` at it. Unlike an environment variable, the
  secret then isn't visible in `/proc/<pid>/environ`.

  ```bash
  install -m 0400 -o certinext /dev/null /etc/certinext/client.secret
  # write the secret into it (a trailing newline is fine), then:
  CERTINEXT_CLIENT_ID=ACCT CERTINEXT_CLIENT_SECRET_FILE=/etc/certinext/client.secret certinext pending-dcv
  ```

  With systemd, `LoadCredential=client.secret:/etc/certinext/client.secret`
  plus `Environment=CERTINEXT_CLIENT_SECRET_FILE=%d/client.secret` works too.
  The file must be a regular file with no world read or write bit (0400 or
  0440). A missing, unsafe or empty file is an error; it never falls back to
  `CERTINEXT_CLIENT_SECRET`. A keychain entry for the profile still wins.
  Library callers pass `certinext.session(client_secret_file=...)` instead.
  See [ADR 0024](docs/adr/0024-client-secret-file-source.md).

- **WSL: bridge to the Windows Credential Manager** with
  [keyring-pybridge](https://pypi.org/project/keyring-pybridge/), which
  forwards keyring calls to a Python interpreter on the Windows host.
  Credentials are then shared between Windows and WSL.

  ```bash
  # Prerequisite: a Windows-side Python with the keyring package installed
  pip install keyring-pybridge
  export PYTHON_KEYRING_BACKEND=keyring_pybridge.PyBridgeKeyring
  export KEYRING_PROPERTY_PYTHON='C:\path\to\python.exe'
  certinext setup keyring
  ```

  Add the two `export` lines to your shell profile so every session uses the
  bridge.

- **Headless Linux: start a Secret Service daemon** such as gnome-keyring.

</details>

### Prevetting token (optional, OV/EV orders)

OV and EV certificate orders normally pause at a manual approval step at
the CA before issuance. If your organization has consent configured, an
**Organization Consent Token** (prevetting token) lets the CA auto-approve
the order — useful when you want `certinext issue-cert` to run end-to-end
without a human approving each order.

Find it in the CertiNext portal under **Organization Management →
Organization Consent / Consent Tokens** for the target organization.

**Recommended: store in the keyring once** (prompted by `certinext setup keyring`):

```bash
certinext setup keyring   # prompts for client ID, secret, and prevetting token
```

`certinext issue-cert` then resolves the token automatically from the keyring
(or the `CERTINEXT_PREVETTING_TOKEN` environment variable) — no flag needed per run.

To pass it explicitly for a single run:

```bash
certinext issue-cert example.com.csr --type ov --org-id 1234567 \
  --prevetting-token TOKEN
```

The token is never written to the config file by `--save-defaults` or
`certinext setup defaults` — use the keyring or env var for persistent storage.

### Storing issue-cert defaults (optional)

Store the values `certinext issue-cert` needs on every run — requestor
identity, certificate type, org ID, validity — so that issuing a certificate
is just:

```bash
certinext issue-cert new.csr
```

Run the interactive setup once:

```bash
certinext setup defaults
```

Or pass `--save-defaults` on any `certinext issue-cert` run to capture the
values you used. Or hand-edit the config file
(`~/.config/certinext/config.toml` on Linux/macOS,
`%APPDATA%\certinext\config.toml` on Windows, override with
`CERTINEXT_CONFIG`):

```toml
[defaults]
requestor_name  = "Jane Doe"       # required — cannot be read from a CSR
requestor_email = "jane@maine.edu" # optional if your CSR includes an emailAddress field
requestor_phone = "+12075551234"   # required — cannot be read from a CSR (E.164 format)
# requestor_designation = "Sys Admin"  # optional
signer_place    = "Orono, ME"      # optional if your CSR includes L and/or ST fields
type            = "ov"             # required (dv / ov / ev)
org_id          = "12345"         # required for OV and EV; omit for DV
validity        = 1                # optional; defaults to 1 year
# product       = "974"            # optional product code; omit to let the API pick
# ca            = "SSLCOM"         # optional: the CA this profile's credential issues
#                                  # from; turns on issue-cert's domain-coverage check

[profiles.sandbox]
# overrides applied when --sandbox / --profile sandbox is active
type    = "dv"
sandbox = true                         # target the sandbox API by default

[profiles.staging]
# point a profile at any endpoint (token_url defaults to <base_url>/oauth/token)
base_url  = "https://staging-api.certinext.io"
token_url = "https://staging-api.certinext.io/oauth/token"
```

The primary domain and SANs are read directly from the CSR and are not stored
here. `requestor_email` and `signer_place` are also read from the CSR when
present (the `emailAddress`, `L`, and `ST` subject fields), so you only need
to set them here if your CSRs don't include those fields.

A profile can also record **which endpoint it targets** so you don't have to
pass `--sandbox` (or `--base-url`) on every run:

- `sandbox = true` — the profile defaults to the sandbox endpoints.
- `base_url` / `token_url` — the profile defaults to an explicit endpoint.

With a stored endpoint, plain `certinext domains --profile sandbox` (or
`CERTINEXT_PROFILE=sandbox`) hits the sandbox API directly. A command-line
`--sandbox` or `--base-url` still overrides the stored value for that run.
Set these with `certinext setup defaults` (see below) or by hand-editing.

**Endpoint settings are inherited as a group, not key by key.** Unlike the
issue-cert defaults, `sandbox`, `base_url`, and `token_url` together name one
destination, so a profile that sets *any* of them replaces `[defaults]`'
endpoint entirely:

```toml
[defaults]
base_url = "https://qa-api.certinext.io"   # a QA default…

[profiles.sandbox]
sandbox = true                             # …does NOT leak into this profile
```

`--profile sandbox` here reaches the sandbox endpoints, not QA. A profile that
sets no endpoint key at all still inherits the `[defaults]` destination whole.
The reported sandbox flag likewise describes where the connection actually
points, not which section happened to contain `sandbox = true`.

If the config file exists but cannot be parsed, commands **fail with exit
code 2 rather than falling back to the production endpoint** — a profile you
believed pointed at sandbox must never silently resolve to production because
of a typo elsewhere in the file. Pass `--sandbox` or `--base-url` explicitly
to run anyway; either one pins both the API and token endpoints, so the
unreadable file is downgraded to a warning.

The same holds for a file that parses but whose endpoint settings name no
host. Because endpoint keys replace the inherited destination as a group, a
section that discards `[defaults]`' endpoint and then names no host of its
own — every one of its endpoint values rejected, or only a `token_url` given —
leaves nothing to resolve, and the fallback below it is production:

```toml
[defaults]
sandbox = true

[profiles.sandbox]
sandbox = "yes"     # not a boolean, so rejected — and declaring it already
                    # discarded the inherited sandbox destination
```

That exits 2 as well. A bad value is still only a warning where the section
names a host regardless: `base_url = "https://qa-api.certinext.io"` alongside a
malformed `token_url` keeps the base URL and derives the token endpoint from
it. Only `sandbox` and `base_url` choose a host — `token_url` just says where
that host's OAuth endpoint lives.

CERTInext runs several regions. Non-US customers can point a profile at theirs —
for example India production:

```toml
[profiles.india]
base_url  = "https://api.certinext.io"
token_url = "https://api.certinext.io/oauth/token"
```

The known endpoints (`certinext.KNOWN_API_ENDPOINTS`, from the OpenAPI `servers`
list) are: US production `https://us-api.certinext.io`, US sandbox
`https://sandbox-us-api.certinext.io`, India production `https://api.certinext.io`,
plus `qa-api` and `demo-api`. `certinext setup defaults` offers these as a menu.

Values resolve in priority order: explicit CLI argument → environment
variable → `[profiles.NAME]` → `[defaults]` → built-in default. Secrets
(client secret, prevetting token) are never stored here — use
`certinext setup keyring` for credentials.

### Sandbox environment

A sandbox environment is available at `https://sandbox-us-api.certinext.io` for
testing API calls without affecting production data.  Store sandbox credentials
once with:

```bash
certinext setup keyring --sandbox
```

Then pass `--sandbox` to any CLI command to target the sandbox:

```bash
certinext accounts --sandbox
certinext domains --sandbox list
certinext ledger --sandbox
certinext list-certificates --sandbox
certinext pending-dcv --sandbox
certinext domain-cert-count --sandbox
```

`--sandbox` is a shortcut that sets `--base-url` and `--token-url` to the
sandbox endpoints and defaults `--profile` to `sandbox`.

To avoid passing `--sandbox` every time, record it on a profile so the profile
targets the sandbox by default:

```bash
certinext setup defaults --profile srv-acct --sandbox   # stores sandbox = true
certinext domains --profile srv-acct list               # hits the sandbox API
```

See [Storing issue-cert defaults](#storing-issue-cert-defaults-optional) for
the per-profile `sandbox` / `base_url` settings.

### Integration tests

The test suite includes integration tests that call the live sandbox API.
They are skipped automatically when credentials are not available, so they
are safe to include in CI environments that lack a keyring.

**Local development** — store credentials in the keyring once:

```bash
certinext setup keyring --sandbox
pytest -m integration
```

**GitLab CI** — set two CI/CD Variables in the project's Settings → CI/CD → Variables:

| Variable | Description |
|---|---|
| `CERTINEXT_SANDBOX_CLIENT_ID` | Sandbox account number (client ID) |
| `CERTINEXT_SANDBOX_CLIENT_SECRET` | Sandbox client secret |

The pipeline includes a dedicated `integration-test` job that runs `pytest -m integration`
automatically whenever these variables are defined.

---

## Using the CLI tools

The complete copy-paste path from nothing to an issued certificate
([Installation](#installation) covers the install command and uv itself;
[Credentials](#credentials) covers where the two credential values come
from):

```bash
uv tool install "certinext[cli,csr,keyring]"
certinext setup keyring      # store API credentials in the OS keychain (once)
certinext setup defaults     # store requestor/cert defaults (once, optional)
certinext issue-cert example.com.csr --cert-out cert.pem --fullchain-out fullchain.pem
```

Everything is one `certinext` application with subcommands; run
`certinext --help` for the full tree. Each subcommand is documented below.

### Old command names (aliases)

Before 1.0 each operation was a separate `certinext-*` script. Those names
still work — each one is an alias that pre-selects its subcommand, with
identical flags, output, and exit codes — and they stay installed until at
least 2.0. New scripts and documentation should use the subcommand form.

| Old script | New subcommand |
| --- | --- |
| `certinext-setup-keyring` | `certinext setup keyring` |
| `certinext-setup-defaults` | `certinext setup defaults` |
| `certinext-accounts` | `certinext accounts` |
| `certinext-domains` | `certinext domains` |
| `certinext-ledger` | `certinext ledger` |
| `certinext-list-certificates` | `certinext list-certificates` |
| `certinext-pending-dcv` | `certinext pending-dcv` |
| `certinext-domain-cert-count` | `certinext domain-cert-count` |
| `certinext-issue-cert` | `certinext issue-cert` |
| `certinext-parent-dcv-status` | `certinext parent-dcv-status` |
| `certinext-healthcheck` | `certinext healthcheck` |

### Shell completion

The app can install tab completion for bash, zsh, fish, and PowerShell:

```bash
certinext --install-completion   # then open a new terminal
```

Completion covers subcommand names, flags, and enum values (e.g.
`--type dv|ov|ev`).

> **PowerShell: every `certinext` command prints nothing and exits 0.** An
> interrupted tab completion can leave the completer's environment variables
> set for the rest of the terminal session, and while they are set every run,
> even `--version` and `--help`, is treated as a completion request. Clear
> them, or open a new terminal
> ([IDEA-016](docs/wishlist/IDEA-016-powershell-completion-env-leak.md)):
>
> ```powershell
> Remove-Item Env:_CERTINEXT_COMPLETE, Env:_TYPER_COMPLETE_ARGS, Env:_TYPER_COMPLETE_WORD_TO_COMPLETE -ErrorAction SilentlyContinue
> ```

### certinext setup keyring

`certinext setup keyring` stores CertiNext API credentials in the OS keychain
interactively. Run it once before using the other commands.

```bash
# Store credentials for the default profile
certinext setup keyring

# Store credentials for a named profile
certinext setup keyring --profile prod

# Store credentials for the sandbox environment
certinext setup keyring --sandbox
```

The script prompts for your account number, client secret, and (optionally)
your Organization Consent Token (prevetting token for OV/EV orders). It shows
any currently stored value as a default so you can keep it by pressing Enter,
and masks secrets with asterisks on confirmation.

This command stores **only credentials, not a URL** — `--sandbox` here is just
a shortcut for `--profile sandbox`. If you pass both `--sandbox` and an explicit
`--profile NAME`, the `--sandbox` flag is ignored (the profile wins) and the
script warns you. To make a profile *use* the sandbox endpoint, set that on the
profile with `certinext setup defaults --profile NAME --sandbox`.

### certinext setup defaults

`certinext setup defaults` interactively stores defaults for
`certinext issue-cert` in the config file, so future issuance runs only need
the CSR.

If API credentials are not yet stored, the script offers to run
`certinext setup keyring` first — credentials are needed for the org picker
described below.

**API endpoint first.** The script begins by asking which endpoint this profile
should target, because the organization lookup below talks to that environment.
It shows a numbered menu of the known CERTInext endpoints plus a custom-URL
option:

```text
Which CERTInext API endpoint should this profile use?
  1. Production - US (default)  https://us-api.certinext.io  [current]
  2. Sandbox - US               https://sandbox-us-api.certinext.io
  3. Production - India         https://api.certinext.io
  4. QA                         https://qa-api.certinext.io
  5. Demo                       https://demo-api.certinext.io
  6. Custom URL…
```

The choice is stored on the profile (`sandbox = true` for the US sandbox, or
`base_url` / `token_url` for a region or custom host, with the token URL derived
as `<base_url>/oauth/token`), so later runs don't need `--sandbox` or
`--base-url`. Passing `--sandbox` or `--base-url` on the command line persists
that choice directly and skips the menu. The endpoint list comes from
`certinext.KNOWN_API_ENDPOINTS`.

**Then the certificate defaults.** It asks for certificate type (DV / OV / EV),
then prompts for each field, labelling it **[required]** or **[optional]** based
on the type you chose. Fields the tool can already read from a CSR
(`requestor_email`, `signer_place`) are labelled optional with a note — you only
need to set them here if your CSRs don't include the corresponding subject
fields (`emailAddress`, `L`, `ST`). The domain and SANs are never prompted —
they always come from the CSR.

If credentials are available, it then offers a **product** menu fetched from the
Catalog API, filtered to the type you chose and sorted with wildcard products
last. Pick one to store as the profile's default product code (sent as
`X-Product-Code` at issue time), or choose *API default* to let the server pick.
`certinext issue-cert --product CODE` overrides the stored default per run.

For OV and EV orders, if API credentials are available the script fetches your
organizations and presents them as a numbered menu filtered to pre-vetted orgs,
showing validation scope and status for each (e.g.
`#2517111, Orono, ME, OV, Validated`). A hint links to the portal
(us.certinext.io or sandbox-us.certinext.io) where the default org is marked
with a **D** badge. Falls back to free-text entry when credentials are
unavailable. The organization is asked **before** the signer place, so when you
pick one its location (`City, ST`) is offered as the signer-place default.

See [Storing issue-cert defaults](#storing-issue-cert-defaults-optional) for
the file format and resolution order.

```bash
# Edit the [defaults] section
certinext setup defaults

# Edit a profile section ([profiles.prod])
certinext setup defaults --profile prod

# Edit the sandbox profile (and store sandbox = true on it)
certinext setup defaults --sandbox

# Make a named profile target the sandbox endpoint by default
certinext setup defaults --profile srv-acct --sandbox
```

Each prompt shows the currently stored value — press Enter to keep it, or
enter `-` to clear it.

### certinext accounts

`certinext accounts` shows the current account identity, billing groups, and
pre-vetted organizations.

```bash
certinext accounts
certinext accounts --sandbox
certinext accounts --json
```

| Argument | Description |
|---|---|
| `--json` | Output raw JSON instead of tabular format |

---

### certinext ca-validation

`certinext ca-validation ORG` shows an organization's validation with
SSL.com: the overall status, each level (OV, EV) with whether certificates
may use it now and when it lapses, and anything still missing before the
organization can be submitted. It is read-only. Submitting an organization
for vetting is available only from the library
(`sess.accounts.submit_ca_validation`, see
[Working with accounts](#working-with-accounts)).

```bash
certinext ca-validation 1234567
certinext ca-validation 1234567 --sync     # re-read the status from SSL.com first
certinext ca-validation 1234567 --json
```

| Argument | Description |
|---|---|
| `ORG` | Organization number (list them with `certinext accounts`) |
| `--ca CA` | Non-emSign CA to show (default `SSLCOM`, the only one today) |
| `--sync` | Ask CertiNext to re-read the status from the CA. This updates only CertiNext's cached copy |
| `--json` | Output JSON instead of tables |

The output never includes the contact name, phone or email the API returns
alongside the status, in either format.

---

### certinext domains

`certinext domains` is a command-line interface for the domains API.

#### Common arguments

These appear before the subcommand. Credentials are optional when stored in the
keychain (see [Credentials](#credentials) above).

```
--profile NAME          Credential profile for keyring lookup (env: CERTINEXT_PROFILE)
--sandbox               Use the sandbox API and sandbox keyring profile
--account-number ACCT   CertiNext account number / client_id (env: CERTINEXT_CLIENT_ID)
--client-secret SECRET  OAuth2 client secret (env: CERTINEXT_CLIENT_SECRET)
--base-url URL          API base URL (default: https://us-api.certinext.io)
--token-url URL         Token endpoint URL (default: https://us-api.certinext.io/oauth/token)
--scope SCOPE           OAuth2 scope (optional)
--json                  Output raw JSON instead of tabular format
```

**More than one CA.** An organization can hold the same domain name once per
CA (emSign and SSL.com today), each with its own DCV. `list` shows a
`validated_by` column. Wherever a subcommand takes a domain *name*, add
`--validated-by SSLCOM` (or `EMSIGN`) to pick that CA's record. Without it, a
read command resolves a name with records under both CAs to the emSign
record, with a warning, while the write commands (`verify-dcv`,
`change-dcv-method`, `deactivate`) refuse it (exit 2). A domain ID is already
unambiguous.

<details>
<summary>Subcommands</summary>

#### list

List all domains.

```bash
# credentials from keychain
certinext domains list
certinext domains list --offset 50 --limit 25
certinext domains list --validated-by SSLCOM    # only SSL.com records

# credentials explicit
certinext domains --account-number ACCT --client-secret SECRET list
```

#### get

Get a single domain by name or ID.

```bash
certinext domains get maine.edu
certinext domains get maine.edu --validated-by SSLCOM
certinext domains get vuxwZgEXWWFXQQWC-...
```

#### create

Create a new domain. Additional API fields can be passed as `KEY=VALUE` pairs.
`--ca` picks the CA that validates it. Without it, the account decides.

```bash
certinext domains create newdomain.example.com
certinext domains create newdomain.example.com --ca SSLCOM
```

#### deactivate

Deactivate a domain by ID. Prompts for confirmation unless `-y` is passed.

```bash
certinext domains deactivate DOMAIN_ID
certinext domains deactivate DOMAIN_ID -y
```

#### get-dcv

Show current DCV status for a domain, by name or ID. An emSign domain shows
its challenge token. An SSL.com domain instead lists every validation option
SSL.com offers: method, record name and value to publish, the name it
covers, its expiry and its ID. The option CertiNext currently checks is
marked `*`.

```bash
certinext domains get-dcv DOMAIN_ID
certinext domains get-dcv maine.edu --validated-by SSLCOM
```

#### verify-dcv

Trigger DCV verification for a domain, by name or ID. For an SSL.com domain,
`--option-id` checks a different option from the `get-dcv` list instead of
the selected one. Unlike the read commands, a name held under more than one
CA is refused (exit 2) rather than resolved to the emSign record: pass
`--validated-by` or the domain ID. `change-dcv-method` and `deactivate`
refuse such a name the same way.

```bash
certinext domains verify-dcv DOMAIN_ID
certinext domains verify-dcv maine.edu --validated-by SSLCOM --option-id OPTION_ID
```

#### change-dcv-method

Change the DCV method for a domain, by name or ID. Accepted values:
`DNS-TXT`, `HTTP-URL`. Like `verify-dcv`, it refuses a name held under more
than one CA (exit 2): pass `--validated-by` or the domain ID.

```bash
certinext domains change-dcv-method DOMAIN_ID DNS-TXT
certinext domains change-dcv-method maine.edu DNS-TXT --validated-by EMSIGN
```

#### last-dcv-attempt

Show the most recent DCV attempt for a domain, with its diagnostics. Exits 1
when the domain has no attempts.

```bash
certinext domains last-dcv-attempt DOMAIN_ID
```

#### dcv-attempt-history

Show every DCV attempt for a domain, newest first (all pages). `--json`
prints the rows as the API sent them.

```bash
certinext domains dcv-attempt-history DOMAIN_ID
```

Changed in 1.5.0: `last-dcv-attempt` no longer reads the API's
`/dcv/attempts/last`, which returns 404 for most emSign domains, and
`dcv-attempt-history` prints a list of rows from every page instead of the
first page's wrapper object.

</details>

#### JSON output

Add `--json` before the subcommand to get raw JSON instead of the default tabular output. Useful for piping into `jq`:

```bash
certinext domains --json list | jq '.[] | .domainName'
```

### certinext ledger

`certinext ledger` shows the account transaction history (all debits, credits,
and running balance) with automatic pagination.

#### Arguments

```
--last N   Show only the N most recent transactions (N >= 1)
--json     Output raw JSON instead of tabular format
```

#### Examples

```bash
certinext ledger
certinext ledger --last 20
certinext ledger --sandbox --json
```

---

### certinext list-certificates

`certinext list-certificates` lists all SSL/TLS certificate orders from the
orders report. Use `--status` to filter by lifecycle status.

The `ca` column (and the `ca` key in JSON) names the CA that issued each
order. It comes from the order's product code, looked up in the catalog,
because the issuer name can't tell: emSign issues from InCommon-branded
intermediates. If the catalog can't be read, the column is left blank and
the list still prints.

#### Arguments

```
--status STATUS   Filter the orders report by order status: issued, revoked, expired,
                  cancelled, rejected or pending-approval (the vendor rejects others,
                  such as pending-dcv, with 422)
--json            Output raw JSON instead of tabular format
--csv             Output CSV instead of tabular format
-o, --output FILE Write the table, JSON, or CSV to FILE (UTF-8) instead of stdout
-y, --yes        Overwrite an existing output file without prompting
```

#### Examples

```bash
certinext list-certificates
certinext list-certificates --status issued
certinext list-certificates --status expired
certinext list-certificates --sandbox --json
certinext list-certificates --json -o certificates.json
certinext list-certificates --csv -o certificates.csv
```

Existing output files require confirmation before connecting; pass `--yes` for
unattended runs. Invalid output directories are also rejected before connecting.
If the file cannot be opened, the listing goes to stdout and the command exits 1.
A write or close failure exits 1 and may leave a partial file. Diagnostics remain
on stderr.

---

### certinext replacement-report

`certinext replacement-report` lists every **currently valid** certificate that
still needs replacing after a CA loses browser trust, and tracks which ones
have already been replaced. It is read-only.

The defaults describe the **emSign → SSL.com migration**. eMudhra is leaving
certificate issuance: Chrome and Firefox reject emSign certificates issued on or
after 2026-11-16, and Apple distrusts the `emSign Root CA - G1` root on
2026-11-30. So by default **every valid emSign certificate needs replacing**,
and a newer SSL.com certificate that covers its names counts as its
replacement. (Before 1.4.0rc7 the defaults described the October 2026 ECC G3
distrust; see [the legacy recipe](#legacy-ecc-g3-criteria) to get that back.)

"Valid" means the orders report lists the order as `issued` (which excludes
revoked, expired and cancelled orders) and its expiry is still in the future.

Each certificate is checked against up to four **signals**:

| Signal | Default | Source | Needs `--inspect` |
|---|---|---|---|
| `ca` | `EMSIGN` | the order's product code, mapped through the product catalog | no |
| `issuer` | off | orders report `issuerCA` | no |
| `key` | off | leaf public key, parsed locally | yes |
| `chain` | off | CA names in the chain the API serves | yes |

The CA comes **only** from the product code, never from the issuer name:
emSign issues from InCommon-branded intermediates, so the name can't tell the
CAs apart. Codes of emSign products the catalog no longer lists (prod dropped
them on 2026-11-15) still map to `EMSIGN` from a built-in table; see
[Working with the catalog](#working-with-the-catalog). Any other code the
catalog doesn't map gets verdict `unknown` (with a warning). With the `ca` signal on, the report fails (exit 1)
if the catalog can't be read or lists no products, rather than turning every
row `unknown`.

A certificate needs replacing when every evaluated signal matches. If evaluated
signals **disagree**, the verdict is `conflict`: it is listed and counted
separately for review, never silently resolved. Verdicts are `replace`,
`conflict`, `ok`, and `unknown` (nothing could be evaluated).

#### Replaced, renewed and outstanding

A certificate that needs replacing is **replaced** when a newer valid
certificate covers all its names *and itself passes the criteria* (verdict
`ok`, so under the defaults: a newer SSL.com certificate). The `replaced_by`
column names the newest such order. A newer certificate that *also* needs
replacing (an emSign cert renewed as emSign) doesn't replace it; it **renews**
it, and the work moves to the newer copy so it isn't counted twice.

**Outstanding** is what's left: needs replacing, not replaced, not renewed.
It is the headline of the summary line, and `--outstanding` lists only those
rows.

Names are only fully known with `--inspect`. Without it, a newer certificate
with the same common name is only a *possible* replacement, shown as
`maybe:<order>` in `replaced_by`, because its SANs might not cover the older
one's. **A possible replacement never clears a row**: it stays outstanding, so
the count can over-state the work but never under-state it. Run with
`--inspect --cache` to confirm them.

Older certificates whose SANs are all covered by *any* newer valid certificate
are also marked `superseded` (shown by default, since an older copy may still
be deployed somewhere); `--latest-only` hides them. Without `--inspect`, or
when the inspection of either certificate failed, a same-CN match is only
`maybe` superseded (or replaced): it never clears a row. `--latest-only` and
`--outstanding` keep those rows and print a warning on stderr.

`--originator`, `--group` and `--issued-since` choose which certificates are
listed, not which ones count as replacements: an emSign certificate ordered
through ACME and replaced through the portal shows as replaced under
`--originator ACME` too. With `--inspect`, an out-of-scope certificate is
downloaded only if it is newer than a listed certificate that carries its
common name, so the extra downloads stay few (and go through `--cache`). A
replacement whose common name is not on the listed certificate is still
missed, and its predecessor stays outstanding: an over-count, never an
under-count.

The same goes for renewals, and there the work **moves out of the filtered
report**. If a portal emSign certificate is renewed through ACME, still on
emSign, then under `--originator CERTInext` it shows as `renewed:<order>` in
`replaced_by` and is *not* outstanding, and the ACME certificate that now
carries the work is outstanding only under `--originator ACME`. Across
reports that split the whole population, each certificate's work is counted
exactly once, never twice. A scoped `0 outstanding` therefore means "nothing
left *in this scope*", not "nothing left for these names". Run unfiltered, or
follow the `renewed:` orders, before treating a scope as done.

The `origin` column is CertiNext's own `originator`: `ACME`, `CERTInext` (portal),
or `CERTInext API`. `--group-by group` counts certificates per account group, which
shows which groups hold automated issuance without hardcoding any group numbers.
`--group-by ca` shows the migration per CA.

#### Changing the criteria

Override the defaults in `config.toml` (the same file as [issue-cert defaults](#storing-issue-cert-defaults-optional):
`%APPDATA%\certinext\config.toml` on Windows, `~/.config/certinext/config.toml`
elsewhere, or `$CERTINEXT_CONFIG`).
A key you set replaces that signal's default list; an empty list turns the signal off:

```toml
[replacement]
cas       = ["EMSIGN"]                              # CA codes from the product catalog: EMSIGN | SSLCOM
issuers   = []                                      # issuing-CA common names, case-insensitive
key_types = []                                      # EC | RSA | Ed25519 | Ed448 | DSA
chain_cas = []                                      # distrusted CA names anywhere in the chain
```

Flags override the file for one run: `--ca`, `--issuer`, `--key-type` and
`--chain-ca` (repeatable, each replaces that list) and
`--disable-signal ca|issuer|key|chain`. An invalid `[replacement]` table exits 2
rather than falling back to defaults. A `--ca` name the catalog doesn't know
logs a warning (it would match nothing).

##### Legacy: ECC G3 criteria

The October 2026 ECC G3 distrust (Mozilla removed `emSign ECC Root CA - G3` from
NSS, [bug 2083449](https://bugzilla.mozilla.org/show_bug.cgi?id=2083449)) was
the default before 1.4.0rc7. To classify on it again:

```toml
[replacement]
cas       = []
issuers   = ["InCommon Intermediate CA - OVG3C"]
key_types = ["EC"]
chain_cas = ["emSign ECC Root CA - G3"]
```

or, for one run: `--disable-signal ca --issuer "InCommon Intermediate CA - OVG3C"
--key-type EC --chain-ca "emSign ECC Root CA - G3" --inspect`. Expect some
`conflict` rows: EC keys have been issued under the RSA-rooted `OVG2C`
intermediate, so their key type matches while their chain is trusted.

#### Arguments

```
--inspect                 Download and parse each certificate (SANs to confirm replacements, key + chain signals, ordered by)
--workers N               Certificates to download at once with --inspect (default 4, max 16)
--cache / --no-cache      Reuse --inspect downloads up to 30 days old (asks on a terminal if neither)
--cache-max-age DAYS      Trust cached downloads up to DAYS days old (default 30; implies --cache; also the pruning age)
--refresh-cache           Re-download everything and rewrite the cache (implies --cache)
--cache-dir DIR           Keep the cache in DIR (implies --cache)
--all                     Also list certificates that do not need replacing (measure progress)
--latest-only             Hide superseded certificates (needs --inspect; 'maybe' rows are kept)
--outstanding             Only certificates still to replace (CN-only 'maybe' replacements stay listed)
--issued-since DATE       Only orders placed on or after DATE (YYYY-MM-DD, UTC)
--originator NAME         Only this originator (ACME, CERTInext, "CERTInext API"); repeatable
--group GROUP             Only this account group, by number or name; repeatable
--expiring-within DAYS    Only certificates expiring within DAYS days
--group-by FIELD          Also print counts per originator, group, issuer, or ca
--ca CA                   Issuing CA (EMSIGN, SSLCOM) that needs replacing; repeatable, replaces config
--issuer CN               Issuing-CA name that needs replacing; repeatable, replaces config
--key-type TYPE           Key type that needs replacing; repeatable, replaces config
--chain-ca CN             Distrusted CA name in the chain; repeatable, replaces config
--disable-signal SIGNAL   Turn off ca, issuer, key, or chain for this run; repeatable
--csv                     CSV on stdout (summary on stderr)
--json                    JSON on stdout: times, criteria, cache, summary, summary_scope, certificates, incomplete, breakdown
-o, --output FILE         Write the table, JSON, or CSV to FILE (UTF-8) instead of stdout
-y, --yes                 Overwrite an existing output file without prompting
```

Existing output files require confirmation before report building starts;
pass `--yes` for unattended runs. A write or close failure exits 1 and may
leave a partial file.

`--inspect` makes two requests per certificate. Done one at a time, that took
about 55 minutes for ~574 certificates in prod, so downloads run four at a time
by default. If the API answers 429 (or 502/503/504), every worker pauses for
the `Retry-After` delay, and each request gets three tries before the
certificate is recorded as an inspection error. Use `--workers 1` for the old sequential behaviour.

#### Reusing downloads between runs

Even in parallel, a full `--inspect` takes about 20 minutes, and a certificate's
contents rarely change between runs. `--cache` keeps each download on disk and
reuses it for up to **30 days**, so a repeat run takes about a minute. It is
opt-in:

- With neither `--cache` nor `--no-cache`, the command asks on a terminal
  (Enter means no). In a scheduled job or a pipe it stays off without asking.
- Without `--inspect`, cache options are accepted but ignored with a warning;
  no cache directory is created or checked. This includes `--no-cache`.
- Entries are keyed on order number **and** serial number, so a reissue or
  rekey is always downloaded fresh. The orders report, and so every order's
  status, is still read live each run: a revoked or expired certificate drops
  out immediately.
- Errors are never cached: failed or rate-limited requests, unparseable
  certificates, and downloads with no chain. The cache stores the raw
  download, which is parsed again each run.
- `--cache-max-age DAYS` changes the age bound for one run (and turns the
  cache on). Each run also **deletes** entries older than the bound, so a short
  value throws away entries a later run could have reused.
- The `chain` signal (off by default) is the one thing a cache can get wrong:
  if CertiNext re-roots a chain without changing the serial, a cached run
  shows the old chain. With the chain signal on and a bound over 7 days, the
  run warns; `--refresh-cache` or `--no-cache` gives a live answer.
- The summary line says how many inspections came from the cache, and
  `--json` has a `cache` block (`hits`, `misses`, `max_age_days`, `dir`, ...).
  With `--originator`, `--group` or `--issued-since`, inspections include the
  out-of-scope possible replacements, so `hits + misses` can exceed the listed
  rows; `coverers` (and the summary line) says how many of them there are.
- `--refresh-cache` ignores what is there, downloads everything, and saves it.

Before 1.4.0rc7 the bound was 7 days. Existing entries become usable for longer
at once, since an entry's age comes from when it was downloaded.

The cache holds who placed each order (names and emails), so it lives in a
per-user directory: `%LOCALAPPDATA%\certinext\cache\replacement-inspect` on
Windows, `$XDG_CACHE_HOME/certinext/replacement-inspect` (default
`~/.cache/certinext/...`) elsewhere. `--cache-dir DIR` puts it somewhere else.
Production and sandbox entries go in separate `production`/`sandbox`
subdirectories. Delete the directory to clear it.

#### Output

The table has `verdict`, `ca`, `common_name`, `issuer`, `valid_to`, `days`,
`order`, `origin`, `group`, `superseded` (`yes`/`maybe`) and `replaced_by`
(an order number, `renewed:<order>`, or `maybe:<order>`) columns; `--inspect` adds `sans`, `key`
and `ordered_by`. It is sorted by expiry, soonest first, and ends with a summary
that leads with the work left, such as:

```text
443 EMSIGN certificates outstanding (31 possibly replaced; confirm with --inspect); 51 replaced; 494 of 552 valid certificates need replacing
```

A further `N superseded by newer certificates that also need replacing` part
appears when renewed rows account for the rest, so the counts add up.
Conflicts are shown when more than one signal is active.

The summary and `--group-by` counts ignore `--outstanding` and `--all`: those
choose which rows are *listed*, so the actionable list still shows how many
were replaced. `--latest-only` and `--expiring-within` do narrow the counts, and
the summary then ends with, for example, `counts cover only certificates
expiring within 30 days`; the JSON `summary_scope` records the same. Before
1.4.0rc8, `--outstanding` also narrowed the counts, so its summary always read
`0 replaced`.

`--json` and `--csv` rows carry every field, including `ca`, `product_code`,
`replaced_by`, `replaced_by_ca`, `possibly_replaced_by`, `superseded`,
`possibly_superseded`, `renewed`, `renewed_by` and `outstanding`. The JSON `summary` has
`outstanding`, `replaced` and `possibly_replaced` (a subset of `outstanding`)
alongside the verdict counts.

Exit codes are 0 on success, 1 if the report is incomplete or (with the `ca`
signal on) the product catalog lists no products, and 2 for a usage or config
error. The report is incomplete when a certificate could not be inspected
(including a download with no chain), or when an issued order has no order
number or expiry date. Incomplete orders are logged and listed under
`incomplete` in `--json` rather than dropped. A `--group` filter fails outright
if group names cannot be looked up, rather than silently matching on numbers
alone.

`--output` is the safe way to save a report on Windows: PowerShell 5.1's `>`
writes UTF-16, which most JSON and CSV tools reject. The path is checked before
the report is built. If the file still cannot be opened at the end (for
example, a CSV left open in Excel), the report goes to stdout instead and the
command exits 1, so a long `--inspect` run is not lost.

`--json` records when the run started (`started_at`, also the "now" used for
validity and `days_left`) and when it finished (`ended_at`). `generated_at` is
kept for existing readers and equals `ended_at`; before 1.3.0rc5 it was the
start time.

#### Examples

```bash
# How many emSign certificates are left (instant: orders report + catalog)
certinext replacement-report

# The actionable list, with replacements confirmed, broken down by who ordered them.
# The first run fills the cache (~20 min); later ones take about a minute.
certinext replacement-report --inspect --cache --outstanding --group-by originator

# Track progress over time: save each run
certinext replacement-report --inspect --cache --all --json -o replacement-2026-11-20.json

# Migration per CA
certinext replacement-report --all --group-by ca

# emSign certificates issued after the browser cutoff (untrusted from day one;
# usually an ACME client still on an emSign account)
certinext replacement-report --ca EMSIGN --issued-since 2026-11-16

# Orders the ACME proxy log never sees: portal and API orders
certinext replacement-report --originator CERTInext --originator "CERTInext API" --inspect --cache

certinext replacement-report --inspect --cache --csv -o replace.csv
certinext replacement-report --inspect --cache --cache-dir D:\certinext-cache
```

---

### certinext pending-dcv

`certinext pending-dcv` lists every active domain that has not yet completed
DCV verification. It is a quick read-only diagnostic — no changes are made to
any domain.

#### Arguments

```
--profile NAME          Credential profile for keyring lookup (env: CERTINEXT_PROFILE)
--sandbox               Use the sandbox API and sandbox keyring profile
--account-number ACCT   CertiNext account number (env: CERTINEXT_CLIENT_ID)
--client-secret SECRET  OAuth2 client secret (env: CERTINEXT_CLIENT_SECRET)
--base-url URL          API base URL (default: https://us-api.certinext.io)
--token-url URL         Token endpoint URL (default: https://us-api.certinext.io/oauth/token)
--pattern REGEX         Filter by domain name regex (re.fullmatch, case-insensitive)
--json                  Output raw JSON instead of tabular format
```

#### Examples

```bash
# Credentials from keychain (no flags needed after setup)
certinext pending-dcv

# Use a named profile
certinext pending-dcv --profile prod

# Filter to a specific subdomain pattern
certinext pending-dcv --pattern ".*\.maine\.edu"

# Raw JSON output for scripting
certinext pending-dcv --json | jq '.[] | .domainName'

# Credentials from environment variables
CERTINEXT_CLIENT_ID=ACCT CERTINEXT_CLIENT_SECRET=SECRET certinext pending-dcv
```

### certinext domain-cert-count

`certinext domain-cert-count` shows all registered domains and how many
certificates each one has. It fetches the domain list and the orders report,
then matches each certificate to its most specific registered domain by suffix
— a cert for `host.subdomain.example.org` counts toward `subdomain.example.org`
when that domain is registered, rather than the less-specific `example.org`.

#### Arguments

```
--profile NAME           Credential profile for keyring lookup (env: CERTINEXT_PROFILE)
--sandbox                Use the sandbox API and sandbox keyring profile
--account-number ACCT    CertiNext account number (env: CERTINEXT_CLIENT_ID)
--client-secret SECRET   OAuth2 client secret (env: CERTINEXT_CLIENT_SECRET)
--base-url URL           API base URL (default: https://us-api.certinext.io)
--token-url URL          Token endpoint URL (default: https://us-api.certinext.io/oauth/token)
--status issued|expired  Filter to only issued or only expired certificates
--condense               Show only top-level domains; subdomain counts roll up into their apex
--json                   Output raw JSON instead of tabular format
```

#### Examples

```bash
# All certificates, all statuses (credentials from keychain)
certinext domain-cert-count

# Only issued (active) certificates
certinext domain-cert-count --status issued

# Only expired certificates
certinext domain-cert-count --status expired

# Collapse subdomains — subdomain.example.org rolls into example.org
certinext domain-cert-count --condense

# Condense + issued only
certinext domain-cert-count --condense --status issued

# Raw JSON for scripting
certinext domain-cert-count --json | jq '.[] | select(.certificates != "0")'
```

### certinext issue-cert

`certinext issue-cert` submits a CSR to CertiNext and downloads the issued
certificate.  It reads the domain and SANs directly from the CSR, creates a
certificate order, handles the full lifecycle (agreement, DCV if needed, CSR
submission), and writes the signed PEM to stdout or a file once the CA has
issued it.

Requires the `csr` optional extra — included in the recommended install
command from [Installation](#installation).

#### Arguments

```
# Connection
--profile NAME              Credential profile for keyring lookup (env: CERTINEXT_PROFILE)
--sandbox                   Use the sandbox API and sandbox keyring profile
--account-number ACCT       CertiNext account number (env: CERTINEXT_CLIENT_ID)
--client-secret SECRET      OAuth2 client secret (env: CERTINEXT_CLIENT_SECRET)

# Certificate
csr_file                    PEM-encoded CSR file (positional; omit to read from stdin)
--csr FILE                  Same as positional argument
--type dv|ov|ev             Validation type (default: dv)
--validity YEARS            Validity in years: 1, 2, or 3 (default: 1)
--org-id ID                 Organization ID — required for OV and EV certificates
--product CODE              Product code (X-Product-Code) selecting a specific
                            catalog product; default: API default for the type.
                            List codes with certinext setup defaults.
--domain FQDN               Override the primary domain (default: extracted from CSR CN;
                            required when the CSR has no CN; must be a name in the CSR)
--san FQDN                  Override SANs (default: extracted from CSR; each must be
                            a name in the CSR; repeatable)
--auto-secure-www           Request automatic www-redirect coverage (API default: true)
--ca CA                     The CA this profile's credential issues from (e.g. SSLCOM);
                            turns on the domain-coverage pre-flight (see below)
--skip-preflight            Place the order even if the --ca pre-flight fails

# Requestor (can also be set via environment variables)
--requestor-name NAME       Full name of the requestor (env: CERTINEXT_REQUESTOR_NAME)
--requestor-email EMAIL     Email address of the requestor (env: CERTINEXT_REQUESTOR_EMAIL)
--requestor-phone PHONE     Phone in E.164 format, e.g. +12075551234 (env: CERTINEXT_REQUESTOR_PHONE)
--requestor-designation TTL Job title or designation (env: CERTINEXT_REQUESTOR_DESIGNATION)
--signer-place PLACE        City/location for the subscriber agreement (env: CERTINEXT_SIGNER_PLACE)

# Output / control
-o FILE, --output FILE      Write the certificate PEM bundle to FILE (default: stdout)
--cert-out FILE             Write only the end-entity (leaf) certificate PEM to FILE
--chain-out FILE            Write only the intermediate CA chain PEM to FILE (signing order)
--fullchain-out FILE        Write the leaf-first fullchain PEM (leaf + intermediates) to FILE
--der-out FILE              Write the end-entity certificate in DER (binary) format to FILE
--all-formats-out DIR       Write {domain}.pem and {domain}.der to DIR in one call
--raw-chain                 Emit the chain exactly as the API returns it, unsorted
                            (default: sort into leaf-first signing order; see below)
--wait SECONDS              Seconds to wait for issuance (default: 300; 0 = submit and exit)
--order-id ID               Resume polling an existing order instead of creating a new one
--save-defaults             Store the effective requestor/certificate values as config defaults
-v, --verbose               Increase verbosity (-vvv for debug logging)
--log-format FORMAT         Non-interactive log format: logfmt (default) or json
--log-mode MODE             Non-interactive field verbosity: auto (default), syslog, verbose
--debug-log-path PATH       Append a human-readable DEBUG log (with tracebacks) to PATH (env: CERTINEXT_DEBUG_LOG)
```

**When an output fails.** `--fullchain-out` exits 1 if the download has no
end-entity certificate, rather than writing the intermediates alone. A failed
DER download or write (`--der-out`) is only a warning when a PEM output that
carries the certificate was also requested (`--cert-out`, `--fullchain-out`,
`--output` or `--all-formats-out`); otherwise, including beside `--chain-out`
alone, it exits 1 ([ADR 0029](docs/adr/0029-der-only-output-failure-is-fatal.md)).
In `--all-formats-out` file names, `*` becomes `wildcard` and any character
other than letters, digits, `.`, `-` and `_` becomes `_`.

Requestor and certificate values can also come from stored defaults — see
[Storing issue-cert defaults](#storing-issue-cert-defaults-optional).

#### Examples

```bash
# DV certificate — credentials and requestor info from keychain / env vars
certinext issue-cert example.com.csr

# Read CSR from stdin
certinext issue-cert < example.com.csr

# Save certificate to a file
certinext issue-cert example.com.csr --output example.com.pem

# Write leaf, intermediate chain, and fullchain to separate files
# (the layout nginx, Apache, and HAProxy configs typically expect)
certinext issue-cert example.com.csr --cert-out cert.pem --chain-out chain.pem --fullchain-out fullchain.pem

# Emit the chain exactly as the API returns it, without re-sorting (debugging)
certinext issue-cert example.com.csr --fullchain-out fullchain.pem --raw-chain

# OV certificate with explicit org
certinext issue-cert example.com.csr --type ov --org-id 1234567

# Two-year DV certificate against the sandbox
certinext issue-cert example.com.csr --validity 2 --sandbox

# Submit and exit immediately without waiting for issuance
certinext issue-cert example.com.csr --wait 0

# Resume polling an order created in a previous run
certinext issue-cert --order-id ORDER-ID --wait 600

# Resume and supply the CSR (in case the order is still in pending-csr)
certinext issue-cert --order-id ORDER-ID --csr example.com.csr

# Unattended runs: if the order request gets no response in time, look for the
# order it created and carry on with it (only when exactly one new order matches)
certinext issue-cert example.com.csr --no-domain-check --recover-on-timeout

# Capture the values used on this run as defaults for future runs
certinext issue-cert example.com.csr --type ov --org-id 1234567 --save-defaults
```

To avoid repeating requestor flags on every call, store them once with
`certinext setup defaults` (or `--save-defaults` above), or set environment
variables (which take precedence over stored defaults):

```bash
export CERTINEXT_REQUESTOR_NAME="Jane Doe"
export CERTINEXT_REQUESTOR_EMAIL="jane.doe@example.com"
export CERTINEXT_REQUESTOR_PHONE="+12075551234"
export CERTINEXT_REQUESTOR_DESIGNATION="Systems Administrator"
export CERTINEXT_SIGNER_PLACE="Portland, ME"

certinext issue-cert example.com.csr --output example.com.pem
```

#### Choosing the CA (SSL.com)

**The API credential picks the CA, not the command.** A REST credential set
to SSL.com on the CertiNext API Credentials page issues every order from
SSL.com, and an emSign one from emSign. No flag can change that. To use
both, keep one profile per credential (see
[Named profiles](#named-profiles)). Keep ordering with your usual InCommon
product codes; the vendor translates them for an SSL.com credential.

`--ca` tells `issue-cert` which CA the profile's credential issues from.
Before ordering, it checks that every name on the certificate is covered
by an active, DCV-verified domain record of that CA, and stops (exit 1,
listing the names) if one is not. That catches a missing SSL.com domain
record before an order exists to cancel. The check counts a verified parent
as covering its subdomains, so it can pass an order the CA later rejects,
but it never blocks one that would succeed. Store it per profile as
`ca = "SSLCOM"` so you don't repeat it. `--skip-preflight` bypasses it.

```bash
certinext issue-cert example.com.csr --profile sslcom --ca SSLCOM
```

Once the certificate is issued, the log line `Certificate issued` names the
leaf's issuer.

#### Certificate lifecycle

The tool handles the full CertiNext order lifecycle automatically:

1. **`pending-approval`** — waits for CA approval (no action needed)
2. **`pending-agreement`** — accepts the subscriber agreement on your behalf
3. **`pending-dcv`** — logs challenge details and triggers verification; in
   environments where domains are pre-validated (e.g. University of Maine
   System), DCV auto-resolves without manual intervention
4. **`pending-csr`** — submits the provided CSR
5. **`issued`** — downloads and writes the PEM certificate chain

If the order does not reach `issued` within `--wait` seconds, the tool exits
with code 1 and prints the order ID so you can resume with `--order-id`.

### certinext parent-dcv-status

`certinext parent-dcv-status` shows DCV status and expiry for every domain
that requires direct DCV validation — either because it has no registered
ancestor in the account, or because its own NS records form a DNS zone
boundary that blocks DCV inheritance from a parent.

By default an NS lookup is performed for each domain to detect zone
boundaries (requires `certinext[dns]`). Use `--no-ns-check` to skip DNS
lookups and list only account-level parents.

#### Arguments

```
--pattern REGEX         Filter domains by regex before identifying parents (re.fullmatch)
--status STATUS         Filter by DCV status: all (default), verified, expiring, pending, expired
--expiring-days DAYS    Days ahead to flag as expiring soon (default: 30)
--json                  Output raw JSON instead of tabular format
--no-ns-check           Skip DNS NS lookups; list account-level parents only
-v, --verbose           Increase verbosity (-v shows progress, -vvv enables debug logging)
--log-format FORMAT     Non-interactive log format: logfmt (default) or json
--log-mode MODE         Non-interactive field verbosity: auto (default), syslog, verbose
--debug-log-path PATH   Append a human-readable DEBUG log (with tracebacks) to PATH (env: CERTINEXT_DEBUG_LOG)
```

#### Examples

```bash
# All parent domains with DCV status
certinext parent-dcv-status --sandbox

# Only domains expiring within 60 days
certinext parent-dcv-status --status expiring --expiring-days 60

# Skip DNS NS checks (faster, account-level parents only)
certinext parent-dcv-status --no-ns-check

# Raw JSON for scripting
certinext parent-dcv-status --json | jq '.[] | select(.dcv_status != "VERIFIED")'
```

---

### certinext healthcheck

`certinext healthcheck` probes (nearly) every read-only CertiNext endpoint the
library exposes, classifies each result, and prints a scannable report of what
works for the credentials it was given. It is **read-only and safe to run
against production** — it only ever issues GETs and never mutates anything.

Use it to answer two questions the CertiNext API makes surprisingly hard:

- *"What should work with our library right now, against this account?"* — the
  vendor changes behaviour that affects some orgs and environments but not
  others, and drifts over time.
- *(future, with fine-grained API keys)* *"Does this key have exactly the
  access it should?"* — a `DENIED` outcome is the permission-denied signal.

Probes run in two tiers. **Tier 1** needs no input and always runs. **Tier 2**
needs an ID derived from a Tier-1 result (a specific organization, product,
domain, or order); when that input is unavailable the probe is reported
`SKIPPED`, never as a failure. Use `--quick` to run Tier 1 only.

#### Outcomes

| Outcome | Meaning | Fails the run? |
|---|---|---|
| `PASS` | 2xx with data (or a legitimately empty result) | no |
| `EMPTY` | 2xx but unexpectedly empty where a baseline says it shouldn't be | only with `--strict` |
| `DENIED` | 401/403, or a token error naming `invalid_client` | yes |
| `NOT_FOUND` | 404 | yes |
| `SERVER_BUG` | 422 or 5xx — the raw RFC 7807 body is captured verbatim | yes |
| `RATE_LIMITED` | 429 | no |
| `NETWORK` | connection/timeout error with no HTTP response | yes |
| `SKIPPED` | a Tier-2 probe whose derived input was unavailable | no |

The process exits non-zero when any probe is `DENIED`, `NOT_FOUND`,
`SERVER_BUG`, or `NETWORK`. Add `--strict` to also fail on `EMPTY`.

#### Case study: the June 2026 `/domains` 422 (resolved)

In mid-June 2026 the CertiNext `/domains` list endpoint returned a generic
HTTP 422 for every request made with our production credentials (CertiNext
ticket #131869). The root cause turned out to be on the account side — a
credentials/provisioning problem, resolved 2026-06-25 by issuing new OAuth
client credentials — not a fault in this library.

While it lasted, `certinext healthcheck` reported the domain-list probe as
`SERVER_BUG` (with the raw RFC 7807 body captured verbatim) and the per-domain
Tier-2 probes that depend on a domain from that list as `SKIPPED`, so the run
exited non-zero. That is exactly the behaviour the tool exists for: it
pinpointed the broken endpoint and preserved the server's own error body,
instead of letting the failure surface as a confusing crash downstream. As of
2026-07-02 both production and sandbox runs are fully green.

#### Arguments

```
--quick                 Run Tier-1 probes only (skip derived-input Tier-2 probes)
--strict                Also exit non-zero on an unexpectedly empty baseline list (EMPTY)
--json                  Write the full results (with raw error bodies) as JSON
-v, --verbose           Increase verbosity (-v progress, -vvv per-probe debug)
--log-format FORMAT     Non-interactive log format: logfmt (default) or json
--log-mode MODE         Non-interactive field verbosity: auto (default), syslog, verbose
--debug-log-path PATH   Append a human-readable DEBUG log (with tracebacks) to PATH (env: CERTINEXT_DEBUG_LOG)
```

#### Examples

```bash
# Probe the sandbox and show progress
certinext healthcheck --sandbox -v

# Probe production (read-only) — surfaces any endpoint that is down for this account
certinext healthcheck

# Tier-1 only, for a fast auth/connectivity canary
certinext healthcheck --quick

# Machine-readable output, with the raw RFC 7807 body for any 422
certinext healthcheck --json | python -m json.tool

# Nightly cron that alerts on regressions via the exit code
certinext healthcheck 2>> /var/log/certinext-health.log || mail -s "CertiNext health" ops@example.edu
```

---

## Log output

All CLI scripts write diagnostic messages to **stderr**. The format adapts to
the environment automatically:

| Context | Format |
|---|---|
| Interactive terminal (TTY) | `HH:MM:SS [level] event  field=value …` — human-readable, local time |
| Non-TTY (cron, redirected stderr) | `key=value` lines (logfmt) by default — auto-extracted by Splunk and other aggregators with no per-sourcetype configuration; pass `--log-format json` for one JSON object per line instead |

**Verbosity flags** (cumulative, same for all scripts):

| Flag | Effect |
|---|---|
| `-v` | Show extra context fields (`correlation_id`, `pid`, credential profile, domain filters) |
| `-vvv` | Enable DEBUG logging |
| `-vvvv` | Also enable third-party DEBUG output (httpx, keyring) |

**`--log-mode`** controls whether non-TTY output drops the `timestamp`/`pid`
fields as redundant with journald/syslog's own stamping:

| Mode | Effect |
|---|---|
| `auto` (default) | Drop the fields when running under systemd (`INVOCATION_ID`/`JOURNAL_STREAM` detected); keep them otherwise |
| `syslog` | Always drop the fields, even with no systemd signal — for cron output piped through `logger(1)` |
| `verbose` | Always keep the fields, even under systemd — for interactively debugging a unit's output |

**`--debug-log-path PATH`** (env: `CERTINEXT_DEBUG_LOG`) appends a DEBUG-level
log to `PATH`, independent of `-v` — every event, including full tracebacks, so
an unattended run's failure is never lost even at the default verbosity. Off
unless a path is given; rotate it with logrotate, not this tool. `-v` still
controls only what appears on stderr/the journal.

This file is written in the same human-readable format you get on a terminal,
with tracebacks spanning real lines, because it is meant to be read over SSH
after a failure rather than shipped to a log aggregator:

```text
2026-06-03T14:00:01.234567Z [error    ] Zabbix push failed   correlation_id=ab88ea9b env=prod
Traceback (most recent call last):
  File "/opt/certinext-zabbix/zabbix_push.py", line 142, in push
    sender.send(packet)
RecursionError: maximum recursion depth exceeded
```

Library callers that do want a machine-parseable file can pass
`debug_log_format=DebugLogFormat.JSON` to `setup_logging()` for one JSON object
per line instead. There is no CLI flag for it — see
[ADR 0012](docs/adr/0012-debug-log-host-local-console-format.md) for why the
default flipped and why the file is deliberately not ingested into Splunk.

**Cron example** — capture logfmt output and a debug sidecar to files:

```bash
certinext parent-dcv-status --sandbox --debug-log-path /var/log/certinext/debug.log 2>> /var/log/certinext.log
```

Each line of the stderr stream with `--log-format json` is a self-contained JSON object:

```json
{"timestamp": "2026-06-03T14:00:01.234Z", "level": "info", "event": "Connecting", "account": "ACCT-XXXXXXXXXX", "profile": "default", "url": "https://us-api.certinext.io"}
{"timestamp": "2026-06-03T14:00:02.456Z", "level": "info", "event": "Fetched domains", "count": 234}
```

---

## Python library

### Creating a session

```python
import certinext

sess = certinext.session(
    client_id="YOUR_ACCOUNT_NUMBER",
    client_secret="YOUR_CLIENT_SECRET",
)
```

<details>
<summary>All session() parameters</summary>

```python
sess = certinext.session(
    client_id="YOUR_ACCOUNT_NUMBER",
    client_secret="YOUR_CLIENT_SECRET",
    scope="",           # optional
    sandbox=False,      # True → use sandbox endpoints automatically
    base_url="",        # override; defaults to production (or sandbox when sandbox=True)
    token_url="",       # override; defaults to <base_url>/oauth/token when base_url is given
    timeout=None,       # httpx.Timeout or seconds; default 10s connect / 60s read
    create_timeout=None,  # certificate creation only; default 10s connect / 180s read
    client_secret_file=None,  # path to a file holding the secret, instead of client_secret
    retry=None,         # certinext.RetryPolicy() retries reads on 429/502/503/504
    proxy=None,         # "http://proxy.example.edu:3128"; overrides HTTPS_PROXY/NO_PROXY
    verify=None,        # ssl.SSLContext or CA bundle path; see Proxies and CA trust below
)
```

Certificate creation (`POST /ssl-certificates`) gets its own, longer read
timeout because the vendor can take over a minute to answer while still
creating the order. See [A timed-out certificate order](#a-timed-out-certificate-order).

When `sandbox=True`, `base_url` and `token_url` default to the sandbox endpoints
(`https://sandbox-us-api.certinext.io`). Explicit `base_url` / `token_url` values
always take precedence over the `sandbox` flag.

</details>

The session obtains and caches an OAuth 2.0 bearer token automatically, refreshing it before it expires.

`base_url` and `token_url` must be absolute `https://` URLs with no query
string or fragment (not even a bare `?` or `#`); anything else raises
`ValueError` when the session is created. The CLI reports a bad endpoint,
from `--base-url`/`--token-url` or the config file, as `Error: ...` and exits
2. The client never follows redirects, so a response cannot re-route an
authenticated request. A 3xx from an API call raises `CertiNextAPIError`,
whose message names the `Location` target (when the response has one) with
its query and fragment dropped; a 3xx from the token endpoint raises
`CertiNextAuthError`
([ADR 0035](docs/adr/0035-no-redirects-https-only-endpoints.md)).

A session holds an HTTP connection pool. Use it as a context manager, or call
`sess.close()` when you are done, to release it:

```python
with certinext.session(
    client_id="ACCOUNT_NUMBER", client_secret="CLIENT_SECRET"
) as sess:
    order = sess.ssl.get("ORDER-XXXXX")
```

### Proxies and CA trust

Both settings apply to every request, the OAuth token request included.

- **`proxy=`** sends traffic through the given proxy and replaces the
  environment's proxy settings (`HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`).
  Leave it `None` to keep using the environment.
- **`verify=`** sets which CAs to trust: an `ssl.SSLContext` or the path to
  a PEM CA bundle. A path that doesn't exist raises `FileNotFoundError`,
  a directory raises `IsADirectoryError`, and a FIFO or other special file
  raises `OSError`, naming the path.
- With **`verify=None`** (the default), `SSL_CERT_FILE` (or else
  `SSL_CERT_DIR`) is honoured when it names a file (directory) that exists,
  for example a TLS-inspecting proxy's CA. The choice is made once, when
  the session is built: a file's certificates are read then, and a
  directory's are looked up from it as needed. When it names something
  missing, certinext logs one
  WARNING with the path and uses the bundled `certifi` store instead. When
  it names the wrong kind of thing (a directory or special file in
  `SSL_CERT_FILE`, anything but a directory in `SSL_CERT_DIR`), building
  the session raises an `OSError` subclass naming the variable and path.
  A path certinext can't check (for example under a parent directory it
  can't search) raises the operating system's own error, which names the
  path but not the variable. Splunk 10.2 exports `SSL_CERT_FILE=$SPLUNK_HOME/openssl/cert.pem`
  without shipping that file; before 1.5.0rc4 this made `certinext.session()`
  fail with a bare `FileNotFoundError`.

```python
import ssl
import certinext

sess = certinext.session(
    client_id="YOUR_ACCOUNT_NUMBER",
    client_secret="YOUR_CLIENT_SECRET",
    proxy="http://proxy.example.edu:3128",
    verify=ssl.create_default_context(cafile="/etc/pki/tls/certs/ca-bundle.crt"),
)
```

Why it works this way: [ADR 0034](docs/adr/0034-explicit-proxy-and-verify-ignore-missing-ssl-cert-file.md).

### Supported API

Through 1.x, certinext keeps these compatible
([ADR 0028](docs/adr/0028-public-api-surface.md)):

- everything exported from the root package (`certinext.__all__`);
- every module whose name has no leading underscore, and its public names:
  for example `certinext.exceptions`, `certinext.models.domains`,
  `certinext.cli_support`, `certinext.settings` and `certinext.replacement`.

Anything with a leading underscore (`certinext._v3`, `certinext.models._base`)
and the `certinext.cli` command-line package are internal and may change in
any release.

### Building your own CLI on certinext

Two public modules exist so external scripts get the same connection
resolution, credential handling, and log formatting as the bundled CLI —
without copying any of it:

- **`certinext.cli_support`** — framework-agnostic: `resolve_connection()`,
  `build_session()`, `setup_logging()`, `prompt_stderr()`,
  `require_credential()`, `fatal_api_error()`, `log_caught_exception()`,
  `format_truncated_traceback()`. Depends on no argument-parsing library
  and works without the `cli` extra (saving stored defaults is the
  exception: that write needs `tomlkit`).
- **`certinext.cli_options`** — typer-specific, so it needs
  `certinext[cli]`: `Annotated` option aliases
  (`ProfileOption`, `SandboxOption`, `BaseUrlOption`, `TokenUrlOption`,
  `AccountNumberOption`, `ClientSecretOption`, `ScopeOption`, `JsonOption`,
  `VerboseOption`, `LogFormatOption`, `LogModeOption`, `DebugLogPathOption`)
  carrying the exact flag spellings and help text of the bundled `certinext`
  CLI, plus `connect()` which chains `resolve_connection()` + `build_session()`.

```python
import typer
from certinext.cli_options import ProfileOption, SandboxOption, VerboseOption, connect
from certinext.cli_support import setup_logging

app = typer.Typer()

@app.command()
def my_command(
    profile: ProfileOption = None,
    sandbox: SandboxOption = False,
    verbose: VerboseOption = 0,
) -> None:
    setup_logging(verbose)
    sess = connect(profile=profile, sandbox=sandbox)
    ...
```

Non-interactive (redirected/cron) output defaults to logfmt (`key=value`)
lines — Splunk and other log aggregators auto-extract those with no
per-sourcetype configuration, unlike JSON, which only gets that treatment if
the *entire* line is valid JSON. Pass `log_format=LogFormat.JSON` (or
`--log-format json` via `LogFormatOption`) to opt back into one JSON object
per line.

`setup_logging()` also accepts optional hooks for scripts with extra run
context — `extra_priority_keys=` (field order of e.g. `correlation_id`/`pid`
in non-interactive output), `console_quiet_keys=` (fields hidden from
interactive output at verbosity 0), and `quiet_loggers=` (additional
third-party loggers capped at WARNING below `-vvvv`); plus `log_mode=`
(`LogMode`, drop redundant `timestamp`/`pid` under systemd — see
[Log output](#log-output)), `debug_log_path=` (always-on DEBUG sidecar file,
independent of verbosity) and `debug_log_format=` (`DebugLogFormat`, that
file's on-disk format — human-readable `console` by default, `json` for one
object per line).

#### Logging a caught exception

`log_caught_exception(log, event, exc)` emits one concise, syslog-safe line
(`error`, `error_type`, and a hint to re-run at higher verbosity) and pairs it
with a DEBUG-level record carrying the full traceback — which reaches the
`debug_log_path` sidecar even at default verbosity:

```python
from certinext.cli_support import log_caught_exception

for domain in domains:
    try:
        domain.refresh()
    except CertiNextAPIError as exc:
        # No traceback on the visible line: this is inside a loop.
        log_caught_exception(log, "Failed to refresh domain", exc,
                             level="warning", domain=domain.name)
```

Pass `include_traceback=True` to attach the traceback to the *visible* line as
a quoted `exception` field, capped at `TRACEBACK_BYTE_LIMIT` characters. That
gets a stack into the journal — and therefore into a log aggregator — without
host access:

```python
try:
    run()
except Exception as exc:
    # Top-level handler: fires at most once per run, so a stack is affordable.
    log_caught_exception(log, "Unexpected error", exc, include_traceback=True)
```

**Only use it at a handler that can fire once per run.** Inside a loop it
emits one stack per iteration, which is what the default exists to prevent.

Truncation happens in Python rather than being left to rsyslog's 8K message
cap, because that cap discards the *tail* of a message — the innermost frames
and the exception itself. One bound applies:

| Constant | Default | What it bounds |
|---|---|---|
| `TRACEBACK_BYTE_LIMIT` | 4000 | Characters in the whole result, trimmed from the middle |

When it trims, both ends survive — the head names the call site, the tail keeps
the innermost frames and the exception line — with an elision marker between
them. No frame limit is applied by default: CPython already collapses repeated
frames into `[Previous line repeated N more times]`, so even a 965-frame
recursion formatted to 3971 characters and fitted whole. Spending the budget on
innermost frames instead, as this helper used to, is actively harmful on a deep
stack — those frames are whatever incidental code occupied frame ~1000, not the
fault (see [ADR 0015](docs/adr/0015-traceback-trim-the-middle-not-the-head.md)).
The `limit` argument still passes a frame limit through for callers that want
one; note it applies **per exception in a `__cause__`/`__context__` chain**, so
it multiplies with chain length and does not bound the total.

**Double quotes are replaced with single quotes in every field value** of
logfmt output — not just the traceback. Splunk's automatic `key=value`
extraction does not understand `\"` inside a quoted value, so a single `"`
anywhere on the line ends that field early and everything after it is
mis-parsed as further key/value pairs, corrupting **every** field including
`correlation_id`. Partial coverage is close to no coverage, so the substitution
runs as a processor on the logfmt chain rather than at each call site: `error`,
`hint`, any `**context` you attach, and the `exception` field are all covered.
This is realistic rather than theoretical — a proxy returning an HTML error
page instead of JSON yields an error body that is wall-to-wall double quotes.

Two deliberate exclusions: **JSON output is left untouched** (its escaping is
understood by every JSON parser, so rewriting it would lose fidelity for no
gain), and keys are never rewritten — only values, since keys are code-defined
identifiers. The paired DEBUG record always keeps the full, untruncated
traceback, so the debug-log sidecar stays the byte-exact full-fidelity copy.
See [ADR 0016](docs/adr/0016-sanitize-quotes-in-a-processor-not-per-call-site.md)
and [ADR 0014](docs/adr/0014-traceback-on-the-operational-log-line.md).

### Working with domains

#### List all domains

```python
domains = sess.domain.get_list()
for d in domains:
    print(d)
```

With no `offset`/`limit`, `get_list()` returns the **complete** account,
paging under an explicit `sortBy=domainName` sort behind the scenes — that
sort is a stable total order regardless of account size.

Pass `offset` and `limit` explicitly to fetch a single raw server page
instead, under whichever ordering the API applies by default:

```python
page = sess.domain.get_list(offset=50, limit=25)
```

> **Note:** the API's default sort order for a raw page like this is not a
> stable total order across offset values — rows can be skipped or
> duplicated between pages if you loop `offset` yourself. Omit
> `offset`/`limit` for a reliable full list instead.

Filter by status server-side (reduces data transferred):

```python
# Only active domains with pending or rejected DCV
domains = sess.domain.get_list(domain_status="ACTIVE", dcv_status="PENDING,REJECTED,EXPIRED")
```

> **Note:** The API `search` parameter matches exact FQDNs and substrings
> (LIKE) server-side, confirmed working in **both** sandbox and production
> as of 2026-07-08 ([GitLab issue #2](https://gitlab.its.maine.edu/sysadmin/python-libs/certinext/-/issues/2),
> closed). Results are still capped at the server's ~50-row default page
> when passing `offset`/`limit` explicitly; the fetch-all path above pages
> around that. `search` only does substring containment — for regex
> features it can't express (alternation, anchoring, wildcards), use
> `pattern` below.

Filter by name with a regex (applied client-side after the API response) —
use this when you need alternation, anchoring, or wildcards that the
substring-only `search` can't express:

```python
# Exact match
domains = sess.domain.get_list(pattern=r"maine\.edu")

# Multiple names via alternation
domains = sess.domain.get_list(pattern=r"maine\.edu|umaine\.edu")

# Subdomain wildcard
domains = sess.domain.get_list(pattern=r".*\.maine\.edu")
```

`pattern` uses `re.fullmatch` with `re.IGNORECASE`, so it must match the entire
domain name. Combine with status filters to narrow the API response first:

```python
domains = sess.domain.get_list(domain_status="ACTIVE", pattern=r".*\.maine\.edu")
```

#### List domains needing DCV

`get_pending_dcv()` returns active domains that have not yet completed DCV
verification. It filters `domainStatus=ACTIVE` server-side and applies the
DCV-status half (`domain.needs_dcv`, i.e. anything other than `VERIFIED`)
client-side.

> **Note:** Probe R02 confirmed the combined `domainStatus`+`dcvStatus` filter
> is accepted in both environments (2026-07-02, GitLab issue #6), so the
> `domainStatus=ACTIVE` half moved server-side in 1.0. The `dcvStatus` half
> stays client-side deliberately: "needs DCV" means *anything other than
> `VERIFIED`*, and the server cannot express that as a single filter value —
> an allow-list filter would also silently drop unknown future statuses.
> (`dcvStatus=EXPIRED` returning 400 is expected, permanent behavior —
> `EXPIRED` isn't a valid `dcvStatus` value, vendor-confirmed on #135290 /
> issue #6, closed 2026-07-10 — not something to revisit.)

```python
pending = sess.domain.get_pending_dcv()

# Narrow to a subset by name
pending = sess.domain.get_pending_dcv(pattern=r".*\.maine\.edu")
```

#### Get a domain

Look up by domain name or by domain ID:

```python
domain = sess.domain.get("maine.edu")
domain = sess.domain.get("vuxwZgEXWWFXQQWC-3zElI5VlhinKlE8xyYJqfeYNtFE0SAP")
```

When a name is passed (contains a `.`), the library lists all domains and finds the match. When an ID is passed, it calls the single-domain endpoint directly. A name can have one record per CA. See [More than one CA](#more-than-one-ca-sslcom-and-others-to-come) and `validated_by=`.

#### Create a domain

```python
domain = sess.domain.create("newdomain.example.com", dcv_method="dns-txt")
```

#### Renew an existing domain

`mode="renew"` renews an existing, independently-verified (ADN) domain that
is `EXPIRED` or within its renewal window. It does **not** work for domains
that are inherited from a verified parent — the API rejects those.

```python
domain = sess.domain.create(
    "maine.edu", organization_id="...", dcv_method="dns-txt", mode="renew"
)
```

#### More than one CA (SSL.com, and others to come)

Since November 2026 a domain can be validated by **SSL.com** as well as
emSign (the eMudhra replacement). The vendor plans to add more CAs. The
library follows four rules:

- **`domain.ca`** is `"EMSIGN"` when the API omits `validatedBy`, which is
  how it reports emSign. Otherwise it's the wire value upper-cased
  (`"SSLCOM"`). Unknown future CAs pass through unchanged. JSON `null` counts
  as absent (emSign). A `validatedBy` that is present but blank is malformed:
  `ca` is `"UNKNOWN"` (`certinext.models.domains.UNKNOWN_CA`) and `is_emsign`
  is `False`, so the emSign-only writes refuse it. `domain.is_emsign` is the
  check to branch on.
- **One name can have one record per CA.** `get_list()` can return
  `maine.edu` twice. `sess.domain.get("maine.edu")` returns the emSign record
  and logs a warning if there's also another. Pass `validated_by="SSLCOM"` to
  choose a record. If a name has several records and none is emSign, `get()`
  raises `ValueError` instead of guessing.
  `get_list(validated_by="SSLCOM")` filters by CA. The filter runs on the
  server and again in the client, because prod's spec didn't have it yet as
  of 2026-11-05.
- **Only emSign uses the rotating-token challenge.** For any other CA,
  `DcvInfo.token` / `host` stay `""`. The challenge is `record_name` (a
  **fully-qualified** DNS name or URL, not a prefix) and `record_value`, plus
  every alternative in `options`. Don't build `f"{dcv.host}.{domain}"` for a
  non-emSign domain.
- **The emSign-only write methods refuse every other CA.**
  `change_dcv_method()` and `reinitiate_dcv()` raise `ValueError` for any
  domain that isn't emSign, including CAs this library doesn't know yet. Both
  first re-read `GET /domains/{id}/dcv` and refuse if either that payload or
  the `Domain` object names another CA, so a `Domain` fetched before a CA
  change can't slip the write through (one extra GET per call). For
  those domains, publish the selected option's record and call `verify()`. To
  check a different option, pass `verify(option_id=...)`.

```python
dcv = domain.get_dcv()
if dcv.is_emsign:
    publish_txt(domain.name, dcv.token)             # emSign: token at the apex
else:
    publish(dcv.record_name, dcv.record_value)      # e.g. _validation-persist.maine.edu
    domain.verify()

# Create a domain for an explicit CA; when omitted the account decides
sess.domain.create("newdomain.example.com", dcv_method="dns-persist", ca="SSLCOM")
```

**Ordering from SSL.com: the API credential picks the CA.** Each REST
credential is bound to one CA on the portal's API Credentials page, and an
order goes to that CA. No request field routes it (ADR 0020 amendment,
GitLab #39). To issue from SSL.com, use a credential profile switched to
SSL.com.

> **Known issue: EMS-1162 with SSL.com product codes.** Sending an SSL.com
> code (1011-1020) as `product_code` (the `X-Product-Code` header) returns
> 422 `[EMS-1162] Invalid Product Code`, even on an SSL.com credential.
> **Send the InCommon code instead.** On an SSL.com credential the vendor
> translates InCommon codes into the matching SSL.com product: `970` (DV)
> issued an SSL.com DV certificate, and `971` (DV Wildcard) issued an SSL.com
> wildcard (sandbox, 2026-11-09). `955` (OV) issued an SSL.com OV certificate,
> reported as product `1015` (sandbox, 2026-11-10). With `product_code` unset
> you get the default DV. The UCC and 30/45/90-day codes have not been tried
> yet, and the vendor hasn't confirmed this behaviour (#39). Also, the SSL.com
> certificate's lifetime is set by the CA, not by `validity_years`: the
> staging certificate lasted 90 days on `validity_years=1`.

Before ordering, check that the CA your credential uses has validated every
name. `uncovered_names()` is that pre-flight. It fetches the CA's domain
records once and treats a parent as covering its subdomains and wildcards.
It errs towards passing, because a list row can't show per-option scope: a
wrong pass costs a vendor reject, while a wrong block would stop issuance.

```python
names = ["www.maine.edu", "*.its.maine.edu"]
missing = sess.domain.uncovered_names(names, ca="SSLCOM")
if missing:
    raise SystemExit(f"not validated for SSL.com: {missing}")
order = sess.ssl.create_dv(...)          # InCommon code (e.g. 970) or unset; never 1011+

record = sess.domain.find_covering("www.maine.edu", "SSLCOM")   # the Domain, or None
```

<details>
<summary>Domain properties and DcvInfo fields</summary>

#### Domain properties

| Property | Type | Description |
|---|---|---|
| `id` | `str \| None` | Domain ID |
| `name` | `str \| None` | Domain name (FQDN). Settable, but only updates the local object — does not persist to the API. |
| `status` | `str \| None` | `ACTIVE`, `INACTIVE`, or `EXPIRED` |
| `dcv_status` | `str \| None` | `VERIFIED`, `PENDING`, `REJECTED`, `EXPIRED`, etc. |
| `organization_id` | `str \| None` | Organization ID |
| `organization_name` | `str \| None` | Organization display name |
| `created_at` | `datetime \| None` | Creation timestamp (timezone-aware UTC) |
| `verified_at` | `datetime \| None` | Timestamp DCV was last completed, or `None` if not yet verified |
| `dcv_expires` | `datetime \| None` | DCV token expiry (timezone-aware UTC); only set once DCV has completed |
| `needs_dcv` | `bool` | `True` if status is `ACTIVE` and `dcv_status` is not `VERIFIED` |
| `validated_by` | `str \| None` | Raw wire `validatedBy` (`SSLCOM`, ...); `None` means emSign |
| `ca` | `str` | Validating CA, `EMSIGN` when `validatedBy` is absent |
| `is_emsign` | `bool` | `True` for emSign, the only CA using `DcvInfo.token` |

`Domain` objects support `str()` and `repr()`:

```python
print(domain)
# Domain: maine.edu
#   id:              vuxwZgEXWWFXQQWC-...
#   status:          ACTIVE
#   dcv_status:      VERIFIED
#   validated_by:    EMSIGN
#   dcv_expires:     2026-12-14 00:00:00+00:00   (only shown once DCV has completed)
#   organization:    University of Maine System
#   created:         2026-05-04 21:27:14+00:00

repr(domain)
# Domain(name='maine.edu', status='ACTIVE')
```

#### DcvInfo

`domain.get_dcv()` returns a `DcvInfo` model with the following fields:

| Field | Type | Description |
|---|---|---|
| `method` | `str` | DCV method in upper case, normally `DNS-TXT` or `HTTP-URL`; SSL.com domains also report `DNS-PERSIST` / `DNS-CNAME`. On an emSign domain, methods the library doesn't recognise are returned as-is with a warning logged rather than raising. |
| `token` | `str` | **emSign only.** Challenge value to publish (TXT record content for DNS-TXT, file token for HTTP-URL). Always `""` for other CAs. |
| `host` | `str` | **emSign only.** Sub-domain prefix for the challenge record. Empty string if not returned by the API. |
| `token_expiry` | `datetime \| None` | Timezone-aware UTC expiry of the challenge, or `None` if absent/unparseable. Check this (or an empty `token`) before calling `domain.reinitiate_dcv()`. |
| `ca` / `is_emsign` | `str` / `bool` | Validating CA (`EMSIGN` when `validatedBy` is absent). Branch on `is_emsign`. |
| `record_name` | `str` | Non-emSign: **fully-qualified** record name (or URL) of the selected option. |
| `record_value` | `str` | Non-emSign: value to publish at `record_name`. |
| `option_id` / `selected_option` | `str \| None` / `DcvOption \| None` | Non-emSign: the option CertiNext currently checks. |
| `options` | `list[DcvOption]` | Non-emSign: every option the CA offers (`option_id`, `method`, `br_method`, `record_name`, `record_value`, `covers_name`, `exact_name`, `expires_at`). |
| `ca_status` | `str \| None` | Non-emSign: the CA's own state (SSL.com: `PENDING`, `UNDER_REVIEW`, `VALIDATED`, `EXPIRED`). |

</details>

#### Domain methods

```python
# Re-fetch from API and update the object in place
domain.refresh()

# Deactivate (updates the object in place, returns self)
domain.deactivate()

# DCV — Domain Control Validation
dcv = domain.get_dcv()             # returns DcvInfo(method, token, host, token_expiry)
print(dcv.method)                  # e.g. "DNS-TXT" or "HTTP-URL"
print(dcv.token)                   # challenge value to publish
print(dcv.host)                    # sub-domain prefix for the challenge record
print(dcv.token_expiry)            # UTC datetime, or None

result = domain.verify()           # trigger verification; returns a DcvVerifyResult summary
domain.verify(option_id="...")     # non-emSign only: check a different entry of dcv.options
domain.change_dcv_method("DNS-TXT")   # emSign only; accepted values: "DNS-TXT", "HTTP-URL"
                                      # (raises ValueError for any other CA)
domain.reinitiate_dcv()            # emSign only: force a fresh challenge token

# DCV attempts (typed; read-only)
for row in domain.dcv_attempts():  # every page, newest first -> list[DcvAttemptSummary]
    print(row.attempt_id, row.attempted_at, row.overall_status, row.failure_class)
attempt = domain.get_dcv_attempt(row.attempt_id)  # -> DcvAttempt with .diagnostics
latest = domain.latest_dcv_attempt()  # newest attempt's details, or None if there are none
if latest and latest.diagnostics:
    print(latest.status, latest.diagnostics.failure_class or latest.diagnostics.ca_status)

# Is the DCV token about to expire?
if domain.dcv_expires_soon(days=30):
    print(f"{domain.name} needs re-validation soon")

# Does a same-org registered ancestor already cover this domain's DCV?
# (used by `certinext parent-dcv-status`; pass check_ns=True for the
# optional NS zone-boundary check, which requires certinext[dns] — see
# that command's section above for when it's still useful)
all_domains = sess.domain.get_list()
parent = domain.dcv_covering_parent(all_domains)

# Get the raw API response dict, or a flat dict[str, str] for tabular display
raw = domain.as_dict()
row = domain.to_row()
```

An SSL.com-validated domain keeps only its CA's latest result: its history
is one row with attempt id `"sslcom-latest"` (`certinext.SSLCOM_LATEST`), and
its diagnostics carry `ca_status`, `ca_message`, `mpic` and `valid_till`.
emSign attempts have numeric ids and per-resolver `perspectives`,
`consensus` and `next_steps` instead.

`latest_dcv_attempt()` reads the newest history row and fetches it by id. It
avoids `GET .../dcv/attempts/last`, which in production returns 404 for most
emSign domains even when they have history.

`last_dcv_attempt()` and `dcv_attempt_history()` (raw dicts; the latter only
the first page) are deprecated since 1.5.0 and will be removed in 2.0.

#### Example: verify all pending domains

```python
import certinext

sess = certinext.session(
    client_id="YOUR_ACCOUNT_NUMBER",
    client_secret="YOUR_CLIENT_SECRET",
)

# get_pending_dcv() filters domainStatus=ACTIVE server-side; the DCV-status
# half (needs_dcv, i.e. != VERIFIED) stays client-side (see note above).
for domain in sess.domain.get_pending_dcv():
    print(f"Verifying {domain.name} ...")
    domain.verify()
```

Or check `needs_dcv` manually if you already have a full domain list:

```python
for domain in sess.domain.get_list():
    if domain.needs_dcv:
        print(f"Verifying {domain.name} ...")
        domain.verify()
```

### Working with orders

`sess.orders` provides access to the CertiNext orders report API
(`GET /api/certinext/v2/reports/orders`).

#### Fetch all orders

```python
orders = sess.orders.get_list()
for o in orders:
    print(o.common_name, o.certificate_status)
```

Filter by certificate status:

```python
issued = sess.orders.get_list(status="issued")
expired = sess.orders.get_list(status="expired")
```

`get_list()` paginates automatically. Use `get_page()` for manual control:

```python
page = sess.orders.get_page(page=1, size=50, status="issued")
```

Bound the fetch to a date range with `since`/`until` (both inclusive) to
avoid re-fetching the entire order history on every call:

```python
from datetime import date

recent = sess.orders.get_list(status="issued", since=date(2026, 7, 1), until=date(2026, 7, 31))
```

Limit any of these to one billing group with `group_number=` (a
`Group.group_number` from `sess.accounts.list_groups()`); the server
filters, and rejects a non-numeric value with HTTP 422. The same keyword
works on `sess.ledger.get_page()`/`get_list()` and
`sess.catalog.list_products()`:

```python
group_orders = sess.orders.get_list(group_number="1234567890")
group_products = sess.catalog.list_products(group_number="1234567890")
```

#### OrderRecord properties

| Property | Type | Description |
|---|---|---|
| `order_number` | `str \| None` | CertiNext order number |
| `request_number` | `str \| None` | Request number |
| `product_code` | `str \| None` | Product code (e.g. `OV_SSL`, `DV_SSL`) |
| `order_status` | `str \| None` | Order lifecycle status (e.g. `complete`) |
| `certificate_status` | `str \| None` | Certificate status (`issued`, `expired`, etc.) |
| `common_name` | `str \| None` | Certificate common name (hostname or domain) |
| `order_date` | `datetime \| None` | Order creation timestamp, UTC-aware (no offset on the wire, unlike every other CertiNext timestamp, but the vendor confirmed UTC); see [GitLab issue #20](https://gitlab.its.maine.edu/sysadmin/python-libs/certinext/-/issues/20) |
| `certificate_expiry_date` | `datetime \| None` | Certificate expiry timestamp, UTC-aware, for the same reason as `order_date` |
| `originator` | `str \| None` | System/channel that created the order (observed: `ACME`, `CERTInext`, `CERTInext API`) |
| `issuer_ca` | `str \| None` | Common name of the issuing intermediate CA (empty until issued) |
| `certificate_serial_number` | `str \| None` | Serial number of the issued certificate |
| `group_number` | `str \| None` | Account sub-group; resolve to a name with `sess.accounts.list_groups()` |

```python
o.as_dict()   # raw API response dict
o.to_row()    # flat dict[str, str] for tabular display
repr(o)       # OrderRecord(order_number='ORD-001', common_name='example.org', ...)
```

#### Finding certificates that need replacing

`certinext.replacement` is the library behind `certinext replacement-report`:

```python
from certinext.replacement import ReplacementCriteria, build_report

criteria = ReplacementCriteria()                         # cas=["EMSIGN"]; issuer/key/chain lists empty
criteria = criteria.with_overrides(cas=["EMSIGN"])       # per-run changes (also issuers=, disable=[...])
report = build_report(sess, criteria, inspect=True)      # read-only; inspect downloads each cert
report = build_report(sess, criteria, inspect=True, workers=4)  # 4 downloads at once (default 1);
                                                         # a 429 pauses every worker
for row in report.select(outstanding=True):              # the work left to do
    print(row.verdict.value, row.facts.ca, row.facts.common_name, row.facts.valid_to)
for row in report.rows:
    if row.replaced_by:                                  # newest covering cert with verdict OK
        print(row.facts.order_number, "->", row.replaced_by, row.replaced_by_ca)
summary = report.summarize(report.population())
print(summary["outstanding"], summary["replaced"], summary["possibly_replaced"])
print(report.breakdown(report.population(), "ca"))
print(report.started_at, report.ended_at)                # started_at is also the validity "now"

from pathlib import Path
from certinext.replacement import InspectionCache

cache = InspectionCache(Path("cache"), refresh=False)    # reuse downloads up to 30 days old
report = build_report(sess, criteria, inspect=True, cache=cache)
print(report.cache.hits, report.cache.misses)            # None when no cache was passed
```

With the `ca` signal active, `build_report` raises `CertiNextAPIError` if the
product catalog can't be read and `ValueError` if it lists no products.
`ReportRow.outstanding` is true when a row needs replacing and has neither a
`replaced_by` nor a `renewed` flag; a CN-only `possibly_replaced_by` never
clears it. Pass `issued_since=` to keep only orders placed on or after a time.

For the ECC G3 criteria that were the defaults before 1.4.0rc7, use the
`ECC_G3_ISSUERS`, `ECC_G3_KEY_TYPES` and `ECC_G3_CHAIN_CAS` constants with
`cas=[]`. `DEFAULT_ISSUERS`/`DEFAULT_KEY_TYPES`/`DEFAULT_CHAIN_CAS` are still
exported as aliases of those, but are no longer the defaults (removal at 2.0);
`DEFAULT_CAS` is `("EMSIGN",)`.

`ReplacementReport.generated_at` was renamed to `started_at` in 1.3.0rc5.

---

### Working with accounts

`sess.accounts` exposes the authenticated account identity, billing groups, and
pre-vetted organizations.

```python
me = sess.accounts.me()
print(me.account_number, me.account_name, me.account_type)

groups = sess.accounts.list_groups()
for g in groups:
    print(g.group_number, g.group_name)

orgs = sess.accounts.list_organizations()
for o in orgs:
    print(o.organization_number, o.organization_name, o.locality)

# Fetch a single organization by its number
org = sess.accounts.get_organization("1234567")

# Business categories: the values business_category_id takes (SSL.com EV)
names = {c.id: c.name for c in sess.accounts.list_business_categories()}
print(names.get(org.business_category_id))
```

`Organization` also exposes detail-endpoint properties not present in the
list response — `state_code`, `state_name`, `street_address_1`,
`street_address_2`, `business_category_id`, `validation_status_id`,
`validation_status`, `validation_for_id`, `validation_for`,
`subscriber_agreement_signed`, `subscriber_agreement_signer`,
`subscriber_agreement_date`, `org_representatives`, and `domains`. The
first access of any of these lazily fetches
`GET /api/certinext/v2/organizations/{number}` once and caches the result
(`org.as_dict()` reflects whatever has been fetched so far); an object
returned by `get_organization()` already has the detail loaded. On a
detached `Organization` (no attached client) or if the fetch fails, these
properties return `None`/empty rather than raising.

**Validation with SSL.com.** OV and EV certificates from SSL.com need the
organization validated by SSL.com as well.

```python
# Only organizations SSL.com OV certificates may use right now
orgs = sess.accounts.list_organizations(validated_by="SSLCOM", product_variant="ov")

for lvl in orgs[0].ca_levels("SSLCOM"):          # read from the list row, no extra call
    print(lvl.level, lvl.status, lvl.usable, lvl.valid_till)

val = sess.accounts.get_ca_validation("1234567")  # status, levels, what's missing
print(val.status, val.usable("OV"), val.missing, val.ev_missing)
val = sess.accounts.sync_ca_validation("1234567") # re-read from SSL.com (POST, cache only)

# Starts real vetting with SSL.com. The agreement flag has no default on purpose.
sess.accounts.submit_ca_validation("1234567", levels=["EV"], subscriber_agreement_accepted=True)
```

`OrgCaValidation` keeps the contact's name, phone and email out of its
fields. They're still in `val.as_dict()`, so keep that out of logs. Its
timestamps parse as naive datetimes, because the API sends them without an
offset and hasn't said which zone they're in.

### Working with the catalog

`sess.catalog` lists available certificate products and their custom fields.

```python
categories = sess.catalog.list_products()
for cat in categories:
    for product in cat.products:
        print(product.product_code, product.product_name, product.price)

# Custom fields required for a specific product
fields = sess.catalog.get_custom_fields("842")
for f in fields:
    print(f.field_name, f.required)

# Which CA each product belongs to, e.g. to label orders by CA
cas = sess.catalog.ca_by_product_code()          # {"823": "EMSIGN", "1011": "SSLCOM", ...}
for row in sess.orders.get_list():
    print(row.common_name, cas.get(row.product_code or "", "UNKNOWN"))
```

Products have no CA field, so `ProductCategory.ca` reads the category name:
`"SSL/TLS Certificates"` is emSign and `"SSL.com"` is SSL.com. Any other
category is `"UNKNOWN"`, never assumed to be emSign. Join on `product_code`,
not `issuer_ca`: emSign issues from InCommon-branded intermediates whose
names don't mention emSign. The catalog lists a category whichever CA your
credential uses, so it can't tell you where an order will go.

Since 2026-11-15 the production catalog lists only the SSL.com category. So
that existing emSign orders keep their CA, `ca_by_product_code()` falls back to
`LEGACY_EMSIGN_CODES` (in `certinext.models.catalog`): the 56 production emSign
profile codes and the 57 sandbox codes. A code the catalog does list keeps the
catalog's answer. An empty catalog stays empty, so callers can still refuse it.

### Working with the ledger

`sess.ledger` provides access to the account transaction history.

```python
records = sess.ledger.get_list()
for r in records:
    print(r.transaction_date, r.description, r.debit, r.credit, r.balance)

# Single page
page = sess.ledger.get_page(page=1, size=50)
```

`get_list()` paginates automatically. `LedgerRecord.to_row()` returns a flat
`dict[str, str]` suitable for tabular display (the CLI renders it with `rich`).

### Working with v3 CLM data

Four read-only accessors cover the vendor's v3 paths (`/api/v3/certinext/`):
the audit log, users and roles, API credentials, and v3 orders.

```python
from datetime import date, timedelta

# Audit log, filtered by whole day; de-duplicate on audit_log_id
for e in sess.audit.get_list(since=date.today() - timedelta(days=1)):
    print(e.timestamp, e.module, e.status, e.user_name, e.activity)
modules = sess.audit.list_modules()

# Users, custom roles, permissions, group membership
users = sess.users.get_list()
details = sess.users.list_detailed()       # extra fields: designation, is_active, user_blocked, ...
for role in sess.users.list_roles():
    perms = sess.users.role_permissions(role.custom_role_id)
    detail = sess.users.get_role(role.custom_role_id)  # description, is_active, mapped_users_count (no name)
# First page only (paging params unverified); logs v3_members_incomplete if partial
members = sess.users.group_members(user_ids=[u.user_id for u in users[:5]])

# API credentials (metadata only, never secrets)
creds = sess.api_credentials.get_list()

# v3 orders: list, and detail by order_id (not order_number, which 404s)
orders = sess.v3_orders.get_list()
detail = sess.v3_orders.get(orders[0].order_id)
print(detail.certificate.serial_number, detail.issuer_ca.subordinate_ca)
```

> **Note:** v3 dates are display strings (`05 Feb 2027 (16:59)`) with no
> offset marker. **They are UTC**, and the models parse them UTC-aware. In
> November 2026 v3 order dates matched the v2 report's UTC dates to the minute
> for every order present in both, in prod and sandbox, across a DST change, and
> portal logins appeared in the audit log stamped with the UTC minute. The raw
> strings stay available through `as_dict()`. (`discovery/certificates` renders
> dates in some local zone; it has no accessor.)
>
> **Note:** `sess.v3_orders` and `sess.orders` (the v2 report) return
> **different order sets**. v3 includes unsubmitted portal drafts
> (`order_status == "Auto Save"`) and leaves out most v2 "Order Accepted"
> orders, many of them ACME. Every issued certificate is in both. The v3 detail
> has **no order history**, despite the vendor spec's description.
>
> **Note:** v3 lists are scoped to what the credential's user may see, so a
> less-privileged credential returns fewer rows while still answering 200.
> Only filters verified against the live API are exposed (audit
> `since`/`until`, orders `exclude_ignored`).
>
> **Note:** the v3 list walks are offset paging, not snapshots. A row added
> or removed while a walk runs can be returned twice or skipped, so a poller
> should de-duplicate on the row's id (`audit_log_id`, `order_id`) and
> re-read an overlapping window. `totalResults` is treated as a hint: a walk
> keeps going past a stale total and stops on an empty or short page, and
> one that ends short of the total logs a `v3_walk_incomplete` warning.
>
> **Note:** a poller that advances a checkpoint should pass
> `require_complete=True` to the v3 `get_list` (and `users.list_roles`).
> A walk that stops early then raises `CertiNextIncompleteListError` instead
> of returning a partial list. Its `reason` is `"short_of_total"` when an empty
> page ended the walk below `totalResults` (possibly just a stale total),
> `"repeated_page"` when the server repeated a page before the total or with
> no total at all, and `"unexpected_envelope"` when a response in an
> unexpected shape ended the walk before the total (a changed envelope is not
> an empty list). Default walks return the same rows as before. Strict mode
> can't see rows inserted or removed mid-walk, so keep the overlapping window.
>
> ```python
> from certinext import CertiNextIncompleteListError
>
> try:
>     entries = sess.audit.get_list(since=start, require_complete=True)
> except CertiNextIncompleteListError as e:
>     log.error("audit walk incomplete", reason=e.reason, seen=e.rows_seen, total=e.total)
>     raise  # leave the checkpoint where it was
> ```

### Working with SSL/TLS certificates

`sess.ssl` covers the full certificate lifecycle. Product codes are resolved
automatically from the catalog — you never hardcode a product code.

#### Create a certificate

Use `sess.ssl.create()` when the validation level is a runtime value (e.g. read
from configuration). It dispatches to the appropriate `create_*` method and
validates that `organization_id` is provided for OV and EV orders:

```python
# Product determined at runtime (e.g. from config)
order = sess.ssl.create("dv", "example.com", validity_years=1)
order = sess.ssl.create("ov", "example.com", organization_id="1234567", validity_years=1)
order = sess.ssl.create("ev", "example.com", organization_id="1234567", validity_years=1)
```

Or call the specific variant directly:

```python
# DV single-domain
order = sess.ssl.create_dv("example.com", validity_years=1)

# DV wildcard
order = sess.ssl.create_dv_wildcard("example.com", validity_years=1)

# OV single-domain (requires organization_id from sess.accounts.list_organizations())
order = sess.ssl.create_ov("example.com", organization_id="1234567", validity_years=1)

# EV single-domain
order = sess.ssl.create_ev("example.com", organization_id="1234567", validity_years=1)

# UCC (multi-domain) — pass a list for DV, OV, or EV
order = sess.ssl.create_dv_ucc(["example.com", "www.example.com"], validity_years=1)
```

#### DV lifecycle

Each mutation call returns an opaque response dict; call `order.refresh()` afterwards to see the updated `order.status`.

```python
# 1. Get challenges
for challenge in order.get_dcv():
    print(challenge.domain, challenge.method, challenge.host, challenge.token)

# 2. (Publish the DNS TXT or HTTP file challenge externally)

# 3. Trigger verification for each domain (publish the challenge first, then call this)
order.verify_dcv(domain="example.com", method="DNS-TXT")
order.refresh()
print(order.status)  # "pending-csr" once DCV passes

# 4. Submit CSR
order.submit_csr(csr_pem)
order.refresh()

# 5. Accept agreement
order.accept_agreement(signer_name="Jane Doe", signer_place="Portland, ME")
order.refresh()
print(order.status)  # "pending-approval" or "issued"

# 6. Download once issued
cert = order.download_certificate()           # JSON — cert + chain PEM strings
pem  = order.download_certificate_pem()      # raw PEM bundle (API order — see note below)
chain = order.download_certificate().as_pem_chain()  # leaf-first fullchain, sorted into signing order
der  = order.download_certificate_der()      # raw DER bytes
```

> **UMS note:** `get_dcv()`/`verify_dcv()` are for CAs that require explicit
> per-domain DCV. University of Maine System domains are pre-validated, so
> production UMS orders normally skip straight from `pending-agreement` to
> `pending-csr`/`issued` and these two methods are rarely called in practice
> (see [certinext issue-cert](#certinext-issue-cert)'s lifecycle notes).

**Complete end-to-end DV example:**

```python
import certinext, time

sess = certinext.session(client_id="YOUR_ACCOUNT", client_secret="YOUR_SECRET")

order = sess.ssl.create_dv("example.com", validity_years=1)
print(f"Order {order.order_id} created, status={order.status}")

for ch in order.get_dcv():
    print(f"  {ch.domain}: add TXT at {ch.host!r}  value={ch.token!r}")

input("Press Enter once DNS TXT records are published…")

order.verify_dcv(domain="example.com", method="DNS-TXT")
order.submit_csr(open("csr.pem").read())
order.accept_agreement(signer_name="Jane Doe", signer_place="Portland, ME")

while True:
    order.refresh()
    if order.status == "issued":
        break
    print(f"  status={order.status}, waiting…")
    time.sleep(30)

open("cert.pem", "w").write(order.download_certificate_pem())
print("Certificate written to cert.pem")
```

#### Retrieve an existing order

```python
order = sess.ssl.get("ORDER-ID")
print(order.status, order.domain, order.created_at, order.expires_at)
order.refresh()   # re-fetch current state from the API
```

#### OrderWorkflow helpers

`OrderWorkflow` drives an order through its full lifecycle automatically.
Three helpers simplify common patterns:

```python
from certinext import OrderWorkflow

# Drive a new order to issuance (blocking)
wf = OrderWorkflow.from_csr(order, csr_pem, signer_name="Jane Doe")
pem = wf.run()   # blocks until issued or timeout

# Resume from a persisted order ID (e.g. after a restart)
wf = OrderWorkflow.from_order_id(sess, "ORDER-ID", signer_name="Jane Doe")
wf.advance(csr_pem)   # one non-blocking step

# Download the issued certificate as a deterministic leaf-first fullchain
chain = wf.download_chain()   # retries HTTP 422 ("not ready yet") automatically
```

`download_chain()` uses `CertificateDownload.as_pem_chain()` internally — the
end-entity certificate followed by its intermediates, with a single trailing
newline. Use this instead of `download()` when the bundle order matters (e.g.
when writing a `fullchain.pem` for an ACME server).

> **Chain ordering.** CertiNext used to return the chain in a non-standard
> order — the root CA right after the leaf instead of last — which breaks Windows
> Schannel / IIS validation ([GitLab #4](https://gitlab.its.maine.edu/sysadmin/python-libs/certinext/-/issues/4),
> vendor #134123). **The vendor has fixed this**, confirmed in sandbox and
> production on 2026-07-14 and re-verified 2026-08-19.
>
> `as_pem_chain()` (and `download_chain()`, `--fullchain-out`, `--chain-out`, and
> the `--output`/stdout bundle) nonetheless still sort the chain into leaf-first
> signing order **by default, deliberately**. Normalizing an already-correct
> chain is a no-op, and one observed vendor fix isn't grounds to drop a guard
> against a regression that would silently break certificate validation. Pass
> `as_pem_chain(sort=False)` — or `certinext issue-cert --raw-chain` — to emit
> the exact bytes the API returned. Sorting needs the `cryptography` package
> (`pip install certinext[csr]`); without it the CLI exits with guidance and the
> library raises `ImportError` unless you use the raw path.

#### Other lifecycle operations

Revocation reasons use wire spellings such as `key-compromise` and
`certificate-hold`. Earlier camelCase spellings are translated when sent.
`privilege-withdrawn` is available only as the `revoke_reason` on reissue.

Each of these calls needs a reason, and the library never picks one for you
(ADR 0036): leaving it out raises an error. For `revoke()`, pass
`"unspecified"` when no specific reason applies. The one optional reason is
reissue's `revoke_reason`, which the API itself makes optional: leave it out
with `revoke_previous=True` and the library sends no `revokeReason`, leaving
the previous certificate's revocation reason to the **vendor**. The spec
declares no default, and its reissue description pairs `revokePrevious` with a
`revokeReason`, so pass one if the recorded reason matters to you.

```python
order.cancel("duplicate order")                          # cancel an in-progress order
order.revoke("key-compromise")                           # revoke an issued certificate
order.reissue("rekey", csr=new_csr_pem, reason="Key rotation")  # reissue with a new key
```

The vendor specifications document draft cancellation by **request ID**.
The `order.reject()` method addresses an order ID through a route the spec
does not document. Support for that route is unverified (issue #37).

> **A reissue creates a new order.** It does not modify the order you call it
> on. The API derives a fresh order from the original (`<orderId>` →
> `<orderId>R001`), leaves the original as it is, and returns the *new* order's
> `orderId` — so track the reissue on that, not on the order you called against:
>
> ```python
> result = order.reissue("rekey", csr=new_csr_pem, reason="Key rotation")
> reissued = sess.ssl.get(result["orderId"])   # the reissue lives here
> # order.refresh() would poll the ORIGINAL order and never show the reissue
> ```
>
> The returned `status` is the new order's, so an OV/EV reissue that has to
> re-run validation comes back `pending-approval` or
> `pending-organization-verification` rather than issued.

### Logging in your own program

The library logs with structlog but never writes to **stdout**, so it is safe
inside a program whose stdout is a data or protocol stream (a Splunk modular
input, a stdio MCP server, piped JSON)
([ADR 0031](docs/adr/0031-library-loggers-honour-structlog-config-else-stdlib.md)):

- **If your program configures structlog**, library events go wherever that
  configuration sends them, at every level.
- **If it does not**, they go through stdlib `logging` under the module's
  name (`certinext.client`, `certinext.auth`, ...). With stdlib logging also
  unconfigured, Python prints WARNING and above to stderr and drops the
  rest; call `logging.basicConfig(level=logging.DEBUG)` (or attach your own
  handler) to see more.

At DEBUG, every API response logs `CertiNext API response` with its method,
path, status and `vendor_correlation_id`, so a call can be traced by
CertiNext support even when it succeeded. The CLI writes these to the
`--debug-log-path` file.

### Error handling

All API errors raise `CertiNextAPIError` (or a typed subclass), which carries
`.status_code`, `.body`, `.ems_code`, and `.field_errors`. Typed subclasses
cover the statuses worth branching on: `CertiNextNotFoundError` (404),
`CertiNextConflictError` (409, with `.existing_domain_id`), and
`CertiNextRateLimitError` (429, with `.retry_after`).

`.vendor_correlation_id` is the vendor's `x-correlation-id` response header,
or `None` when the response had none. CertiNext support uses it to find the
call in their logs, so `str(exc)` ends with `[x-correlation-id: …]` whenever
it is present: quote it in a vendor ticket. When the body has no recognised
message field (a proxy's HTML error page, say), `str(exc)` quotes at most 500
characters of it; `.body` always holds the whole value
([ADR 0032](docs/adr/0032-vendor-correlation-id-on-errors-and-debug-log.md)).

Some errors are raised before any request is sent. An id you pass that goes
into a URL path (an order, domain or role id, for example) must be one opaque
path segment: an empty value, `.` or `..`, or one containing `/`, `?`, `#`,
`\`, `%`, `;`, an ASCII space or an ASCII control character raises
`ValueError`. The library does not escape ids; the HTTP client still
percent-encodes characters that are not allowed in a URL path, such as
non-ASCII letters.

Since 1.0, `CertiNextAPIError` subclasses plain `Exception` — deliberately
*not* the HTTP library's error type — so API errors and transport failures
are separate hierarchies:

```python
import httpx
from certinext.exceptions import CertiNextAPIError

try:
    domain = sess.domain.get("example.edu")
except CertiNextAPIError as exc:      # the API answered with an error
    print(f"API error {exc.status_code}: {exc.ems_code or exc.body}")
except httpx.HTTPError as exc:        # timeout, DNS, connection refused, ...
    print(f"network problem: {exc}")
```

> **Migrating from 0.3.x:** `CertiNextAPIError` used to subclass
> `requests.HTTPError`, so `except requests.HTTPError:` (or
> `requests.RequestException`) caught API errors too. That no longer works —
> catch `CertiNextAPIError` for API errors and `httpx.HTTPError` for
> transport failures, as above. Code that already caught `CertiNextAPIError`
> needs no changes.

#### Token failures and outages

The OAuth token is fetched on the first API call and again before it expires,
so a token failure can surface from any call. A token endpoint that answers
with an error raises `CertiNextAuthError`: a `RuntimeError` (what it was before
1.4.0rc9, so `except RuntimeError:` still works) with `.status_code`,
`.transient` (502/503/504), a one-line `.summary` without the response body,
and `.body`: the token endpoint's parsed JSON object or raw response text,
for diagnosing an OAuth failure. Scrub a copy before logging `.body`, since
the endpoint may echo request details. When a 2xx token response is rejected
(no usable `access_token`, or an invalid `expires_in`), its `access_token`,
`refresh_token` and `id_token` values are already replaced by `"[REDACTED]"`
in both `.body` and the message. It is deliberately not a
`CertiNextAPIError`, because a handler that degrades one feature on an API
error should not quietly carry on without a token. An unreachable token
endpoint raises the `httpx` transport error, as before.

The token request is always retried: twice, after 2 s and 5 s, on a
transport error or a 502/503/504. API calls are not retried unless you opt in.

#### Retrying reads

A `RetryPolicy` on the session retries **reads only** (`GET`s) that fail with
429, 502, 503 or 504. Writes are never retried, because creating a certificate
twice is worse than failing once.

```python
from certinext import RetryPolicy

sess = certinext.session(client_id="...", client_secret="...", retry=RetryPolicy())
sess.retry = RetryPolicy(attempts=5, max_delay=60)   # change it later
with sess.retrying(None):                            # or for one block only
    ...
```

Each retry waits for the response's `Retry-After`, or 5 s then 10 s when there
is none. A `Retry-After` above `max_delay` (120 s by default) raises
immediately instead of retrying early. After the last attempt the error is
raised without another wait. `lookup-certificate`, `list-certificates --sans`
and `replacement-report --inspect` always run under a policy: yours if the
session has one, otherwise the defaults. See
[ADR 0025](docs/adr/0025-opt-in-retry-policy-for-reads.md).
After a failed fetch, `get_token()` re-raises that failure for 10 seconds
instead of trying again, so parallel workers stop together.

The `certinext` command turns an outage that a subcommand does not handle (a
token failure, a transport error, or an API 5xx) into one log line and exit 1,
for example `CertiNext is unavailable; try again later error='token request:
502 Bad Gateway'`. The full traceback still goes to the debug-log sidecar. A
4xx API error that escapes keeps its traceback, since it points at a bug.

#### A timed-out certificate order

When a create call (`sess.ssl.create_dv()`, `create_ov()`, ...) gets no
response within `create_timeout`, it raises `CertiNextCreateTimeoutError`.
The request reached the vendor, so **the order may exist** — it can even be
issued — and re-sending the same CSR fails as a duplicate (EMS-1099). The
error subclasses `httpx.ReadTimeout`, so an existing `except httpx.HTTPError`
still catches it, and it carries `.common_name` and `.sent_at`.

Nothing is recovered automatically. Two opt-in helpers:

```python
from certinext import CertiNextCreateTimeoutError, CertiNextOrderRecoveryError

try:
    order = sess.ssl.create_dv("host.example.edu", csr=csr_pem)
except CertiNextCreateTimeoutError as exc:
    # Look only: orders for this CN placed since the request (1 min clock skew).
    for row in sess.ssl.find_created_orders(exc.common_name, exc.sent_at):
        print("candidate:", row.order_number, row.certificate_status)

    # Or adopt: polls up to `wait` seconds, returns the single match,
    # raises CertiNextOrderRecoveryError (with .candidates) on zero or several.
    order = sess.ssl.recover_timed_out_create(exc, wait=180)
```

Adopt only when the CN identifies this request — two orders for the same
name in the same minute are indistinguishable. A connect or write timeout
is *not* converted: the request never fully arrived, so no order exists.

---

## Examples

### DNS-TXT DCV automation

[`examples/dns_txt_dcv.py`](examples/dns_txt_dcv.py) is a ready-to-adapt script that automates the full DNS-TXT DCV pipeline: publishing the challenge token, waiting for DNS propagation, and triggering `domain.verify()` once the token is visible everywhere.

It contains two stub functions you implement for your DNS provider:

| Function | Purpose |
|---|---|
| `set_dns_txt_record(fqdn, value, dry_run)` | Publish the TXT record via your DNS provider API |
| `has_dns_txt_record(fqdn, value, nameserver)` | Check whether a nameserver returns the expected TXT value |

Each stub raises `NotImplementedError` until implemented and includes inline examples using **dnspython** (nsupdate/TSIG) and **AWS Route 53** (boto3).

<details>
<summary>Usage</summary>

```bash
export CERTINEXT_CLIENT_ID="your-account-number"
export CERTINEXT_CLIENT_SECRET="your-client-secret"

# Process all pending domains
python examples/dns_txt_dcv.py

# Preview without making changes
python examples/dns_txt_dcv.py --dry-run

# Limit to a specific domain or pattern
python examples/dns_txt_dcv.py example.com
python examples/dns_txt_dcv.py --pattern r".*\.example\.com"

# Configure nameserver propagation checks
python examples/dns_txt_dcv.py \
  --auth-nameservers ns1.example.com,ns2.example.com \
  --public-nameservers 8.8.8.8,1.1.1.1
```

Run the script repeatedly — each run advances every pending domain as far as it can go and exits cleanly when waiting for propagation. Once a domain is fully propagated, the script calls `domain.verify()` automatically.

</details>

---

## API documentation

The CertiNext REST API is documented in two places:

| Resource | URL | Notes |
|---|---|---|
| Swagger UI (sandbox) | [sandbox-us-api.certinext.io/swagger-ui/index.html](https://sandbox-us-api.certinext.io/swagger-ui/index.html) | Interactive; select **certinext-v2** from the spec dropdown |
| OpenAPI spec (sandbox) | [sandbox-us-api.certinext.io/v3/api-docs/certinext-v2](https://sandbox-us-api.certinext.io/v3/api-docs/certinext-v2) | Raw JSON — complete schema including undocumented fields |
| Postman collection | [documenter.getpostman.com/…](https://documenter.getpostman.com/view/40123569/2sBXqJJLFh) | Official docs; less complete than the Swagger spec |

Replace `sandbox-us-api.certinext.io` with `us-api.certinext.io` for the production equivalents.

The Swagger spec is the most authoritative source — it exposes fields not present in the Postman collection (e.g. `preVettingToken`, `csr` in the initial order body, `delegation`, `recipientEmails`, `tags`). CertiNext support confirmed this directly (2026-07-10, [GitLab issue #6](https://gitlab.its.maine.edu/sysadmin/python-libs/certinext/-/issues/6), vendor ticket #135290): the OpenAPI spec is generated straight from their source and always matches the running service, while the Postman collection is maintained by hand and can be wrong. Whenever the two disagree, trust the OpenAPI spec.

---

## Project structure

<details>
<summary>File tree</summary>

```
certinext/
    __init__.py                   # session() factory, top-level exports, URL constants
    cli_support.py                # public CLI-support layer: resolve_connection, build_session,
                                  #   setup_logging, prompt_stderr, require_credential, fatal_api_error,
                                  #   log_caught_exception
                                  #   (replaces the pre-1.0 private certinext._cli)
    cli_options.py                # public typer option aliases (ProfileOption, SandboxOption, ...)
                                  #   and connect(); the typer-specific companion to cli_support
    cli/                          # the consolidated `certinext` typer application (ADR 0004)
        __init__.py                #   main() entry point, exit-code handling
        _app.py                    #   the shared typer app object
        _aliases.py                #   certinext-* alias scripts pre-selecting a subcommand
        _shared.py                 #   shared Annotated option types, table/pairs rendering
        accounts.py, domains.py, domain_cert_count.py, healthcheck.py,
        issue_cert.py, ledger.py, list_certificates.py,
        parent_dcv_status.py, pending_dcv.py, replacement_report.py,
        setup_defaults.py, setup_keyring.py  #   one module per subcommand
    models/                       # pydantic response models (ADR 0003/0005)
        __init__.py, _base.py      #   CertiNextModel base, lenient_enum, coerce_flag
        accounts.py, catalog.py, domains.py, ledger.py, orders.py,
        ssl_certificates.py        #   per-API-area model classes; legacy modules below re-export these
        api_credentials.py, audit.py, users.py,
        v3_orders.py               #   v3 CLM models (display-date parsing in _base.py)
    _config.py                     # stored issue-cert defaults (config.toml load/merge/save; writes via tomlkit)
    _keyring.py                    # shared keyring helpers (keyring_service, keyring_get, keyring_available)
    _chain.py                      # certificate-chain re-sorting (leaf-first signing order; GitLab #4)
    _inspection_cache.py           # opt-in on-disk cache of replacement-report --inspect downloads
    settings.py                    # pydantic-settings models: IssuanceDefaults, ConnectionSettings,
                                  #   CertiNextSettings (init → keyring → secret file → env precedence)
    _secret_file.py                # read_secret_file(): permission-checked client-secret file (ADR 0024)
    retry.py                       # RetryPolicy: opt-in retry for reads (ADR 0025)
    accounts.py                    # AccountInfo, Group, Organization, AccountAccessor
    auth.py                        # OAuth 2.0 client credentials token management
    catalog.py                     # Product, ProductCategory, CustomField, CatalogAccessor
    client.py                      # httpx-based HTTP client (get/post/put/delete/get_bytes)
    csr.py                         # parse_csr() — extract CN and SANs from a PEM CSR (requires certinext[csr])
    domains.py                     # Domain class and DomainAccessor
    domain_cert_count.py           # operations layer for `certinext domain-cert-count` (join logic)
    exceptions.py                  # CertiNextAPIError and typed subclasses
    healthcheck.py                 # read-only probe engine for `certinext healthcheck`
    ledger.py                      # LedgerRecord and LedgerAccessor
    orders.py                      # OrderRecord and OrderAccessor
    replacement.py                 # replacement criteria, classification, report for `certinext replacement-report`
    session.py                     # CertiNextSession (accounts, catalog, domain, ledger, orders, ssl,
                                  #   api_credentials, audit, users, v3_orders)
    _v3.py                         # v3 CLM envelope unwrapping and paging (totalResults, recordLimit)
    api_credentials.py             # ApiCredentialAccessor (v3 /apis)
    audit.py                       # AuditAccessor (v3 /audit-logs)
    users.py                       # UserAccessor (v3 /users, roles, group members)
    v3_orders.py                   # V3OrderAccessor (v3 /orders list and detail)
    ssl_certificates.py            # SslOrder, DcvChallenge, CertificateDownload, SslAccessor, OrderWorkflow
                                  #   SslAccessor.create() — DV/OV/EV dispatcher
                                  #   CertificateDownload.as_pem_chain() — leaf-first fullchain
                                  #   OrderWorkflow.download_chain() — 422-retry + normalised chain
                                  #   OrderWorkflow.from_order_id() — resume from persisted order ID
tests/
    test_integration.py, test_sandbox_integration.py  # live sandbox tests (pytest -m integration)
    test_probes.py                 # live probe suite backing `certinext healthcheck` (pytest -m probe)
    test_corpus_models.py          # parses committed sanitized API-response corpus through the models
    test_cli_help_snapshots.py, test_cli_json_goldens.py  # golden-file CLI regression tests
docs/
    migrating-to-1.0.md            # 0.3.x → 1.0 migration guide
    adr/                           # architecture decision records
    plans/pydantic-typer-refactor/ # phased refactor plan + per-phase implementation records
    wishlist/                      # deferred ideas
examples/
    dns_txt_dcv.py                 # DNS-TXT DCV automation example (see Examples above)
```

</details>

## SAN exports and certificate lookup

```bash
# Include every SAN, reusing the replacement-report inspection cache.
certinext list-certificates --sans --cache --json > certificates.json
certinext list-certificates --sans --cache --csv > certificates.csv

# Exact lookups. Auto scans CNs, SANs, orders, serials and request numbers.
certinext lookup-certificate node.example.org --cache --json
certinext lookup-certificate lb.example.org --field cn --json
certinext lookup-certificate ORDER-123 --field order --json
certinext lookup-certificate 00:AB:CD --field serial --json
certinext lookup-certificate REQUEST-123 --field request --json
```

`--sans` requires the optional `cryptography` dependency (`certinext[csr]`).
The default list remains a fast orders-report read. SAN output is never shortened:
JSON contains an array, CSV contains that array encoded as JSON within one cell,
and the table shows every name. `null` means unknown; `[]` means the parsed leaf
has no SAN extension. No-serial rows cannot use the cache. Unknown SANs and
failed inspections remain in the output and cause exit 1.

The cache flags `--cache/--no-cache`, `--refresh-cache`, `--cache-dir`, and
`--cache-max-age DAYS` follow replacement-report's rules and use the same cache
location and production/sandbox split. The default maximum age is 30 days.
Caching remains opt-in; interactive runs ask when neither choice is supplied,
and noninteractive runs default to live downloads. Status always comes from a
fresh orders report. SAN listing does not prune the shared directory.
Without `--sans`, cache options are accepted but ignored with a warning;
the listing does not create or check a cache directory.

Lookup returns **all** literal matches, including expired orders, within the
live orders report's account visibility and pagination limits. Names are matched
case-insensitively, DNS trailing dots are ignored, and wildcard SANs are literal
(no wildcard expansion). Serial lookup treats values as hexadecimal, accepting
`0x`, colon separators and leading zeros; it does not convert the vendor's
decimal report serials. During SAN inspection, the downloaded leaf is checked
against both hexadecimal and decimal forms of the report serial because
historical emSign rows in the sandbox use decimal serials.
Use `--field` to avoid ambiguity and the expensive full SAN scan. Explicit CN,
order, serial, request number and requestor searches do not download
certificates. Cache options are accepted but ignored with a warning for these
fields, and no cache directory is created or checked.

Lookup emits JSON with `matches`, `errors`, `unknown_sans`, `complete`, and
`cache`. Each match contains the report row, optional SANs and provenance, and
`details`: the **fresh raw order-detail response**. That preserves contact
fields if the API returns them. Availability of the UI's Additional Email
Recipients, Technical Point of Contact, and Certificate Download Delegation
fields in that response has **not been live-verified**; absent fields do not
prove there are no contacts. Details are never served from the download cache.
Lookup exits 0 for matches with no known search failures, 1 for partial results
(including unknown SANs in a SAN/auto scan), 2 for invalid usage, and 3 for no
match with no known failures. See [ADR 0022](docs/adr/0022-share-certificate-download-cache-for-lookup.md).

Requestor searches use an explicit field and match a full name or email exactly,
ignoring case and surrounding whitespace:

```bash
certinext lookup-certificate person@example.org --field requestor --json
certinext lookup-certificate "Example Person" --field requestor --json
```

This reads current order details for every report row, including pending and
expired orders, and downloads no certificates. It can be slow for large
accounts. `auto` does not include requestor searches. The download cache is not
used for mutable requestor details; cache-enabling flags are inapplicable.
`unknown_requestors` counts rows without the name or email needed for the
query, or with an unavailable detail response. Those rows make the result incomplete (exit 1),
so unavailable data cannot silently become a definitive no-match result.
Requestor identity is taken from `requestor.name`/`requestor.email`, as captured
in the saved production and sandbox response corpus; `orderedBy`, delegates,
and additional recipients are not substituted for the requestor.
