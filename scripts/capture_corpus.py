# Copyright 2026 University of Maine System
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Capture a sanitized corpus of real CertiNext API payloads (read-only).

Performs GETs against one environment (production by default, sandbox with
``--sandbox``) and writes one JSON file per endpoint to
``tests/fixtures/corpus/{prod,sandbox}/<endpoint-slug>.json``. Each file
records the request (method, path, params), the response status, the
**response headers** (the presence or absence of ``ETag`` /
``Last-Modified`` / ``Cache-Control`` decides the future shape of caching
support, and headers cost nothing to keep), and the JSON body.

The corpus files are the ground-truth fixtures the 1.0 pydantic models must
parse (ADR 0005), and the shape evidence for assumption-register rows R07,
R08, and R20 (see docs/plans/archive/pydantic-typer-refactor/).

Sanitization
------------

Bodies, params, and paths are pseudonymized **deterministically** before
writing, so a recapture of unchanged server state produces a clean diff.
The mapping (see :data:`_KEY_RULES` and the ``_pseudo_*`` functions):

- **Domain names** — each DNS label except the final (TLD) label is replaced
  with ``x`` + 7 hex chars of ``sha256("certinext-corpus|" + label)``.
  Hierarchy is preserved: equal labels map to equal pseudonyms, so
  parent/child relationships (DCV inheritance analysis) survive.
- **Emails** — ``user-<6 hex of sha256>@example.invalid``.
- **Phone numbers** — every digit replaced from a hash-derived decimal
  stream; non-digit formatting (``+``, dashes) kept, so the vendor's format
  variance survives.
- **Person / organization names** — ``Name-<6 hex>`` / ``Org-<6 hex>``.
- **Identifiers** (org / account / domain / order ids) — pseudo-ids derived
  from ``sha256`` of the real id, so cross-file correlation (a domain's list
  row vs its detail file) still works. Structure and digit-count are
  preserved for numeric ids.
- **Certificate PEM/DER blobs are left untouched** — issued certificates are
  public via Certificate Transparency logs, and rewriting a PEM would break
  the parse-round-trip value of the fixture.
- **Geography is kept** (``organizationStateName``, ``organizationLocality``,
  country fields): it appears verbatim in publicly-logged OV certificates and
  identifies nothing beyond the institution's public address.
- **Free text** (raw DNS answers, CAA records, URLs, CA and resolver
  messages; see :data:`_FREE_TEXT_KEYS`) — every email and hostname embedded
  in the string is pseudonymized as above; the surrounding text is kept.
- **Vendor sentinel ids** (``sslcom-latest``; :data:`_SENTINEL_IDS`) are
  kept: they are literals the models must parse, not account data.
- **Response headers** — ``Set-Cookie`` and auth-related headers are
  dropped; everything else is kept verbatim.
- **v3 opaque ids** (``orderId``, ``userId``, ``customRoleId``, …) —
  ``id-<8 hex>``, in bodies, query parameters (``userIds``) and path
  segments alike.
- **Names inside free text** — every person, organization and credential
  label pseudonymized under a key is remembered for the run (``_SEEN``) and
  replaced wherever it appears in free text and role names. Audit
  ``activity`` lines that name an object directly also go through
  :data:`_ACTIVITY_RULES`, which catch deleted objects no list returns.
- **API credential descriptions** — ``Cred-<6 hex>`` labels (they embed
  people's and hosts' names); the same label is used in audit text.
- **Role names and custom-role descriptions** — once remembered names,
  emails and hostnames are scrubbed, kept only when every remaining word is
  in :data:`_ROLE_WORDS` (``Administrator``, ``ISO Issuer``, ``API User 2``)
  and a remaining number sits beside at least one such word; otherwise a
  ``Role-<6 hex>`` label. A role named after someone never seen under a key,
  or a bare number, is therefore never written as is. Raw text shaped like a
  pseudonym gets no special treatment: ``Role-abcdef`` and ``Cred-1a2b3c``
  are labelled (their hex is not an allowed word), while ``Role-123456`` is
  kept, like ``Role 4821937`` (:func:`_scrub_role`).

After writing, :func:`leak_check` searches each written file for every raw
value replaced during the run and fails the capture on a hit, reporting the
file, key path and expected pseudonym, never the raw value.

The pseudonymization salt is a fixed string committed in this file: the goal
is to avoid casually publishing the account's domain/org inventory, not
cryptographic secrecy (the domains themselves are public DNS names).

**Committing the output is a manual gate**: a human reviews the diff of
``tests/fixtures/corpus/`` before commit — see
``tests/fixtures/corpus/README.md``.

Usage::

    uv run python scripts/capture_corpus.py            # production (read-only)
    uv run python scripts/capture_corpus.py --sandbox  # sandbox
    uv run python scripts/capture_corpus.py --keep-raw /some/private/dir

Credentials resolve exactly like the integration tests: OS keyring profile
(default profile for production, ``sandbox`` profile for sandbox), falling
back to ``CERTINEXT_CLIENT_ID`` / ``CERTINEXT_CLIENT_SECRET`` (or the
``CERTINEXT_SANDBOX_*`` variants) environment variables.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import certinext  # noqa: E402
from certinext._keyring import keyring_get, keyring_service  # noqa: E402
from certinext.client import CertiNextClient  # noqa: E402
from certinext.exceptions import CertiNextAPIError  # noqa: E402

_SALT = "certinext-corpus|"

#: Response headers never written to the corpus. The correlation/request ids
#: are volatile per response and would make every recapture diff noisy.
_DROP_HEADERS = {
    "set-cookie", "authorization", "proxy-authenticate", "www-authenticate",
    "x-correlation-id", "x-request-id",
}

#: JSON keys whose string values are treated as domain names.
_DOMAIN_KEYS = {
    "domainname", "domain", "domains", "commonname", "cn", "dnshost", "host", "sans", "san",
    "subjectalternativenames", "parentdomain", "fqdn", "subject",
    # v3 orders: the order's primary identifier, a domain name.
    "identifier",
}

#: JSON keys whose string values are treated as email addresses.
_EMAIL_KEYS = {"email", "requestoremail", "contactemail", "adminemail", "techemail", "recipientemails"}

#: JSON keys whose string values are person names (or person-adjacent, like
#: the subscriber agreement's signing place).
_PERSON_KEYS = {
    "requestorname", "contactname", "createdby", "modifiedby", "firstname", "lastname",
    "signedplace", "signername",
    # v3: order placer (a string in lists, ``{"user": ...}`` in order
    # detail), audit-log actor, API credential owner.
    "orderedby", "username", "user",
}

#: JSON keys whose string values are organization names. Bare ``name`` is
#: intentionally absent — it is org-name only inside /organizations payloads,
#: which pass ``org_name_keys=True`` (product names etc. stay readable).
#: v3's ``group`` is the group *name* (v2's ``groupName``), so it maps the same.
_ORG_NAME_KEYS = {"organizationname", "orgname", "companyname", "legalname", "groupname", "group"}

#: JSON keys whose string values are phone numbers.
_PHONE_KEYS = {"phone", "phonenumber", "mobilenumber", "telephonenumber", "fax", "faxnumber"}

#: JSON keys treated as correlatable identifiers (pseudonymized, not dropped).
_ID_KEYS = {
    "id", "domainid", "orgid", "organizationid", "orderid", "ordernumber",
    "accountnumber", "certificateid", "parentid", "groupid",
    "organizationnumber", "groupnumber", "representativenumber",
    "requestnumber", "requestid", "attemptid",
    # v3 ids are opaque alphanumeric tokens; ``userids`` is the
    # users/groups/members query parameter.
    "auditlogid", "userid", "userids", "customroleid", "credentialid",
    "discoveryresultid", "externalordernumber", "employeeid",
    # discovery/permissions/available: a tree, so the parent link must map
    # to the same pseudonym as the parent's own ``id``.
    "parentpermissionid",
}

#: Identifier values that are vendor literals, not account data. They pass
#: through unchanged: ``sslcom-latest`` is the attempt id the vendor gives
#: every SSL.com-validated domain, and the models must be tested against it.
_SENTINEL_IDS = {"sslcom-latest"}

#: JSON keys whose string values are free text — raw DNS answers, CAA
#: records, URLs, CA and resolver messages — that can embed hostnames and
#: email addresses anywhere inside the string (a CAA ``iodef`` record carries
#: a contact email). Every embedded email and hostname is pseudonymized in
#: place; the rest of the text is kept. ``fileName`` (an HTTP DCV token file,
#: ``ABC.txt``) is listed so a filename that ever embeds a domain cannot leak;
#: a plain token filename is hostname-shaped and is pseudonymized too.
_FREE_TEXT_KEYS = {
    "rawdata", "consensusvalue", "queryname", "recordvalue", "filecontent",
    "filename", "responseurlvalue", "consensusurl", "camessage", "errormessage",
    # v3: audit-log activity text embeds person and group names as well as
    # hostnames ("User information of <name> updated"); the discovery fields
    # can carry scanner hostnames.
    "activity", "virtualhost", "discoveredfrom", "botname",
}

#: JSON keys whose string values are role names. Usually functional
#: ("Administrator"), but a role made for one person can carry that person's
#: name (sandbox, 2026-11-23), and nothing guarantees the person was seen
#: under a key earlier in the run. So these fail closed (:func:`_scrub_role`):
#: a value stays readable only when every word left after the known-name scrub
#: is in :data:`_ROLE_WORDS` and any number left sits beside such a word;
#: anything else becomes a ``Role-<6 hex>`` label.
_ROLE_KEYS = {"role", "rolename", "customrolename"}

#: Words a readable role name or role description may consist of. Extend it
#: when a capture pseudonymizes a role that is plainly functional; a missing
#: word only costs readability, never a leak.
_ROLE_WORDS = {
    "access", "account", "accounts", "admin", "administrator", "api", "approver",
    "auditor", "custom", "issuer", "iso", "manager", "only", "operator", "read",
    "reader", "requester", "requestor", "role", "roles", "service", "user",
    "users", "view", "viewer",
}

#: The vendor's display form of a custom role in user payloads.
_CUSTOM_ROLE_WRAPPER = re.compile(r"^(Custom Roles \()(.+)(\))$")

#: A pseudonym this module writes for a person, organization, credential or role.
_PSEUDONYM = re.compile(r"\b(?:Name|Org|Cred|Role)-[0-9a-f]{6}\b")

#: Raw value -> pseudonym for every person name, organization/group name,
#: email and domain the sanitizer has pseudonymized during this run. Free
#: text is scrubbed against the person and organization entries (a name
#: inside an audit ``activity`` string has no key to identify it), and
#: :func:`leak_check` searches the written files for every raw entry.
#: Process-global on purpose: a later endpoint's free text must see the
#: names an earlier endpoint introduced. Cleared by :func:`reset_seen`.
_SEEN: dict[str, tuple[str, str]] = {}

#: Shortest name that free text is scrubbed against, and shortest raw value
#: the leak check searches for. Shorter terms ("IT", "ITS") match ordinary
#: words and would mangle unrelated text or flood the check.
_MIN_TERM = 4
_MIN_LEAK_TERM = 5

_term_cache: tuple[int, re.Pattern[str] | None] = (-1, None)

#: Audit ``activity`` templates that name an object directly. Each pattern
#: has three groups (prefix, the name, suffix); the name is pseudonymized by
#: kind and remembered. They catch objects that no list returns any more
#: (deleted credentials, removed users), which the remembered-names scrub
#: alone would miss. Templates observed in prod and sandbox, 2026-11-23.
_ACTIVITY_RULES: list[tuple[re.Pattern[str], str]] = [
    # "API credential 'Team 30 Day (certbot host)' updated."; "ACME credential 'x' updated."
    (re.compile(r"(\bcredentials? (?:for )?')([^']+)(')", re.IGNORECASE), "label"),
    # "API credential ci-pipeline updated"; "ACME EAB credentials for lab-testing deleted"
    (re.compile(r"(\bcredentials? (?:for )?)([^\s']+)( (?:updated|deleted|revoked|generated|created)\b)",
                re.IGNORECASE), "label"),
    # "New Group proxy-team created"
    (re.compile(r"(\bNew Group )(.+?)( created\b)"), "org"),
    # "Group access of user <name> set to TEAMX"
    (re.compile(r"(\bGroup access of user )(.+?)( set to )"), "person"),
    (re.compile(r"(\bGroup access of user .+? set to )(\S+)()$"), "org"),
    # "User information of <name> updated"
    (re.compile(r"(\bUser information of )(.+?)( updated\b)"), "person"),
    # "Organization representative '<name> (<email>)' added in '<org>' Organization"
    (re.compile(r"(\brepresentative ')([^'(]+?)( \(|')"), "person"),
    (re.compile(r"(\badded in ')([^']+)(' Organization)"), "org"),
]

#: One pass over free text: an email, or else a hostname (two or more labels,
#: alphabetic final label, optional trailing root dot). Emails are tried first
#: so their host part is not rewritten separately. IPv4 addresses never match
#: (numeric final label). ``\w`` is Unicode-aware, so internationalized names
#: (``bücher.de``) are caught as well as their punycode (``xn--bcher-kva.de``);
#: a punycode final label (``.xn--p1ai``) matches as far as ``xn``, which still
#: pseudonymizes every label before it.
_EMBEDDED_NAME = re.compile(
    r"(?P<email>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)"
    r"|(?P<host>\b(?:\w(?:[\w-]{0,61}\w)?\.)+[^\W\d_]{2,63}\b\.?)"
)


def _hash(text: str, length: int = 7) -> str:
    """Return the first ``length`` hex chars of the salted SHA-256 of ``text``."""
    return hashlib.sha256((_SALT + text).encode("utf-8")).hexdigest()[:length]


def _pseudo_domain(value: str) -> str:
    """Pseudonymize a domain name label-by-label, keeping the final (TLD) label.

    Equal labels always map to equal pseudonyms so DNS hierarchy survives.
    Values that don't look like a domain (no dot) are returned unchanged.
    """
    if "." not in value:
        return value
    labels = value.lower().strip(".").split(".")
    return ".".join(["x" + _hash(lb) for lb in labels[:-1]] + [labels[-1]])


def _pseudo_email(value: str) -> str:
    """Pseudonymize an email address deterministically."""
    return f"user-{_hash(value, 6)}@example.invalid"


def _pseudo_id(value: Any) -> Any:
    """Pseudonymize an identifier, preserving type and digit-count.

    Integers (and all-digit strings) map to a same-width number derived from
    the hash — as int or str to match the input — so downstream ``int()``
    parsing and shape expectations still hold. Other strings map to
    ``id-<8 hex>``. An empty string stays empty: it means "no id" (an
    unset ``employeeID``, a tree root's ``parentPermissionId``), and hashing
    it would invent one.
    """
    if isinstance(value, bool) or value is None or value == "" or value in _SENTINEL_IDS:
        return value
    if isinstance(value, int) or (isinstance(value, str) and value.isdigit()):
        digits = len(str(abs(int(value))))
        h = int(hashlib.sha256((_SALT + str(value)).encode()).hexdigest(), 16)
        low, high = 10 ** (digits - 1), 10**digits
        pseudo = low + h % (high - low)
        return pseudo if isinstance(value, int) else str(pseudo)
    return f"id-{_hash(str(value), 8)}"


def _pseudo_phone(value: str) -> str:
    """Pseudonymize a phone number, preserving its exact format.

    Every digit is replaced from a hash-derived decimal stream; non-digit
    characters (``+``, ``-``, spaces, parentheses) are kept in place, so the
    format variance the vendor sends (``2075551234`` vs ``+12075551234``) —
    which future models must parse — survives sanitization.
    """
    stream = str(int(hashlib.sha256((_SALT + value).encode()).hexdigest(), 16))
    out: list[str] = []
    i = 0
    for ch in value:
        if ch.isdigit():
            out.append(stream[i % len(stream)])
            i += 1
        else:
            out.append(ch)
    return "".join(out)


def _looks_like_email(value: str) -> bool:
    """Heuristic: does this string look like an email address?"""
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value))


def _pseudo_person(value: str) -> str:
    """Pseudonymize a person name."""
    return f"Name-{_hash(value, 6)}"


def _pseudo_org(value: str) -> str:
    """Pseudonymize an organization or group name."""
    return f"Org-{_hash(value, 6)}"


def _pseudo_label(value: str) -> str:
    """Pseudonymize an API credential label (they embed people's and hosts' names)."""
    return f"Cred-{_hash(value, 6)}"


def _pseudo_role(value: str) -> str:
    """Pseudonymize a role name or description that is not plainly functional."""
    return f"Role-{_hash(value, 6)}"


_PSEUDO_BY_KIND = {"person": _pseudo_person, "org": _pseudo_org, "label": _pseudo_label, "role": _pseudo_role}


def reset_seen() -> None:
    """Forget every raw value remembered by :func:`_remember` (tests use this)."""
    global _term_cache
    _SEEN.clear()
    _term_cache = (-1, None)


def _remember(kind: str, raw: str, pseudo: str) -> None:
    """Record a raw value and its pseudonym for free-text scrubbing and the leak check.

    A person name with a trailing parenthetical (``First Last (Dept)``, the
    vendor's display form) is also remembered without it, because audit text
    sometimes uses the bare name.

    Args:
        kind: ``person``, ``org``, ``email`` or ``domain``.
        raw: The original value.
        pseudo: The pseudonym written in its place.
    """
    raw = raw.strip()
    if not raw or raw == pseudo:
        return
    _SEEN.setdefault(raw, (kind, pseudo))
    if kind == "person":
        bare = re.sub(r"\s*\([^)]*\)\s*$", "", raw)
        if bare and bare != raw:
            _SEEN.setdefault(bare, (kind, _pseudo_person(bare)))


def _known_term_pattern() -> re.Pattern[str] | None:
    """Return a regex matching every remembered person/org name, longest first.

    Rebuilt only when :data:`_SEEN` has grown since the last call.

    Returns:
        The compiled pattern, or ``None`` when no names are remembered.
    """
    global _term_cache
    if _term_cache[0] == len(_SEEN):
        return _term_cache[1]
    terms = sorted(
        (t for t, (kind, _) in _SEEN.items() if kind in _PSEUDO_BY_KIND and len(t) >= _MIN_TERM),
        key=len, reverse=True,
    )
    pattern = re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, terms)) + r")(?!\w)", re.IGNORECASE) if terms else None
    _term_cache = (len(_SEEN), pattern)
    return pattern


def _scrub_known_terms(value: str) -> str:
    """Replace every remembered person/org name inside free text with its pseudonym.

    Args:
        value: The free-text string.

    Returns:
        The string with known names replaced.
    """
    pattern = _known_term_pattern()
    if pattern is None:
        return value
    lowered = {t.lower(): p for t, (_, p) in _SEEN.items()}
    return pattern.sub(lambda m: lowered.get(m.group(0).lower(), m.group(0)), value)


def _scrub_text(value: str) -> str:
    """Pseudonymize every email and hostname embedded in free text.

    Used for :data:`_FREE_TEXT_KEYS`. Person and organization names already
    seen under a key (see :data:`_SEEN`) are replaced first. A hostname keeps
    its trailing root dot (``example.edu.`` in a DNS answer stays fully
    qualified), and the text around each match — record types, TTLs, IP
    addresses — is unchanged.

    Args:
        value: The free-text string.

    Returns:
        The string with each embedded email and hostname replaced.
    """
    def repl(m: re.Match[str]) -> str:
        """Return the pseudonym for one email or hostname match."""
        if m.group("email"):
            return _pseudo_email(m.group("email"))
        host = m.group("host")
        dot = "." if host.endswith(".") else ""
        return _pseudo_domain(host.rstrip(".")) + dot

    return _EMBEDDED_NAME.sub(repl, _scrub_known_terms(value))


def _scrub_role(value: str) -> str:
    """Pseudonymize a role name or role description, failing closed.

    Remembered names are replaced and embedded emails and hostnames are
    pseudonymized, as for free text. What is left once those are removed
    (the residue) decides the outcome: the scrubbed value is kept only if
    every token there that contains a letter is in :data:`_ROLE_WORDS`, and
    a residue holding digits must also hold at least one such word
    (``API User 2`` stays; a bare ``123456`` does not). Anything else turns
    the whole raw value into a remembered ``Role-<6 hex>`` label that
    :func:`leak_check` searches for. Only pseudonyms this run produced are
    removed before the check: pseudonym-shaped text in the raw value
    (``Role-abcdef``) is judged like any other token, and its hex part is
    not an allowed word; an all-digit suffix is a number, so ``Role-123456``
    is kept, like ``Role 4821937``. The vendor's ``Custom Roles (<name>)`` display form
    is unwrapped first, so the inner name maps to the same pseudonym as the
    bare ``customRoleName``.

    Args:
        value: The role name or description.

    Returns:
        The scrubbed value, or its ``Role-`` pseudonym.
    """
    wrapped = _CUSTOM_ROLE_WRAPPER.match(value)
    if wrapped:
        return wrapped.group(1) + _scrub_role(wrapped.group(2)) + wrapped.group(3)
    known = _known_term_pattern()
    residue = _EMBEDDED_NAME.sub(" ", known.sub(" ", value) if known else value)
    tokens = re.findall(r"[^\W_]+", residue)
    words = [t for t in tokens if not t.isdigit()]
    if all(w.lower() in _ROLE_WORDS for w in words) and (words or not tokens):
        return _scrub_text(value)
    return _keep("role", value, _pseudo_role(value))


def _scrub_activity(value: str) -> str:
    """Pseudonymize an audit-log ``activity`` string.

    Applies :data:`_ACTIVITY_RULES` first (names in known templates, even of
    deleted objects), then the general free-text scrub.

    Args:
        value: The activity text.

    Returns:
        The scrubbed text.
    """
    for pattern, kind in _ACTIVITY_RULES:
        def repl(m: re.Match[str], kind: str = kind) -> str:
            """Replace the middle group with its pseudonym, keeping the prefix and suffix."""
            name = m.group(2)
            if _PSEUDONYM.fullmatch(name):
                return m.group(0)
            return m.group(1) + _keep(kind, name, _PSEUDO_BY_KIND[kind](name)) + m.group(3)

        value = pattern.sub(repl, value)
    return _scrub_text(value)


def _keep(kind: str, value: str, pseudo: str) -> str:
    """Remember ``value`` -> ``pseudo`` (see :func:`_remember`) and return ``pseudo``."""
    _remember(kind, value, pseudo)
    return pseudo


def sanitize(
    node: Any,
    *,
    org_name_keys: bool = False,
    label_keys: frozenset[str] = frozenset(),
    role_keys: frozenset[str] = frozenset(),
) -> Any:
    """Recursively pseudonymize a JSON structure per the documented mapping.

    Every person, organization, label, email and domain value it replaces is
    remembered (:data:`_SEEN`), so later free text can be scrubbed of the
    same names and :func:`leak_check` can verify the written output.

    Args:
        node: Parsed JSON value (dict, list, or scalar).
        org_name_keys: When True, bare ``name`` keys are treated as
            organization names (used for /organizations payloads).
        label_keys: Lower-case keys whose values are credential labels for
            this payload only (``description`` on API credentials; applying it
            everywhere would also replace product descriptions).
        role_keys: Lower-case keys treated as role text for this payload
            only, like :data:`_ROLE_KEYS` (``description`` on a custom role,
            which can repeat a role name and can name a person).

    Returns:
        A sanitized deep copy; the input is not modified.
    """
    def again(child: Any) -> Any:
        """Recurse with the same options."""
        return sanitize(child, org_name_keys=org_name_keys, label_keys=label_keys, role_keys=role_keys)

    if isinstance(node, dict):
        # A dict with an email/phone sibling is a contact record: its bare
        # ``name`` is a person name (e.g. requestor.name, signer blocks).
        contact_record = any(
            k.lower() in _EMAIL_KEYS or k.lower() in _PHONE_KEYS or k.lower() == "emailid" for k in node
        )
        out: dict[str, Any] = {}
        for key, value in node.items():
            lk = key.lower()
            if isinstance(value, str) and value:
                if lk in label_keys:
                    out[key] = _keep("label", value, _pseudo_label(value))
                elif lk == "activity":
                    out[key] = _scrub_activity(value)
                elif lk in _ROLE_KEYS or lk in role_keys:
                    out[key] = _scrub_role(value)
                elif lk in _FREE_TEXT_KEYS:
                    out[key] = _scrub_text(value)
                elif lk in _EMAIL_KEYS or _looks_like_email(value):
                    out[key] = _keep("email", value, _pseudo_email(value))
                elif lk in _DOMAIN_KEYS:
                    out[key] = _keep("domain", value, _pseudo_domain(value))
                elif lk in _PERSON_KEYS or (contact_record and lk == "name"):
                    out[key] = _keep("person", value, _pseudo_person(value))
                elif lk in _PHONE_KEYS:
                    out[key] = _pseudo_phone(value)
                elif lk in _ORG_NAME_KEYS or (org_name_keys and lk == "name"):
                    out[key] = _keep("org", value, _pseudo_org(value))
                elif lk in _ID_KEYS:
                    out[key] = _pseudo_id(value)
                else:
                    out[key] = value
            elif lk in _ID_KEYS:
                out[key] = _pseudo_id(value)
            elif isinstance(value, list) and lk in _DOMAIN_KEYS:
                out[key] = [
                    _keep("domain", v, _pseudo_domain(v)) if isinstance(v, str) else again(v) for v in value
                ]
            elif isinstance(value, list) and lk in _EMAIL_KEYS:
                out[key] = [
                    _keep("email", v, _pseudo_email(v)) if isinstance(v, str) else again(v) for v in value
                ]
            else:
                out[key] = again(value)
        return out
    if isinstance(node, list):
        return [again(item) for item in node]
    return node


def sanitize_path(path: str) -> str:
    """Pseudonymize ids embedded in a request path.

    A segment is an id when it is all digits (two or more: v2 order, domain
    and attempt numbers) or an opaque token containing a digit (v3 order,
    role and user ids such as ``-a1B2c3``). Version segments (``v2``,
    ``v3``) and the ``sslcom-latest`` sentinel are kept.
    """
    def repl(m: re.Match[str]) -> str:
        """Return the pseudonym for one path segment, or the segment unchanged."""
        seg = m.group(1)
        if re.fullmatch(r"v\d+", seg) or seg in _SENTINEL_IDS:
            return seg
        if seg.isdigit():
            return str(_pseudo_id(int(seg))) if len(seg) >= 2 else seg
        return str(_pseudo_id(seg))

    return re.sub(r"(?<=/)([A-Za-z0-9_-]*\d[A-Za-z0-9_-]*)(?=/|$)", repl, path)


def leak_check(paths: list[Path]) -> list[str]:
    """Search written corpus files for any raw value the sanitizer replaced.

    The sanitizer is key-driven, so a name that only ever appears in free
    text under a key it doesn't know (an organization representative who is
    not a user, say) can slip through. Every raw person, organization, email
    and domain value seen during the run is searched for, case-insensitively,
    in each file.

    Args:
        paths: Corpus files written by this run.

    Returns:
        One line per hit, naming the file, the kind of value, the pseudonym
        it should have been replaced with, and up to three JSON key paths
        where it occurs. The raw value is never included, so the report is
        safe to print.
    """
    terms = [(raw.lower(), kind, pseudo) for raw, (kind, pseudo) in _SEEN.items() if len(raw) >= _MIN_LEAK_TERM]
    hits: list[str] = []
    for path in paths:
        text = path.read_text(encoding="utf-8")
        lowered = text.lower()
        for raw, kind, pseudo in terms:
            pattern = re.compile(r"(?<!\w)" + re.escape(raw) + r"(?!\w)")
            if pattern.search(lowered):
                where = _key_paths(text, pattern)
                hits.append(
                    f"{path.name}: raw {kind} value found (should be {pseudo})"
                    + (f" at {', '.join(where)}" if where else "")
                )
    return hits


def _key_paths(text: str, pattern: re.Pattern[str], limit: int = 3) -> list[str]:
    """Return up to ``limit`` JSON key paths whose string value matches ``pattern``.

    List indexes are collapsed to ``[]`` so the paths name fields, not rows.

    Args:
        text: The file's JSON text.
        pattern: A lower-case pattern, matched against lower-cased values.
        limit: Maximum number of distinct paths to return.

    Returns:
        Distinct key paths such as ``response.body.users[].role``; empty if
        the text isn't JSON.
    """
    try:
        root = json.loads(text)
    except ValueError:
        return []
    found: list[str] = []

    def walk(node: Any, where: str) -> None:
        """Collect matching paths depth-first."""
        if len(found) >= limit:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if pattern.search(str(key).lower()) and f"{where}{{key}}" not in found:
                    found.append(f"{where}{{key}}")
                walk(value, f"{where}.{key}" if where else str(key))
        elif isinstance(node, list):
            for item in node:
                walk(item, f"{where}[]")
        elif isinstance(node, str) and pattern.search(node.lower()) and where not in found:
            found.append(where)

    walk(root, "")
    return found


def raw_get(client: CertiNextClient, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
    """Perform an authenticated GET and return the raw Response (with headers).

    Uses the client's internal session/token plumbing (`_execute` /
    `_headers`) because the public :meth:`CertiNextClient.get` returns only
    the parsed body; the corpus needs the response headers too. Raises
    the same typed errors as the public method on non-2xx.
    """
    resp = client._execute(
        lambda: client._session.get(f"{client.base_url}{path}", headers=client._headers(), params=params)
    )
    client._raise_api_error(resp)
    return resp


def build_client(sandbox: bool, profile: str | None = None) -> CertiNextClient:
    """Resolve credentials (keyring, then env vars) and return a low-level client.

    Args:
        sandbox: Target the sandbox environment instead of production.
        profile: Keyring profile to read the credential from. Defaults to
            ``sandbox`` for the sandbox and the default profile for
            production; pass one to probe with a different credential
            (e.g. a dedicated read-only user) against the same environment.

    Raises:
        SystemExit: When no credentials can be resolved.
    """
    import os

    if profile is None:
        profile = "sandbox" if sandbox else None
    svc = keyring_service("certinext", profile)
    env_prefix = "CERTINEXT_SANDBOX_" if sandbox else "CERTINEXT_"
    client_id = keyring_get(svc, "CERTINEXT_CLIENT_ID") or os.environ.get(env_prefix + "CLIENT_ID")
    client_secret = keyring_get(svc, "CERTINEXT_CLIENT_SECRET") or os.environ.get(env_prefix + "CLIENT_SECRET")
    if not client_id or not client_secret:
        raise SystemExit(
            f"No credentials for {'sandbox' if sandbox else 'production'}: "
            f"run certinext-setup-keyring{' --sandbox' if sandbox else ''} "
            f"or set {env_prefix}CLIENT_ID / {env_prefix}CLIENT_SECRET."
        )
    base = certinext.SANDBOX_BASE_URL if sandbox else certinext.BASE_URL
    token = certinext.SANDBOX_TOKEN_URL if sandbox else certinext.TOKEN_URL
    return CertiNextClient(base, token, client_id, client_secret)


def _first_list(body: Any) -> list[Any]:
    """Return the first list value in a response body (bare array or wrapper dict).

    Mirrors the unwrap workaround catalogued as register row R07; the corpus
    itself records the raw shape, this helper just needs *a* list to derive
    tier-2 ids from.
    """
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        for value in body.values():
            if isinstance(value, list):
                return value
    return []


def _capture_attempts(one: Any, slug: str, dom_id: str) -> None:
    """Capture a domain's DCV attempt history and its newest attempt by id.

    Records ``<slug>`` (the history list, server-default page) and
    ``<slug>-detail`` (``GET .../dcv/attempts/{attemptId}`` for the newest
    row). The detail read is the one that works for emSign domains, whose
    ``/attempts/last`` returns 404 (production, 2026-11-19).

    Args:
        one: The per-endpoint capture callable from :func:`capture`.
        slug: Base slug for the two files.
        dom_id: The domain id.
    """
    history = one(slug, f"/api/certinext/v2/domains/{dom_id}/dcv/attempts")
    rows = [r for r in _first_list(history) if isinstance(r, dict) and r.get("attemptId")]
    if rows:
        attempt_id = rows[0]["attemptId"]
        one(f"{slug}-detail", f"/api/certinext/v2/domains/{dom_id}/dcv/attempts/{attempt_id}")


def capture(client: CertiNextClient, out_dir: Path, raw_dir: Path | None, only: str | None = None) -> int:
    """Capture all corpus endpoints into ``out_dir``; return count of failures.

    Endpoint order matters: tier-2 captures derive their ids from tier-1
    bodies, always choosing the lexicographically-smallest candidate so
    recaptures pick the same record while server state is unchanged.

    Args:
        client: Authenticated low-level client.
        out_dir: Directory for sanitized corpus files (created if needed).
        raw_dir: Optional directory for unsanitized copies (never commit).
        only: When set, write only files whose slug starts with this
            prefix. Every endpoint is still fetched, because later ids
            derive from earlier bodies; the filter only limits the files
            written, so a targeted recapture leaves unrelated fixtures
            untouched.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    if raw_dir:
        raw_dir.mkdir(parents=True, exist_ok=True)

    captured: dict[str, Any] = {}
    written: list[Path] = []
    failures = 0

    def one(
        slug: str,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        org_names: bool = False,
        optional_404: bool = False,
        label_keys: frozenset[str] = frozenset(),
        role_keys: frozenset[str] = frozenset(),
    ) -> Any:
        """Capture one endpoint; record failures without aborting the run.

        ``optional_404`` turns a 404 into a note instead of a failure, for
        reads the vendor is known to refuse for some records; the existing
        fixture for that slug is left as it was. ``label_keys`` and
        ``role_keys`` are passed to :func:`sanitize`.

        Every fetched body is sanitized once before the ``only`` filter, even
        when it isn't written, so the names it contains are remembered and
        scrubbed from later free text.
        """
        nonlocal failures
        try:
            resp = raw_get(client, path, params)
        except (CertiNextAPIError, httpx.HTTPError) as exc:
            if optional_404 and isinstance(exc, CertiNextAPIError) and exc.status_code == 404:
                print(f"  note  {slug}: 404, existing fixture kept ({exc})", file=sys.stderr)
                return None
            print(f"  FAIL  {slug}: {exc}", file=sys.stderr)
            failures += 1
            return None
        try:
            body = resp.json()
        except ValueError:
            body = resp.text
        captured[slug] = body
        sanitize(body, org_name_keys=org_names, label_keys=label_keys, role_keys=role_keys)  # remember names
        if only is not None and not slug.startswith(only):
            return body
        headers = {k: v for k, v in resp.headers.items() if k.lower() not in _DROP_HEADERS}
        record = {
            "request": {"method": "GET", "path": sanitize_path(path), "params": sanitize(params) if params else None},
            "response": {
                "status": resp.status_code,
                "headers": headers,
                "body": sanitize(body, org_name_keys=org_names, label_keys=label_keys, role_keys=role_keys),
            },
        }
        target = out_dir / f"{slug}.json"
        # newline="\n": LF on every platform, matching the committed corpus (#44).
        target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        written.append(target)
        if raw_dir:
            raw_record = {
                "request": {"method": "GET", "path": path, "params": params},
                "response": {"status": resp.status_code, "headers": headers, "body": body},
            }
            (raw_dir / f"{slug}.json").write_text(
                json.dumps(raw_record, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
            )
        print(f"  ok    {slug}", file=sys.stderr)
        return body

    # --- Tier 1: no derived input ------------------------------------------
    one("auth-me", "/api/certinext/v2/auth/me")
    one("groups", "/api/certinext/v2/groups")
    orgs_body = one("organizations-list", "/api/certinext/v2/organizations", org_names=True)
    products_body = one("catalog-products", "/api/certinext/v2/catalog/products")
    domains_body = one(
        "domains-list", "/api/certinext/v2/domains",
        {"sortBy": "domainName", "sortDir": "asc", "limit": 100, "offset": 0},
    )
    # A second, param-less capture records the server-default page (register R04).
    one("domains-list-default", "/api/certinext/v2/domains")
    orders_body = one("reports-orders", "/api/certinext/v2/reports/orders", {"page": 1, "size": 100})
    one("reports-ledger", "/api/certinext/v2/reports/ledger", {"page": 1, "size": 100})

    # --- Tier 2: ids derived from tier-1 bodies -----------------------------
    orgs = _first_list(orgs_body)
    org_id = min(
        (str(o.get("organizationNumber")) for o in orgs if isinstance(o, dict) and o.get("organizationNumber")),
        default=None,
    )
    if org_id:
        one("organizations-detail", f"/api/certinext/v2/organizations/{org_id}", org_names=True)

    products = _first_list(products_body)
    codes: list[str] = []
    for cat in products:
        if isinstance(cat, dict):
            for prod in _first_list(cat) or cat.get("products", []):
                if isinstance(prod, dict) and prod.get("code"):
                    codes.append(str(prod["code"]))
            if cat.get("code"):
                codes.append(str(cat["code"]))
    if codes:
        one("catalog-custom-fields", f"/api/certinext/v2/catalog/products/{min(codes)}/custom-fields")

    domains = [d for d in _first_list(domains_body) if isinstance(d, dict) and d.get("domainId")]
    dom = min(domains, key=lambda d: str(d.get("domainName", "")), default=None)
    if dom:
        dom_id = dom["domainId"]
        one("domains-detail", f"/api/certinext/v2/domains/{dom_id}")
        one("domains-dcv", f"/api/certinext/v2/domains/{dom_id}/dcv")
        # emSign domains' /attempts/last returns 404 "No DCV attempts found"
        # even with a non-empty history (production, 2026-11-19).
        one(
            "domains-dcv-attempts-last", f"/api/certinext/v2/domains/{dom_id}/dcv/attempts/last",
            optional_404=True,
        )
        _capture_attempts(one, "domains-dcv-attempts", dom_id)

    # The same DCV reads for the first SSL.com-validated domain: its attempts
    # have a different shape (attempt id ``sslcom-latest``, CA diagnostics).
    sslcom = min(
        (d for d in domains if str(d.get("validatedBy") or "").upper() == "SSLCOM"),
        key=lambda d: str(d.get("domainName", "")),
        default=None,
    )
    if sslcom:
        sid = sslcom["domainId"]
        one("domains-dcv-attempts-last-sslcom", f"/api/certinext/v2/domains/{sid}/dcv/attempts/last")
        _capture_attempts(one, "domains-dcv-attempts-sslcom", sid)
    else:
        print("  note  no SSL.com-validated domain on the captured domains page", file=sys.stderr)

    orders = _first_list(orders_body)
    # ssl-certificates endpoints are keyed by the report row's orderNumber.
    # Not every order is in a downloadable state (422 EMS-1165 otherwise), so
    # try candidates in sorted order and keep the first that downloads —
    # deterministic while server state is unchanged.
    cert_ids = sorted(str(o.get("orderNumber")) for o in orders if isinstance(o, dict) and o.get("orderNumber"))
    for cert_id in cert_ids[:20]:
        try:
            raw_get(client, f"/api/certinext/v2/ssl-certificates/{cert_id}/certificate")
        except (CertiNextAPIError, httpx.HTTPError):
            continue
        one("ssl-certificates-detail", f"/api/certinext/v2/ssl-certificates/{cert_id}")
        one("ssl-certificates-certificate", f"/api/certinext/v2/ssl-certificates/{cert_id}/certificate")
        break
    else:
        if cert_ids:
            print("  note  no downloadable certificate among first 20 orders", file=sys.stderr)

    # --- Tier 3: v3 reads (users first: audit text names them) --------------
    v3 = "/api/v3/certinext"
    users_body = one("v3-users", f"{v3}/users", {"pageNumber": 1, "recordLimit": 100})
    one("v3-users-detailed", f"{v3}/users/detailed")
    user_ids = sorted(
        str(u["userId"]) for u in _first_list(users_body) if isinstance(u, dict) and u.get("userId")
    )
    if user_ids:
        # groupId takes a v3 group id that no list exposes; userIds works.
        one("v3-users-groups-members", f"{v3}/users/groups/members", {"userIds": user_ids[0]})
    roles_body = one("v3-users-roles", f"{v3}/users/roles", {"pageNumber": 1, "recordLimit": 100})
    role_ids = sorted(
        str(r["customRoleId"]) for r in _first_list(roles_body) if isinstance(r, dict) and r.get("customRoleId")
    )
    if role_ids:
        one("v3-users-roles-permissions", f"{v3}/users/roles/{role_ids[0]}/permissions")
        # A custom role's description can repeat a role name or name a person,
        # so it fails closed like customRoleName (see _scrub_role).
        one("v3-users-roles-detail", f"{v3}/users/roles/{role_ids[0]}", role_keys=frozenset({"description"}))
        # Kept as evidence: despite "Get mapped users", only a count comes back.
        one("v3-users-roles-users", f"{v3}/users/roles/{role_ids[0]}/users")
    # A fixed 20-entry tree whose ids are not role permission ids (2026-11-30).
    one("v3-discovery-permissions-available", f"{v3}/discovery/permissions/available")

    v3_orders = one("v3-orders", f"{v3}/orders", {"pageNumber": 1, "pageSize": 100})
    # orders/{id} takes orderId; orderNumber returns 404 "No such order".
    order_ids = sorted(
        str(o["orderId"]) for o in _first_list(v3_orders) if isinstance(o, dict) and o.get("orderId")
    )
    if order_ids:
        one("v3-orders-detail", f"{v3}/orders/{order_ids[0]}")

    # API credentials before audit logs: their labels appear in audit text.
    one("v3-apis", f"{v3}/apis", {"pageNumber": 1, "pageSize": 100}, label_keys=frozenset({"description"}))
    one("v3-audit-logs", f"{v3}/audit-logs", {"pageNumber": 1, "pageSize": 100})
    one("v3-audit-logs-modules", f"{v3}/audit-logs/modules")
    one("v3-reports-certificates", f"{v3}/reports/certificates")
    one("v3-discovery-certificates", f"{v3}/discovery/certificates", {"pageNumber": 1, "pageSize": 100})

    hits = leak_check(written)
    for hit in hits:
        print(f"  LEAK  {hit}", file=sys.stderr)
    return failures + len(hits)


def main() -> None:
    """Entry point: parse args, capture one environment's corpus."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--sandbox", action="store_true", help="capture the sandbox instead of production")
    parser.add_argument(
        "--out-root", default="tests/fixtures/corpus",
        help="root output directory (default: %(default)s); the env name is appended",
    )
    parser.add_argument(
        "--keep-raw", metavar="DIR", default=None,
        help="also write unsanitized copies to DIR (keep outside the repo; never commit)",
    )
    parser.add_argument(
        "--only", metavar="PREFIX", default=None,
        help="write only files whose slug starts with PREFIX (e.g. domains-dcv-attempts); all endpoints are still read",
    )
    parser.add_argument(
        "--profile", default=None,
        help="keyring profile holding the credential (default: the environment's usual profile)",
    )
    args = parser.parse_args()

    env = "sandbox" if args.sandbox else "prod"
    client = build_client(args.sandbox, args.profile)
    out_dir = Path(args.out_root) / env
    raw_dir = Path(args.keep_raw) / env if args.keep_raw else None
    print(f"Capturing {env} corpus to {out_dir} (read-only GETs)", file=sys.stderr)
    failures = capture(client, out_dir, raw_dir, args.only)
    if failures:
        print(f"{failures} endpoint failure(s) or leak(s) — do not commit; see FAIL/LEAK lines", file=sys.stderr)
        raise SystemExit(1)
    print("Done. Review the diff before committing (sanitization gate).", file=sys.stderr)


if __name__ == "__main__":
    main()
