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

"""Pydantic models for the Domains API (domains and DCV results).

Wire shapes are validated leniently per ADR 0005; see
:class:`certinext.models._base.CertiNextModel` for the shared policy.
:class:`Domain` carries the HTTP client in a private attribute (set by
:meth:`Domain.from_payload`) so its verb methods keep working.
"""

import warnings
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

from .._log import get_logger
from ..client import CertiNextClient, path_segment
from ._base import CertiNextModel, _LenientDatetime, _LenientDatetimeUTC
from .dcv_attempts import DcvAttempt, DcvAttemptSummary

log = get_logger(__name__)

_BASE = "/api/certinext/v2/domains"

#: Server-side maximum ``limit`` on ``GET /domains/{id}/dcv/attempts``;
#: larger values are silently capped (production, 2026-11-19).
_DCV_ATTEMPTS_MAX_LIMIT = 50

DomainStatus = Literal["ACTIVE", "INACTIVE", "EXPIRED"]
"""Valid values returned by :attr:`Domain.status` (per the OpenAPI spec at
``/v3/api-docs/certinext-v2``, vendor-confirmed canonical over the Postman
collection - GitLab issue #6)."""

DcvStatus = Literal["VERIFIED", "PENDING", "REJECTED"]
"""Valid values returned by :attr:`Domain.dcv_status` (per the OpenAPI spec at
``/v3/api-docs/certinext-v2``, vendor-confirmed canonical over the Postman
collection - GitLab issue #6)."""

DcvMethod = Literal["DNS-TXT", "HTTP-URL"]
"""Valid DCV method strings accepted by :meth:`Domain.change_dcv_method`.

Deliberately narrower than what the API *reports*: ``dns-cname`` and
``dns-persist`` appear on read paths (SSL.com domains default to
``dns-persist``) but are not writable through this library."""

CaStatus = Literal["PENDING", "UNDER_REVIEW", "VALIDATED", "EXPIRED"]
"""Values of :attr:`DcvInfo.ca_status` - SSL.com's own validation state for an
SSL.com-validated domain (sandbox spec 2026-11-05, GitLab #38). Kept separate
from :data:`DcvStatus`, which CertiNext still reports on the domain itself."""

CertificateAuthority = Literal["EMSIGN", "SSLCOM"]
"""Certificate authorities *known* to validate domains as of the 2026-11-05
sandbox spec. Documentation only: the vendor intends to add more CAs, so
every API in this library that takes or returns a CA uses plain ``str`` and
passes unknown values through rather than rejecting them.

On the wire, ``validatedBy`` is absent for emSign and present for every other
CA. **Branch on** :attr:`Domain.is_emsign` / :attr:`DcvInfo.is_emsign`
**rather than on a specific newer CA**: emSign is the only CA with the
rotating-token challenge model, so a CA this library has never heard of must
fall to the record/options path, never to the token path (GitLab #38)."""

EMSIGN: str = "EMSIGN"
"""Normalised CA name for emSign (the wire omits ``validatedBy`` for it)."""

SSLCOM: str = "SSLCOM"
"""Wire value of ``validatedBy`` for a domain SSL.com validates."""


UNKNOWN_CA: str = "UNKNOWN"
"""CA name reported when ``validatedBy`` is present but blank.

The spec says an *absent* key means emSign; a present empty or
whitespace-only value is malformed and is not trusted to mean emSign, so
:attr:`Domain.is_emsign` is ``False`` and emSign-only writes fail closed."""


def _normalise_ca(validated_by: str | None) -> str:
    """Map a wire ``validatedBy`` value to a CA name.

    ``None`` (key absent, or JSON ``null``) means emSign, per the spec. JSON
    ``null`` is treated like absence because many serializers emit an unset
    field as ``null``; refusing it would break every emSign write.

    Args:
        validated_by: The raw ``validatedBy`` value, or ``None`` when absent.

    Returns:
        :data:`EMSIGN` when ``None``; :data:`UNKNOWN_CA` when present but
        blank; otherwise the stripped, upper-cased CA name.
    """
    if validated_by is None:
        return EMSIGN
    return validated_by.strip().upper() or UNKNOWN_CA

VALID_DCV_METHODS: frozenset[str] = frozenset({"DNS-TXT", "HTTP-URL"})
"""DCV methods this library fully supports for write operations
(:meth:`Domain.change_dcv_method`, :meth:`Domain.reinitiate_dcv`).

The API may report methods outside this set: the vendor added ``dns-cname``
and ``dns-persist`` to every DCV enum in the OpenAPI spec (observed
2026-07-13) without documenting their semantics or response fields.
:meth:`Domain.get_dcv` returns such methods as-is with a warning rather than
raising, so read paths keep working on domains the vendor (or the portal)
has switched; write paths stay restricted to this set until the new methods
are documented well enough to support."""


def _has_ns_records(name: str) -> bool:
    """Return True if name has its own NS records, indicating a DNS zone boundary.

    Requires dnspython (``pip install certinext[dns]``). Returns ``False``
    when dnspython is not installed or the query fails, erring on the side of
    assuming the parent covers the domain.

    Args:
        name: Fully-qualified domain name to query for NS records.

    Returns:
        ``True`` if NS records were found, ``False`` otherwise or on error.
    """
    try:
        import dns.resolver
        dns.resolver.resolve(name, "NS")
        return True
    except ImportError:
        log.debug(
            "dnspython not installed - skipping NS check",
            domain=name,
        )
        return False
    except Exception:
        return False


class DcvOption(CertiNextModel):
    """One way to validate a non-emSign domain, from ``DcvInfo.options``.

    The CA (SSL.com today) offers several options per domain at once (DNS
    TXT, DNS CNAME, DNS persistent record, HTTP file); the one CertiNext
    currently checks is
    the option whose :attr:`option_id` equals :attr:`DcvInfo.option_id`.

    Attributes:
        option_id: Opaque option ID; pass to :meth:`Domain.verify` to check
            this option instead of the selected one.
        method: DCV method in upper case (``DNS-TXT``, ``DNS-CNAME``,
            ``DNS-PERSIST``, ``HTTP-URL``).
        br_method: CA/B Forum Baseline Requirements section, e.g. ``3.2.2.4.7``.
        record_name: Where to publish — a **fully-qualified** DNS name
            (``_pki-validation.example.edu``) or, for HTTP-URL, the full URL.
            Unlike :attr:`DcvInfo.host` this is not a prefix.
        record_value: What to publish at :attr:`record_name`.
        covers_name: The name this option validates.
        exact_name: Whether the option validates only :attr:`covers_name`.
        expires_at: Timezone-aware UTC expiry of the option, or ``None``.
    """

    option_id: str = Field(default="", alias="optionId", description="Opaque option ID.")
    method: str = Field(default="", description="DCV method in upper case.")
    br_method: str | None = Field(default=None, alias="brMethod", description="CA/B BR section.")
    record_name: str = Field(default="", alias="recordName", description="Fully-qualified record name or URL.")
    record_value: str = Field(default="", alias="recordValue", description="Value to publish.")
    covers_name: str | None = Field(default=None, alias="coversName", description="Name this option validates.")
    exact_name: bool | None = Field(default=None, alias="exactName", description="Validates only covers_name.")
    expires_at: _LenientDatetime = Field(default=None, alias="expiresAt", description="Option expiry (UTC).")

    @field_validator("method", mode="before")
    @classmethod
    def _upper_method(cls, value: Any) -> Any:
        """Upper-case the wire method so it compares equal to :attr:`DcvInfo.method`.

        Args:
            value: The raw wire value.

        Returns:
            The upper-cased string, or the value untouched when not a string.
        """
        return value.upper() if isinstance(value, str) else value


class DcvInfo(BaseModel):
    """Parsed DCV configuration returned by :meth:`Domain.get_dcv`.

    Normalises the raw API response so callers don't need to handle multiple
    field name variants or case differences. Build from a wire payload with
    :meth:`from_wire`; direct keyword construction preserves values verbatim.

    **Two shapes, by CA.** For an emSign domain (no ``validatedBy`` on the
    wire, :attr:`is_emsign`) the challenge is in :attr:`token` / :attr:`host`.
    For any other CA — SSL.com today, more planned by the vendor — the API
    sends no token or host key at all: the challenge is :attr:`record_name` /
    :attr:`record_value` (the selected option) plus the full :attr:`options`
    list, and :attr:`token` / :attr:`host` stay ``""``. They are deliberately
    *not* back-filled from the record fields — :attr:`record_name` is a
    fully-qualified name, not a prefix, so code that builds
    ``f"{host}.{domain}"`` would publish to the wrong name (GitLab #38).
    Check :attr:`is_emsign` before using :attr:`token`.

    Attributes:
        method: DCV method in upper case, e.g. ``DNS-TXT`` or ``HTTP-URL``
                (non-emSign domains may also report ``DNS-PERSIST`` or ``DNS-CNAME``).
        token:  emSign only. Challenge value to publish. For DNS-TXT this is
                the TXT record content (``txtToken``); for HTTP-URL it is the
                file token (``fileToken``).
        host:   Sub-domain prefix for the challenge record, or ``""`` when the
                API returns none (the Domains API currently never returns it —
                probe R08, corpus 2026-07-02). With no host the DNS-TXT
                challenge goes at the domain apex: publishing the token as an
                apex TXT record is what production DCV automation has verified
                against since 2026-05. (Order-level DCV challenges are
                different — see
                :attr:`~certinext.models.ssl_certificates.DcvChallenge.host`,
                which the API does populate with values like
                ``_emudhra-challenge.<domain>``.)
        token_expiry: Timezone-aware UTC expiry of the challenge, or ``None``
                when absent/unparseable. Use this instead of inferring
                staleness from an empty :attr:`token` — see
                :meth:`Domain.reinitiate_dcv`.
        validated_by: Raw wire ``validatedBy`` (e.g. ``"SSLCOM"``), or
                ``None`` for emSign (the API omits the key). Prefer :attr:`ca`.
        ca_status: Non-emSign only — the CA's own validation state (SSL.com
                values: :data:`CaStatus`; kept as ``str`` for future CAs).
        record_name: Non-emSign only — fully-qualified record name (or URL) of
                the selected option. ``""`` for emSign.
        record_value: Non-emSign only — value to publish at :attr:`record_name`.
        option_id: Non-emSign only — ID of the selected entry in :attr:`options`.
        options: Non-emSign only — every validation option the CA offers.
    """

    model_config = ConfigDict(populate_by_name=True)

    method: str = Field(description="DCV method in upper case, e.g. ``DNS-TXT`` or ``HTTP-URL``.")
    token: str = Field(description="emSign challenge value to publish (``\"\"`` for other CAs).")
    host: str = Field(description="emSign sub-domain prefix for the challenge record.")
    token_expiry: _LenientDatetime = Field(
        default=None,
        description="Timezone-aware UTC expiry of the challenge, or `None` if absent/unparseable.",
    )
    validated_by: str | None = Field(default=None, description="Raw ``validatedBy``; ``None`` for emSign.")
    ca_status: str | None = Field(default=None, description="Non-emSign CA's validation state.")
    record_name: str = Field(default="", description="Non-emSign: fully-qualified record name or URL.")
    record_value: str = Field(default="", description="Non-emSign: value to publish.")
    option_id: str | None = Field(default=None, description="Non-emSign: selected option ID.")
    options: list[DcvOption] = Field(default_factory=list, description="Non-emSign: all validation options.")

    @property
    def ca(self) -> str:
        """Return the validating CA, upper-cased (``"EMSIGN"`` when the wire omits it)."""
        return _normalise_ca(self.validated_by)

    @property
    def is_emsign(self) -> bool:
        """Return True for emSign — the only CA whose challenge is :attr:`token` / :attr:`host`."""
        return self.ca == EMSIGN

    @property
    def selected_option(self) -> DcvOption | None:
        """Return the entry of :attr:`options` CertiNext currently checks, or ``None``."""
        return next((o for o in self.options if o.option_id and o.option_id == self.option_id), None)

    @classmethod
    def from_wire(cls, raw: dict[str, Any]) -> "DcvInfo":
        """Build a DcvInfo from a raw DCV endpoint payload.

        Resolves the 0.3.x fallback chains exactly (a falsy value in an
        earlier candidate falls through to the next — semantics
        ``AliasChoices`` cannot express): ``dcvMethod``/``method`` (upper-cased),
        ``txtToken``/``fileToken``/``token``/``dnsContents``, and
        ``dnsHost``/``host``. Missing chains resolve to ``""``. ``tokenExpiry``
        is passed through as-is (parsed leniently by the field itself).

        SSL.com keys (``validatedBy``, ``caStatus``, ``recordName``,
        ``recordValue``, ``optionId``, ``options``) map to their own fields
        and never feed :attr:`token` / :attr:`host` — see the class docstring.
        The token and host chains are read **only for an emSign payload**: if
        a non-emSign payload ever carried one of those keys, :attr:`token`
        and :attr:`host` still stay ``""`` so no caller can publish it as an
        emSign challenge (Codex review of #38).

        Args:
            raw: The raw API response dict from the DCV endpoint.

        Returns:
            The normalised DcvInfo.
        """
        method = (raw.get("dcvMethod") or raw.get("method") or "").upper()
        token = host = ""
        if _normalise_ca(raw.get("validatedBy")) == EMSIGN:
            token = raw.get("txtToken") or raw.get("fileToken") or raw.get("token") or raw.get("dnsContents") or ""
            host = raw.get("dnsHost") or raw.get("host") or ""
        raw_options = raw.get("options")
        options = [
            DcvOption.model_validate(o) for o in (raw_options if isinstance(raw_options, list) else [])
            if isinstance(o, dict)
        ]
        return cls(
            method=method,
            token=token,
            host=host,
            token_expiry=raw.get("tokenExpiry"),
            # Not ``or None``: a present-but-blank value must stay distinguishable
            # from absence so _normalise_ca() can fail it closed.
            validated_by=raw.get("validatedBy"),
            ca_status=raw.get("caStatus") or None,
            record_name=raw.get("recordName") or "",
            record_value=raw.get("recordValue") or "",
            option_id=raw.get("optionId") or None,
            options=options,
        )


class DcvVerifyResult(CertiNextModel):
    """Summary of a DCV verification trigger returned by :meth:`Domain.verify`.

    Wraps the raw multi-perspective diagnostic response and exposes only the
    fields that matter for logging and decision-making. The raw response data
    is available via :attr:`raw` when deeper inspection is needed.

    Attributes:
        overall_status: Top-level outcome — typically ``"VERIFIED"`` or
            ``"PENDING"``.
        agreed: ``True`` when all queried perspectives reached consensus.
        perspectives_queried: Number of geographic perspectives that checked
            the challenge record.
    """

    overall_status: str = Field(
        default="unknown",
        description='Top-level outcome - typically ``"VERIFIED"`` or ``"PENDING"``.',
    )
    agreed: bool = Field(
        default=False,
        description="``True`` when all queried perspectives reached consensus.",
    )
    perspectives_queried: int = Field(
        default=0,
        description="Number of geographic perspectives that checked the challenge record.",
    )

    @model_validator(mode="before")
    @classmethod
    def _from_wire(cls, data: Any) -> Any:
        """Derive the summary fields from the raw verify payload.

        Passes through untouched when the input already uses the model's own
        field names (programmatic construction).

        Args:
            data: The raw wire payload or a field-name keyed dict.

        Returns:
            A dict with the three summary fields resolved.
        """
        if not isinstance(data, dict):
            return data
        if {"overall_status", "agreed", "perspectives_queried"} & data.keys():
            return data
        consensus: dict[str, Any] = (data.get("diagnostics") or {}).get("consensus") or {}
        # ADR 0005: a null, empty, or non-numeric count degrades to 0. A bare
        # int() would raise TypeError on null, which pydantic does not even
        # wrap in a ValidationError.
        try:
            perspectives = int(consensus.get("totalPerspectivesQueried") or 0)
        except (TypeError, ValueError):
            perspectives = 0
        return {
            "overall_status": str(data.get("overallStatus") or data.get("status") or "unknown"),
            "agreed": bool(consensus.get("agreed", False)),
            "perspectives_queried": perspectives,
        }

    @property
    def raw(self) -> dict[str, Any]:
        """The raw API response dict from the verify endpoint."""
        return self._raw if self._raw is not None else {}

    def __str__(self) -> str:
        """Return a short human-readable summary of the verification result."""
        return (
            f"overall_status={self.overall_status} "
            f"agreed={self.agreed} "
            f"perspectives={self.perspectives_queried}"
        )

    def __repr__(self) -> str:
        """Return a developer-friendly representation."""
        return f"DcvVerifyResult({self!s})"


class Domain(CertiNextModel):
    """Represents a single CertiNext domain resource.

    Instances are returned by `DomainAccessor` methods and should not be
    constructed directly. All API response fields are exposed as read-only
    attributes; assigning to ``name`` updates the local object only — call
    the appropriate API method to persist changes to the server.

    Supports ``str()`` for human-readable output and ``repr()`` for a concise
    developer representation, so you can use ``print(domain)`` directly.

    Example::

        sess = certinext.session(client_id="...", client_secret="...")
        domain = sess.domain.get("maine.edu")
        print(domain)
        domain.verify()
    """

    id: str | None = Field(
        default=None,
        alias="domainId",
        description="Unique domain ID assigned by CertiNext.",
    )
    name: str | None = Field(
        default=None,
        alias="domainName",
        description="Fully-qualified domain name (e.g. ``maine.edu``).",
    )
    organization_id: str | None = Field(
        default=None,
        alias="organizationId",
        description="ID of the organization this domain belongs to.",
    )
    organization_name: str | None = Field(
        default=None,
        alias="organizationName",
        description="Display name of the organization this domain belongs to.",
    )
    status: str | None = Field(
        default=None,
        description="Domain status. One of ``ACTIVE``, ``INACTIVE``, ``EXPIRED``.",
    )
    dcv_status: str | None = Field(
        default=None,
        alias="dcvStatus",
        description="DCV status. One of ``VERIFIED``, ``PENDING``, ``REJECTED``.",
    )
    created_at: _LenientDatetime = Field(
        default=None,
        alias="createdAt",
        description="Creation timestamp as a timezone-aware UTC datetime, or ``None``.",
    )
    verified_at: _LenientDatetime = Field(
        default=None,
        alias="verifiedAt",
        description="Timestamp when DCV was last completed, or ``None`` when not yet verified.",
    )
    dcv_expires: _LenientDatetimeUTC = Field(
        default=None,
        alias="validTill",
        description=(
            "DCV token expiry as a timezone-aware UTC datetime, or ``None``; a "
            "value without an offset is read as UTC so comparisons never mix "
            "naive and aware datetimes. "
            "Only present after DCV has been completed; ``None`` for domains "
            "in PENDING or REJECTED state."
        ),
    )
    validated_by: str | None = Field(
        default=None,
        alias="validatedBy",
        description=(
            "Raw wire ``validatedBy`` (e.g. ``SSLCOM``); ``None`` for emSign "
            "(the API omits the key). Prefer :attr:`ca` / :attr:`is_emsign`. "
            "An organization may hold the same name once per CA, so two "
            "Domains can share a :attr:`name`."
        ),
    )

    _client: CertiNextClient | None = PrivateAttr(default=None)

    @classmethod
    def from_payload(cls, client: CertiNextClient | None, data: Any) -> "Domain":
        """Build a Domain from a wire payload and attach the HTTP client.

        Args:
            client: The underlying HTTP client used by the verb methods
                (:meth:`refresh`, :meth:`verify`, ...). ``None`` produces a
                detached object usable for field access only.
            data: Raw API response dict for this domain (non-dict values
                validate as an empty payload).

        Returns:
            The validated Domain instance.
        """
        domain = cls.model_validate(data if isinstance(data, dict) else {})
        domain._client = client
        return domain

    def _require_client(self) -> CertiNextClient:
        """Return the attached HTTP client or raise for detached instances.

        Returns:
            The client set by :meth:`from_payload`.

        Raises:
            RuntimeError: When the Domain was constructed without a client.
        """
        if self._client is None:
            raise RuntimeError(
                "This Domain has no attached API client; "
                "obtain instances from a session accessor"
            )
        return self._client

    # --- dunder methods ---

    def __str__(self) -> str:
        """Return a human-readable multi-line summary of the domain."""
        def row(label: str, value: Any) -> str:
            return f"  {label:<16} {value or ''}"
        lines = [f"Domain: {self.name or '(unknown)'}"]
        lines.append(row("id:", self.id))
        lines.append(row("status:", self.status))
        lines.append(row("dcv_status:", self.dcv_status))
        lines.append(row("validated_by:", self.ca))
        if self.dcv_expires:
            lines.append(row("dcv_expires:", self.dcv_expires))
        lines.append(row("organization:", self.organization_name))
        if self.created_at:
            lines.append(row("created:", self.created_at))
        return "\n".join(lines)

    def __repr__(self) -> str:
        """Return a concise developer representation of the domain."""
        return f"Domain(name={self.name!r}, status={self.status!r})"

    # --- public helpers ---

    @property
    def ca(self) -> str:
        """Return the validating CA, upper-cased (``"EMSIGN"`` when the wire omits it).

        Unknown future CAs are returned as-is, never mapped to a known one.
        """
        return _normalise_ca(self.validated_by)

    @property
    def is_emsign(self) -> bool:
        """Return True for emSign — the only CA using the rotating-token DCV model."""
        return self.ca == EMSIGN

    def _refuse_non_emsign_write(self, operation: str, *, ca: str | None = None) -> None:
        """Raise when a DCV write that only understands emSign targets another CA.

        ``change_dcv_method`` / ``reinitiate_dcv`` were built around emSign's
        token model. On an SSL.com domain they would switch a working
        ``dns-persist`` record to a method whose challenge
        :attr:`DcvInfo.token` cannot carry (GitLab #38). The check is
        fail-closed — it refuses every CA except emSign, including ones this
        library has never seen — so a vendor-added CA cannot silently take
        the token path.

        Args:
            operation: Name of the refused method, for the error message.
            ca: Pre-computed CA (e.g. from a fresh :class:`DcvInfo`);
                defaults to :attr:`ca`.

        Raises:
            ValueError: If the domain is validated by any CA other than emSign.
        """
        effective = ca if ca is not None else self.ca
        if effective != EMSIGN:
            raise ValueError(
                f"{operation}() is not supported for {self.name!r}: it is validated by {effective}, "
                "whose DCV options come from DcvInfo.options/record_name/record_value, not an "
                "emSign rotating token. Publish the selected option's record and call verify()."
            )

    @property
    def needs_dcv(self) -> bool:
        """Return True if this domain is active and not yet DCV-verified."""
        return self.status == "ACTIVE" and self.dcv_status != "VERIFIED"

    def dcv_expires_soon(self, days: int = 30) -> bool:
        """Return True if the DCV token expires within ``days`` days.

        Useful for building proactive renewal workflows — call this before
        :meth:`verify` to avoid letting DCV lapse.  Returns ``False`` when
        :attr:`dcv_expires` is ``None`` (field not present in the API
        response or domain has no active DCV token).

        Args:
            days: Number of days ahead to check. Default is 30.

        Returns:
            ``True`` if the DCV expiry is known and within ``days`` days
            from now (including already-expired tokens).
        """
        exp = self.dcv_expires
        if exp is None:
            return False
        return exp <= datetime.now(timezone.utc) + timedelta(days=days)

    def dcv_covering_parent(
        self,
        all_domains: Iterable["Domain"],
        *,
        check_ns: bool = False,
    ) -> str | None:
        """Return the closest registered ancestor that covers this domain's DCV, or None.

        CertiNext propagates DCV verification down the domain tree: once a
        parent is verified, its subdomains inherit that status automatically.
        Inheritance (and prevetting) is org-scoped, so only ancestors
        registered under the same organization as *self* are considered —
        a same-named domain under a different organization does not cover
        this one.

        Whether a subdomain with its own NS records (a DNS zone boundary)
        still inherits depends on CertiNext's per-domain "Auto-Inheritance"
        toggle (visible in the portal; not exposed via the API as of
        2026-08-03) — NS delegation alone no longer reliably predicts it.
        UMS's uad.maine.edu is NS-delegated yet has inherited DCV from
        maine.edu since at least 2026-07-13 (confirmed via the portal:
        "auto-verified from its parent domain"), with Auto-Inheritance
        enabled. That contradicts the hard NS-boundary rule this method used
        to apply by default — a rule that *was* independently confirmed by
        two other institutions on the InCommon cert-users mailing list
        (2026-06-01) and may still hold for accounts where Auto-Inheritance
        is disabled or unavailable. ``check_ns`` therefore now defaults to
        ``False``; pass ``True`` if your account enforces the hard boundary.
        Requires ``dnspython`` (``pip install certinext[dns]``); falls back
        gracefully when not installed.

        Args:
            all_domains: All registered domains (typically the full account
                list). Used to identify covering ancestors.
            check_ns: When ``True``, query DNS for NS records and treat a
                zone boundary as blocking inheritance regardless of a
                same-org ancestor. Default is ``False``.

        Returns:
            The covering ancestor domain name, or ``None`` if no same-org
            ancestor is registered, or (when ``check_ns`` is ``True``) this
            domain is its own DNS zone.
        """
        if check_ns and _has_ns_records(self.name or ""):
            log.debug(
                "has NS records (DNS zone boundary) - treating as not inherited",
                domain=self.name,
            )
            return None
        same_org_names = {
            d.name for d in all_domains
            if d.name and d.organization_id == self.organization_id
        }
        labels = (self.name or "").split(".")
        for i in range(1, len(labels) - 1):
            parent = ".".join(labels[i:])
            if parent in same_org_names:
                return parent
        return None

    def to_row(self) -> dict[str, str]:
        """Return a flat ``dict[str, str]`` of key fields suitable for tabular display."""
        def _s(val: Any) -> str:
            return str(val) if val is not None else ""
        return {
            "name": _s(self.name),
            "status": _s(self.status),
            "dcv_status": _s(self.dcv_status),
            "dcv_expires": self.dcv_expires.isoformat() if self.dcv_expires else "",
            "organization": _s(self.organization_name),
            "created_at": self.created_at.isoformat() if self.created_at else "",
            "id": _s(self.id),
            "validated_by": self.ca,
        }

    # --- API methods ---

    def refresh(self) -> "Domain":
        """Re-fetch this domain from the API and update all fields in place.

        Returns:
            ``self``, allowing method chaining.
        """
        result = self._require_client().get(f"{_BASE}/{self.id}")
        if isinstance(result, dict):
            self._replace_payload(result)
        return self

    def deactivate(self) -> "Domain":
        """Deactivate this domain and update fields from the API response.

        Returns:
            ``self``, allowing method chaining.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        result = self._require_client().post(f"{_BASE}/{self.id}/deactivate")
        if isinstance(result, dict):
            self._replace_payload(result)
        return self

    def get_dcv(self) -> DcvInfo:
        """Return the current Domain Control Validation configuration from the API.

        A method outside ``VALID_DCV_METHODS`` (e.g. the undocumented
        ``dns-cname`` / ``dns-persist`` the vendor added to the spec enums on
        2026-07-13) is returned as-is with a warning logged, so read paths
        keep working on domains switched to a method this library does not
        yet support writing. Write operations
        (:meth:`change_dcv_method`, :meth:`reinitiate_dcv`) still reject
        such methods.

        Returns:
            :class:`DcvInfo` with normalised ``method``, ``token``, and ``host``.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        result: dict[str, Any] | list[Any] = self._require_client().get(f"{_BASE}/{self.id}/dcv")
        raw: dict[str, Any] = result if isinstance(result, dict) else {}
        info = DcvInfo.from_wire(raw)
        # Non-emSign methods are modelled (DcvInfo.options); only warn for emSign drift.
        if info.method and info.method not in VALID_DCV_METHODS and info.is_emsign:
            log.warning(
                "unrecognized DCV method from API",
                domain=self.name,
                method=info.method,
                supported_methods=sorted(VALID_DCV_METHODS),
            )
        return info

    def verify(self, option_id: str | None = None) -> DcvVerifyResult:
        """Trigger DCV verification for this domain.

        For an SSL.com domain the API waits (about 15 s) for SSL.com's own
        multi-perspective check and returns 422 with ``diagnostics.caStatus``
        / ``caMessage`` when it does not validate.

        Args:
            option_id: SSL.com domains only — check this entry of
                :attr:`DcvInfo.options` instead of the selected option. Omit
                for emSign domains.

        Returns:
            A :class:`DcvVerifyResult` summarising the outcome. Call
            :meth:`refresh` and check :attr:`dcv_status` to confirm the
            final status once the CA has processed the result.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        path = f"{_BASE}/{self.id}/dcv/verify"
        client = self._require_client()
        raw: Any = client.post(path, json={"optionId": option_id}) if option_id else client.post(path)
        return DcvVerifyResult.model_validate(raw if isinstance(raw, dict) else {})

    def change_dcv_method(self, method: DcvMethod) -> dict[str, Any]:
        """Change the DCV method for this domain.

        Args:
            method: The new DCV method. Must be ``"DNS-TXT"`` or ``"HTTP-URL"``.
                    Case-insensitive; normalized to upper case before validation
                    and to lower case before sending to the API.

        Returns:
            Raw API response dict containing the updated DCV configuration.

        Raises:
            ValueError: If ``method`` is not one of the accepted DCV methods,
                or the domain is validated by any CA other than emSign —
                according to either this object or a fresh :meth:`get_dcv`
                read, so a stale or incomplete Domain row cannot let the
                write through.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        method_upper = method.upper()
        if method_upper not in VALID_DCV_METHODS:
            raise ValueError(
                f"Invalid DCV method {method_upper!r}; must be one of {sorted(VALID_DCV_METHODS)}"
            )
        self._refuse_stale_non_emsign_write("change_dcv_method", self.get_dcv())
        return self._patch_dcv_method(method_upper)

    def _refuse_stale_non_emsign_write(self, operation: str, current: DcvInfo) -> None:
        """Refuse an emSign-only write if this row *or* a fresh DCV read names another CA.

        Args:
            operation: Name of the refused method, for the error message.
            current: A DcvInfo fetched just before the write.

        Raises:
            ValueError: If either signal identifies a CA other than emSign.
        """
        self._refuse_non_emsign_write(operation, ca=self.ca if not self.is_emsign else current.ca)

    def _patch_dcv_method(self, method_upper: str) -> dict[str, Any]:
        """Send the DCV method PATCH. Callers must have run the emSign guard first.

        Args:
            method_upper: An upper-cased member of :data:`VALID_DCV_METHODS`.

        Returns:
            Raw API response dict.

        Raises:
            CertiNextAPIError: On a non-2xx API response.
        """
        return self._require_client().patch(
            f"{_BASE}/{self.id}/dcv/method", json={"dcvMethod": method_upper.lower()}
        )

    def reinitiate_dcv(self) -> DcvInfo:
        """Reset the DCV challenge and return a fresh set of credentials.

        Calls :meth:`change_dcv_method` with the domain's current method to
        force the API to issue a new challenge token, even when the method is
        unchanged.  Use this when:

        - The domain is ``VERIFIED`` but the challenge token has lapsed —
          check :attr:`DcvInfo.token_expiry` from :meth:`get_dcv`, or look for
          an empty :attr:`DcvInfo.token` in that state.
        - You want to proactively revalidate a domain approaching DCV expiry
          (``validTill``) before it becomes ``EXPIRED``.

        The API issues a fresh ``tokenExpiry`` and new token value.  The
        previously published TXT or HTTP challenge artifact becomes **invalid**
        after this call — the old token will not satisfy a subsequent
        :meth:`verify` call.  Publish the returned token and call
        :meth:`verify` to complete revalidation.

        Returns:
            Fresh :class:`DcvInfo` with a new ``token`` and ``host`` for the
            same DCV method.

        Raises:
            ValueError: If the domain is validated by any CA other than
                emSign, or the current DCV method cannot be determined or is
                not one of the accepted values (``"DNS-TXT"``, ``"HTTP-URL"``).
            CertiNextAPIError: On a non-2xx API response.
        """
        current = self.get_dcv()
        # Either signal suffices: a stale Domain row or a fresh DCV payload.
        self._refuse_stale_non_emsign_write("reinitiate_dcv", current)
        if not current.method or current.method not in VALID_DCV_METHODS:
            raise ValueError(
                f"Cannot reinitiate DCV for {self.name!r}: "
                f"current method {current.method!r} is not in "
                f"{sorted(VALID_DCV_METHODS)}"
            )
        self._patch_dcv_method(current.method)
        return self.get_dcv()

    def last_dcv_attempt(self) -> dict[str, Any]:
        """Return details of the most recent DCV attempt for this domain.

        .. deprecated:: 1.5.0
            Use :meth:`latest_dcv_attempt`, which returns a typed
            :class:`~certinext.models.dcv_attempts.DcvAttempt` and works for
            emSign domains. Removal is planned for 2.0.

        This reads ``/dcv/attempts/last``, which in production returns 404
        "No DCV attempts found" for most emSign domains even when their
        history is not empty (45 of 47 sampled, 2026-11-19).

        Returns:
            Raw API response dict. Contains attempt metadata such as timestamp
            and result; exact keys depend on the API version.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        warnings.warn(
            "Domain.last_dcv_attempt() is deprecated; use latest_dcv_attempt()",
            DeprecationWarning,
            stacklevel=2,
        )
        result = self._require_client().get(f"{_BASE}/{self.id}/dcv/attempts/last")
        return result if isinstance(result, dict) else {}

    def dcv_attempt_history(self) -> dict[str, Any] | list[Any]:
        """Return the first page of DCV attempt history for this domain.

        .. deprecated:: 1.5.0
            Use :meth:`dcv_attempts`, which follows every page and returns
            typed :class:`~certinext.models.dcv_attempts.DcvAttemptSummary`
            rows. Removal is planned for 2.0.

        Despite its name this returns only the server's default first page
        (20 rows).

        Returns:
            Raw API response. May be a list of attempt dicts or a wrapper dict
            depending on the API version; iterate defensively.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        warnings.warn(
            "Domain.dcv_attempt_history() is deprecated; use dcv_attempts()",
            DeprecationWarning,
            stacklevel=2,
        )
        return self._require_client().get(f"{_BASE}/{self.id}/dcv/attempts")

    def dcv_attempts(self, *, page_size: int = _DCV_ATTEMPTS_MAX_LIMIT) -> list[DcvAttemptSummary]:
        """Return this domain's full DCV attempt history, newest first.

        Follows ``offset``/``limit`` paging to the end. Behaviour confirmed
        in production on 2026-11-19: ``offset`` is a **row** offset (not a
        page index, despite the wrapper's ``page`` field); ``limit`` is
        capped at 50 server-side without an error; and an offset past the
        end returns an empty page rather than repeating the last one.

        Paging stops on an empty page, or on a short page once
        ``totalElements`` (when sent) is reached. A full page is never taken
        as the end, even if ``totalElements`` says so, so an under-reported
        total cannot silently truncate the history.

        An SSL.com-validated domain has exactly one row, whose
        :attr:`~DcvAttemptSummary.attempt_id` is
        :data:`~certinext.models.dcv_attempts.SSLCOM_LATEST`.

        Args:
            page_size: Rows per request, 1–50 (default 50, the server's
                maximum).

        Returns:
            Every :class:`~certinext.models.dcv_attempts.DcvAttemptSummary`
            in the history.

        Raises:
            ValueError: If ``page_size`` is outside 1–50.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        if not 1 <= page_size <= _DCV_ATTEMPTS_MAX_LIMIT:
            raise ValueError(f"page_size must be between 1 and {_DCV_ATTEMPTS_MAX_LIMIT}, got {page_size}")
        client = self._require_client()
        rows: list[DcvAttemptSummary] = []
        offset = 0
        previous: list[Any] | None = None
        while True:
            result = client.get(
                f"{_BASE}/{self.id}/dcv/attempts", params={"offset": offset, "limit": page_size}
            )
            if isinstance(result, list):
                raw, total = result, None
            elif isinstance(result, dict):
                content = result.get("content")
                raw = content if isinstance(content, list) else []
                total_val = result.get("totalElements")
                total = total_val if isinstance(total_val, int) else None
            else:
                raw, total = [], None
            # A page identical to the last one means the server ignored
            # ``offset``: stop without adding the repeat. Without this, a
            # bare-list response (no ``totalElements``) of full pages would
            # loop forever.
            if raw and raw == previous:
                return rows
            previous = raw
            rows.extend(DcvAttemptSummary.model_validate(r) for r in raw if isinstance(r, dict))
            offset += len(raw)
            # A full page always asks for the next one, so an under-reported
            # ``totalElements`` cannot truncate the history; that costs an
            # extra (empty) request only when the history is an exact
            # multiple of ``page_size``. A short page ends the walk unless
            # the total says rows are still missing (a server capping
            # ``limit`` below ``page_size``); the empty page then ends it.
            short = len(raw) < page_size
            if not raw or (short and (total is None or offset >= total)):
                return rows

    def get_dcv_attempt(self, attempt_id: str) -> DcvAttempt:
        """Return the full details of one DCV attempt.

        Args:
            attempt_id: An id from :meth:`dcv_attempts`: a numeric string
                (emSign) or ``"sslcom-latest"`` (SSL.com).

        Returns:
            The :class:`~certinext.models.dcv_attempts.DcvAttempt`. The wire
            carries ``attemptId`` only for SSL.com attempts, so for emSign
            ones :attr:`~DcvAttempt.attempt_id` is filled in from
            ``attempt_id``; :meth:`~CertiNextModel.as_dict` still returns
            the payload exactly as received.

        Raises:
            ValueError: If ``attempt_id`` is not a single path segment.
            CertiNextAPIError: On a non-2xx API response (502 when SSL.com
                cannot be reached). Provides ``.status_code`` and ``.body``.
        """
        result = self._require_client().get(f"{_BASE}/{self.id}/dcv/attempts/{path_segment(attempt_id)}")
        attempt = DcvAttempt.model_validate(result if isinstance(result, dict) else {})
        if attempt.attempt_id is None:
            attempt.attempt_id = str(attempt_id)
        return attempt

    def latest_dcv_attempt(self) -> DcvAttempt | None:
        """Return the full details of this domain's most recent DCV attempt.

        Reads the newest history row, then fetches it by id. It does not use
        ``/dcv/attempts/last``, which in production returns 404 for most
        emSign domains even when they have history (2026-11-19).

        Returns:
            The newest :class:`~certinext.models.dcv_attempts.DcvAttempt`,
            or ``None`` when the domain has no attempts.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        result = self._require_client().get(f"{_BASE}/{self.id}/dcv/attempts", params={"offset": 0, "limit": 1})
        raw = result.get("content") if isinstance(result, dict) else result
        rows = [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []
        newest = DcvAttemptSummary.model_validate(rows[0]) if rows else None
        if newest is None or not newest.attempt_id:
            return None
        return self.get_dcv_attempt(newest.attempt_id)
