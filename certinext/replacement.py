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

"""Find currently valid certificates that need replacing after a CA distrust.

When a root or intermediate CA loses browser trust, every certificate still
chaining to it has to be reissued. This module inventories the account's
valid certificates from the orders report and classifies each one against
:class:`ReplacementCriteria`, which names four independent signals:

- **ca** — the CA that issued the certificate, from joining the order's
  product code against the catalog
  (:meth:`~certinext.catalog.CatalogAccessor.ca_by_product_code`). Costs one
  catalog read per run. Never inferred from the issuer name, since emSign
  issues from InCommon-branded intermediates.
- **issuer** — the issuing intermediate's common name. Free: every orders
  report row carries it (``issuerCA``).
- **key** — the leaf's public-key algorithm (``EC``, ``RSA``, ...). The API
  exposes no key-type field, so this needs the certificate downloaded and
  parsed (``inspect=True``).
- **chain** — a CA common name anywhere in the chain the API serves. Also
  needs ``inspect=True``. This is the most direct "does it chain to the
  distrusted root?" test, and keeps working if the CA re-roots an
  intermediate.

A certificate needs replacing when every evaluated signal matches. When the
evaluated signals disagree the verdict is :attr:`Verdict.CONFLICT` rather than
a silent pick, listed and counted separately for review. That disagreement
is what a CA re-rooting its issuance looks like, and also what an EC key
issued under an RSA-rooted intermediate looks like (key type matches, chain
is trusted) — such certificates exist, so key type alone is not trusted.

The defaults describe eMudhra's exit from issuance (ADR 0021): every valid
emSign certificate needs replacing (``cas=["EMSIGN"]``), and the issuer, key
and chain signals are off. The October 2026 eMudhra ECC G3 distrust (Mozilla
bug 2083449) is still reachable through the ``ECC_G3_*`` constants, the
``[replacement]`` table of ``config.toml``, or per-call overrides.

A row that needs replacing is **replaced** when a newer valid certificate
covering all its names itself classifies :attr:`Verdict.OK`
(:attr:`ReportRow.replaced_by`), and **outstanding** when nothing newer
covers it (:attr:`ReportRow.outstanding`).

Example::

    from certinext.replacement import ReplacementCriteria, build_report

    report = build_report(sess, ReplacementCriteria(), inspect=True)
    for row in report.select(outstanding=True):
        print(row.facts.common_name, row.facts.ca)
"""

import dataclasses
import datetime as dt
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable, Literal, get_args

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from certinext._chain import split_pem_certificates
from certinext._inspection_cache import InspectionCache
from certinext._serial import serial_matches_leaf
from certinext.exceptions import CertiNextAPIError, CertiNextRateLimitError
from certinext.models.domains import EMSIGN, UNKNOWN_CA
from certinext.retry import RetryPolicy

from ._log import get_logger

if TYPE_CHECKING:  # pragma: no cover - typing only
    from cryptography.x509 import Certificate, Name

    from certinext.models.orders import OrderRecord
    from certinext.models.ssl_certificates import CertificateDownload
    from certinext.session import CertiNextSession

log = get_logger(__name__)

Signal = Literal["ca", "issuer", "key", "chain"]
"""Names of the replacement signals, in evaluation order (cheapest first)."""

SIGNALS: tuple[Signal, ...] = ("ca", "issuer", "key", "chain")

KeyType = Literal["EC", "RSA", "Ed25519", "Ed448", "DSA"]
"""Public-key algorithm families the ``key`` signal can match."""

_KEY_TYPES_BY_FOLDED: dict[str, KeyType] = {k.casefold(): k for k in get_args(KeyType)}

#: Default ``ca`` signal: every emSign certificate needs replacing (ADR 0021).
DEFAULT_CAS: tuple[str, ...] = (EMSIGN,)

#: Criteria for the October 2026 eMudhra ECC G3 distrust (Mozilla bug
#: 2083449). Not defaults: set them in ``[replacement]`` or per run.
ECC_G3_ISSUERS: tuple[str, ...] = ("InCommon Intermediate CA - OVG3C",)
ECC_G3_KEY_TYPES: tuple[KeyType, ...] = ("EC",)
ECC_G3_CHAIN_CAS: tuple[str, ...] = ("emSign ECC Root CA - G3",)

#: Deprecated alias of :data:`ECC_G3_ISSUERS`. **No longer a default**
#: (ADR 0021): the issuer signal now defaults to off. Removed in 2.0.
DEFAULT_ISSUERS: tuple[str, ...] = ECC_G3_ISSUERS
#: Deprecated alias of :data:`ECC_G3_KEY_TYPES`; no longer a default. Removed in 2.0.
DEFAULT_KEY_TYPES: tuple[KeyType, ...] = ECC_G3_KEY_TYPES
#: Deprecated alias of :data:`ECC_G3_CHAIN_CAS`; no longer a default. Removed in 2.0.
DEFAULT_CHAIN_CAS: tuple[str, ...] = ECC_G3_CHAIN_CAS


# Friendly names for the curves CertiNext issues on; anything else shows the
# curve's own name.
_CURVE_LABELS = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def _utcnow() -> dt.datetime:
    """Return the current time as a timezone-aware UTC datetime.

    A module-level seam so tests can pin "now".

    Returns:
        ``datetime.now(timezone.utc)``.
    """
    return dt.datetime.now(dt.timezone.utc)


class ReplacementCriteria(BaseModel):
    """Which certificates count as needing replacement.

    Each list feeds one signal; an empty list, or naming the signal in
    :attr:`disabled`, turns that signal off. Matching is case-insensitive and
    exact on common names.

    Out of the box only the ``ca`` signal is on (``cas=["EMSIGN"]``): every
    valid emSign certificate needs replacing. The issuer, key and chain lists
    default to empty; the ``ECC_G3_*`` constants hold the October 2026 G3
    distrust values for anyone who still wants them.

    Built from (lowest precedence first) the module defaults, the
    ``[replacement]`` table of ``config.toml`` (:meth:`from_config`), and
    per-run overrides (:meth:`with_overrides`). A higher layer *replaces* a
    signal's list rather than merging into it, so ``--issuer X`` means
    exactly ``X``.

    Example::

        g3 = ReplacementCriteria().with_overrides(
            issuers=list(ECC_G3_ISSUERS), key_types=list(ECC_G3_KEY_TYPES),
            chain_cas=list(ECC_G3_CHAIN_CAS), disable=["ca"],
        )
    """

    model_config = ConfigDict(extra="forbid")

    cas: list[str] = Field(
        default_factory=lambda: list(DEFAULT_CAS),
        description="Issuing CAs (``EMSIGN``, ``SSLCOM``) whose certificates need replacing.",
    )
    issuers: list[str] = Field(
        default_factory=list,
        description="Issuing-intermediate common names that need replacing.",
    )
    key_types: list[KeyType] = Field(
        default_factory=list,
        description="Leaf public-key algorithms that need replacing.",
    )
    chain_cas: list[str] = Field(
        default_factory=list,
        description="CA common names that must not appear in the served chain.",
    )
    disabled: list[Signal] = Field(
        default_factory=list,
        description="Signals switched off regardless of their lists.",
    )

    @field_validator("cas", mode="before")
    @classmethod
    def _canonical_cas(cls, value: Any) -> Any:
        """Accept CA names in any case and with stray whitespace (``emsign`` -> ``EMSIGN``).

        The catalog reports CAs upper-cased (:data:`~certinext.models.domains.EMSIGN`,
        :data:`~certinext.models.domains.SSLCOM`), so the list is stored that way.

        Args:
            value: The raw ``cas`` value.

        Returns:
            The list with string entries stripped and upper-cased; anything
            else passes through for the ``list[str]`` check to reject.
        """
        if not isinstance(value, list):
            return value
        return [item.strip().upper() if isinstance(item, str) else item for item in value]

    @field_validator("key_types", mode="before")
    @classmethod
    def _canonical_key_types(cls, value: Any) -> Any:
        """Accept key-type names in any case (``ec`` -> ``EC``).

        Args:
            value: The raw ``key_types`` value.

        Returns:
            The list with recognized names in canonical case; unrecognized
            entries pass through for the ``Literal`` check to reject.
        """
        if not isinstance(value, list):
            return value
        return [
            _KEY_TYPES_BY_FOLDED.get(item.casefold(), item) if isinstance(item, str) else item
            for item in value
        ]

    @classmethod
    def from_config(cls, doc: dict[str, Any]) -> "ReplacementCriteria":
        """Build criteria from a parsed ``config.toml`` document.

        Keys absent from the ``[replacement]`` table keep their defaults.

        Args:
            doc: The parsed TOML document (see
                :func:`certinext._config.load_config`).

        Returns:
            The configured criteria, or the defaults when the table is absent.

        Raises:
            ValueError: If ``replacement`` is not a table.
            pydantic.ValidationError: If a key is unknown or a value invalid.
        """
        section = doc.get("replacement")
        if section is None:
            return cls()
        if not isinstance(section, dict):
            raise ValueError("[replacement] must be a table")
        return cls.model_validate(section)

    def with_overrides(
        self,
        *,
        cas: list[str] | None = None,
        issuers: list[str] | None = None,
        key_types: list[str] | None = None,
        chain_cas: list[str] | None = None,
        disable: list[str] | None = None,
    ) -> "ReplacementCriteria":
        """Return a copy with per-run overrides applied.

        Args:
            cas: Replaces :attr:`cas` when not ``None``.
            issuers: Replaces :attr:`issuers` when not ``None``.
            key_types: Replaces :attr:`key_types` when not ``None``.
            chain_cas: Replaces :attr:`chain_cas` when not ``None``.
            disable: Signals to add to :attr:`disabled`.

        Returns:
            A new, validated :class:`ReplacementCriteria`.

        Raises:
            pydantic.ValidationError: If an override value is invalid.
        """
        data = self.model_dump()
        if cas is not None:
            data["cas"] = cas
        if issuers is not None:
            data["issuers"] = issuers
        if key_types is not None:
            data["key_types"] = key_types
        if chain_cas is not None:
            data["chain_cas"] = chain_cas
        if disable:
            data["disabled"] = sorted(set(data["disabled"]) | set(disable), key=SIGNALS.index)
        return type(self).model_validate(data)

    def active_signals(self) -> list[Signal]:
        """Return the signals that will be evaluated, in evaluation order.

        Returns:
            Signals that are not disabled and have a non-empty list.
        """
        lists: dict[Signal, list[Any]] = {
            "ca": self.cas, "issuer": self.issuers, "key": list(self.key_types), "chain": self.chain_cas,
        }
        return [s for s in SIGNALS if s not in self.disabled and lists[s]]


class Verdict(str, Enum):
    """Outcome of classifying one certificate against the criteria."""

    REPLACE = "replace"
    """Every evaluated signal matched."""
    CONFLICT = "conflict"
    """Some evaluated signals matched and others did not."""
    OK = "ok"
    """No evaluated signal matched."""
    UNKNOWN = "unknown"
    """No signal could be evaluated (e.g. no issuer recorded, not inspected)."""

    @property
    def needs_replacing(self) -> bool:
        """Whether this verdict counts toward "needs replacing".

        Only :attr:`REPLACE` does. A conflict is counted separately ("to
        review") rather than folded in: in practice certificates exist whose
        key type matches but whose chain is trusted (an EC key issued under
        an RSA-rooted intermediate), and counting those would overstate the
        work. Conflicts are still listed by default, never hidden.
        """
        return self is Verdict.REPLACE


@dataclass
class Inspection:
    """What parsing a downloaded certificate and its chain revealed.

    Attributes:
        key_type: Public-key family, one of :data:`KeyType`, or the key
            class name for anything unrecognized.
        key_size: Key size in bits, or ``None`` for fixed-size keys (Ed25519).
        key_label: Human label, e.g. ``EC P-384`` or ``RSA 2048``.
        sans: DNS subject alternative names on the leaf.
        leaf_issuer: Common name of the leaf's issuer.
        chain_cas: Common names of every certificate in the served chain.
        leaf_serial: The leaf's serial number, or ``None`` when not parsed.
    """

    key_type: str
    key_size: int | None
    key_label: str
    sans: list[str]
    leaf_issuer: str | None
    chain_cas: list[str]
    leaf_serial: int | None = None


@dataclass
class CertificateFacts:
    """Everything known about one valid certificate.

    Report fields are always present; inspection fields are filled only when
    the certificate was downloaded and parsed.

    Attributes:
        order_number: CertiNext order number.
        common_name: Primary domain from the orders report.
        issuer: Issuing intermediate CN from the orders report (``issuerCA``).
        valid_to: Certificate expiry (UTC).
        order_date: Order creation time (UTC), if reported.
        originator: Channel that placed the order (``ACME``, ``CERTInext``,
            ``CERTInext API``).
        group_number: Account sub-group number.
        group_name: Account sub-group name, when it could be resolved.
        product_code: CertiNext product code.
        ca: Issuing CA from the catalog's product-code map (``EMSIGN``,
            ``SSLCOM``, or :data:`~certinext.models.domains.UNKNOWN_CA` for an
            ambiguous or uncategorised code); ``None`` when the code is absent
            from the catalog or the catalog was not read.
        serial_number: Certificate serial number.
        inspection: Parsed certificate details, or ``None`` if not inspected.
        ordered_by_name: Who placed the order (order detail), if inspected.
        ordered_by_email: Their email address, if inspected.
        error: Why inspection failed, if it did.
        from_cache: Whether the inspection fields came from an
            :class:`InspectionCache` entry rather than a live download.
    """

    order_number: str
    common_name: str | None
    issuer: str | None
    valid_to: dt.datetime
    order_date: dt.datetime | None = None
    originator: str | None = None
    group_number: str | None = None
    group_name: str | None = None
    product_code: str | None = None
    ca: str | None = None
    serial_number: str | None = None
    inspection: Inspection | None = None
    ordered_by_name: str | None = None
    ordered_by_email: str | None = None
    error: str | None = None
    from_cache: bool = False

    @property
    def sans_known(self) -> bool:
        """Whether the leaf's SANs are known (it was inspected and has some)."""
        return bool(self.inspection and self.inspection.sans)

    def names(self) -> frozenset[str]:
        """Return the lower-cased name set used to detect superseded copies.

        Returns:
            The leaf's SANs when :attr:`sans_known`, else the common name alone
            (empty if there is none). The fallback understates the names on
            any certificate with extra SANs.
        """
        if self.sans_known and self.inspection:
            return frozenset(n.lower() for n in self.inspection.sans)
        return frozenset({self.common_name.lower()}) if self.common_name else frozenset()


@dataclass
class Classification:
    """A verdict plus the signal detail that produced it.

    Attributes:
        verdict: The overall :class:`Verdict`.
        matched: Evaluated signals that matched.
        evaluated: Every signal that could be evaluated.
        unevaluated: Active signals that could not be evaluated (typically
            ``key``/``chain`` without inspection).
    """

    verdict: Verdict
    matched: list[Signal]
    evaluated: list[Signal]
    unevaluated: list[Signal]


@dataclass
class ReportRow:
    """One certificate's facts, classification, and superseded/replaced state.

    ``superseded`` is CA-blind (any newer covering certificate) and drives
    ``latest_only`` de-duplication. ``replaced_by`` is narrower: the newer
    covering certificate must itself classify :attr:`Verdict.OK`, so under
    the default criteria it means "a newer non-emSign certificate". Both are
    set by :func:`mark_superseded`.

    Attributes:
        facts: The certificate's :class:`CertificateFacts`.
        classification: How it scored against the criteria.
        superseded: Whether a newer valid certificate covers all its SANs.
        possibly_superseded: A newer valid certificate shares its common
            name, but this row's or that certificate's SANs are unknown (not
            inspected, or inspection failed), so coverage cannot be
            confirmed. Never hidden by ``latest_only``.
        replaced_by: Order number of the newest valid certificate that
            covers all this row's SANs and classifies :attr:`Verdict.OK`.
            Only set on rows whose own verdict is not OK.
        replaced_by_ca: That certificate's CA (:attr:`CertificateFacts.ca`).
        possibly_replaced_by: As ``replaced_by``, but matched on the common
            name alone because this row's or that certificate's SANs are
            unknown. Informational:
            the row stays :attr:`outstanding`.
        renewed: Superseded by a newer covering certificate that itself
            needs replacing, which carries the work forward. Narrower than
            ``superseded``: a newer certificate whose verdict is unknown,
            conflicting, or OK without an evaluated CA carries nothing.
        renewed_by: Order number of the newest such renewing certificate,
            set exactly when ``renewed`` is. In a report filtered by
            originator, group or issue date it may name a certificate that
            is not listed: the work moved out of the filter's scope.
    """

    facts: CertificateFacts
    classification: Classification
    superseded: bool = False
    possibly_superseded: bool = False
    replaced_by: str | None = None
    replaced_by_ca: str | None = None
    possibly_replaced_by: str | None = None
    renewed: bool = False
    renewed_by: str | None = None

    @property
    def verdict(self) -> Verdict:
        """Shortcut for ``classification.verdict``."""
        return self.classification.verdict

    @property
    def outstanding(self) -> bool:
        """Whether this row is replacement work still to do.

        True when it needs replacing and nothing newer is *confirmed* to
        account for it: no ``replaced_by`` and not ``renewed`` (a newer
        sibling that still needs replacing carries the work, so it is not
        counted twice). Being ``superseded`` alone is not enough, since the
        newer certificate may be neither a replacement nor counted itself.
        A common-name match alone never clears a row:
        ``possibly_replaced_by`` and ``possibly_superseded`` leave it
        outstanding, since the newer certificate may lack some of its SANs.
        The count may therefore overstate the work without inspection, but
        never understates it.
        """
        return self.verdict.needs_replacing and not (self.replaced_by or self.renewed)

    def days_left(self, now: dt.datetime) -> int:
        """Return whole days until expiry.

        Args:
            now: The reference time (UTC-aware).

        Returns:
            ``(valid_to - now).days``.
        """
        return (self.facts.valid_to - now).days

    def to_dict(self, now: dt.datetime) -> dict[str, Any]:
        """Return a JSON-ready dict of every field.

        Args:
            now: Reference time for ``days_left``.

        Returns:
            A flat dict; lists stay lists, datetimes become ISO strings.
        """
        f, i = self.facts, self.facts.inspection
        return {
            "verdict": self.verdict.value,
            "needs_replacing": self.verdict.needs_replacing,
            "matched_signals": list(self.classification.matched),
            "unevaluated_signals": list(self.classification.unevaluated),
            "common_name": f.common_name,
            "sans": list(i.sans) if i else None,
            "key_type": i.key_type if i else None,
            "key_size": i.key_size if i else None,
            "issuer": f.issuer,
            "leaf_issuer": i.leaf_issuer if i else None,
            "chain_cas": list(i.chain_cas) if i else None,
            "valid_to": f.valid_to.isoformat(),
            "days_left": self.days_left(now),
            "order_number": f.order_number,
            "order_date": f.order_date.isoformat() if f.order_date else None,
            "originator": f.originator,
            "group_number": f.group_number,
            "group_name": f.group_name,
            "product_code": f.product_code,
            "ca": f.ca,
            "serial_number": f.serial_number,
            "superseded": self.superseded,
            "possibly_superseded": self.possibly_superseded,
            "replaced_by": self.replaced_by,
            "replaced_by_ca": self.replaced_by_ca,
            "possibly_replaced_by": self.possibly_replaced_by,
            "renewed": self.renewed,
            "renewed_by": self.renewed_by,
            "outstanding": self.outstanding,
            "ordered_by_name": f.ordered_by_name,
            "ordered_by_email": f.ordered_by_email,
            "error": f.error,
        }


@dataclass
class IncompleteRecord:
    """An issued order the report could not classify.

    Listed rather than dropped: a missing expiry or order number says nothing
    about whether the certificate is still valid or chains to a distrusted CA.

    Attributes:
        order_number: CertiNext order number, if reported.
        common_name: Primary domain from the orders report.
        serial_number: Certificate serial number, if reported.
        reason: Which required field was missing.
    """

    order_number: str | None
    common_name: str | None
    serial_number: str | None
    reason: str


@dataclass
class CacheStats:
    """How a run used the :class:`InspectionCache`.

    Attributes:
        directory: The cache directory.
        refreshed: Whether existing entries were ignored and rewritten.
        max_age: The oldest entry that was trusted.
        hits: Certificates inspected from the cache.
        misses: Certificates downloaded live (absent, expired, refreshing,
            unparseable entry, or no serial number to key on).
        writes: Entries written.
        coverers: How many of the ``hits + misses`` inspections were
            out-of-scope possible replacements rather than listed rows, so
            ``hits + misses`` can exceed the number of listed certificates.
    """

    directory: str
    refreshed: bool
    max_age: dt.timedelta
    hits: int
    misses: int
    writes: int
    coverers: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready dict.

        Returns:
            The fields plus ``enabled: True``, with ``max_age`` as
            ``max_age_days``.
        """
        return {
            "enabled": True, "dir": self.directory, "refreshed": self.refreshed,
            "max_age_days": self.max_age / dt.timedelta(days=1),
            "hits": self.hits, "misses": self.misses, "writes": self.writes,
            "coverers": self.coverers,
        }


GroupBy = Literal["originator", "group", "issuer", "ca"]
"""Dimensions :meth:`ReplacementReport.breakdown` can group by."""


@dataclass
class ReplacementReport:
    """The classified inventory, with selection and summary helpers.

    Attributes:
        criteria: The criteria the rows were classified with.
        rows: Every valid certificate, soonest expiry first.
        inspected: Whether certificates were downloaded and parsed.
        started_at: When the run started. Also the reference "now" for
            validity and days left, since the orders report is read then.
        incomplete: Issued orders that could not be classified because the
            orders report omitted their order number or expiry. Non-empty
            means the inventory is not complete.
        ended_at: When every certificate had been classified (``None`` for
            a report built by hand).
        cache: How the inspection cache was used, or ``None`` if it was not.
    """

    criteria: ReplacementCriteria
    rows: list[ReportRow]
    inspected: bool
    started_at: dt.datetime
    incomplete: list[IncompleteRecord] = field(default_factory=list)
    ended_at: dt.datetime | None = None
    cache: CacheStats | None = None

    def population(
        self,
        *,
        latest_only: bool = False,
        expiring_within: int | None = None,
        outstanding: bool = False,
    ) -> list[ReportRow]:
        """Return the rows a summary should count.

        Args:
            latest_only: Drop superseded rows.
            expiring_within: Keep only rows expiring within this many days.
            outstanding: Keep only :attr:`ReportRow.outstanding` rows (the
                work still to do). A summary over this population always
                reads "0 replaced", so callers wanting migration progress
                should leave it off and filter only the rows they list
                (as the CLI does). Already de-duplicated: a row renewed by a
                newer one that still needs replacing is not outstanding. A
                row superseded only by a certificate that carries nothing
                (unknown verdict, unmapped CA) is kept unless ``latest_only``
                is also set.

        Returns:
            Matching rows, soonest expiry first.
        """
        rows = self.rows
        if latest_only:
            rows = [r for r in rows if not r.superseded]
        if outstanding:
            rows = [r for r in rows if r.outstanding]
        if expiring_within is not None:
            rows = [r for r in rows if r.days_left(self.started_at) < expiring_within]
        return rows

    def select(
        self,
        *,
        include_ok: bool = False,
        latest_only: bool = False,
        expiring_within: int | None = None,
        outstanding: bool = False,
    ) -> list[ReportRow]:
        """Return the rows to display.

        Args:
            include_ok: Also return rows that do not need replacing (to
                measure migration progress). Has no effect with
                ``outstanding``, which keeps only rows needing replacement.
            latest_only: Drop superseded rows.
            expiring_within: Keep only rows expiring within this many days.
            outstanding: Keep only outstanding rows (see :meth:`population`).

        Returns:
            Matching rows, soonest expiry first.
        """
        rows = self.population(
            latest_only=latest_only, expiring_within=expiring_within, outstanding=outstanding
        )
        if include_ok:
            return rows
        return [r for r in rows if r.verdict is not Verdict.OK]

    @staticmethod
    def summarize(rows: list[ReportRow]) -> dict[str, int]:
        """Count verdicts, migration progress, superseded copies, and errors.

        Args:
            rows: The population to count (usually :meth:`population`).

        Returns:
            Counts keyed ``valid``, ``needs_replacing``, one key per
            :class:`Verdict` value, ``outstanding`` (needs replacing and
            nothing newer is confirmed to account for it), ``replaced``
            (needs replacing and has ``replaced_by``), ``possibly_replaced``
            (outstanding rows with only a CN match to a passing certificate;
            a subset of ``outstanding``), ``superseded``,
            ``possibly_superseded``, and ``errors``. Rows needing replacement
            split exactly into ``outstanding``, ``replaced``, and
            :attr:`ReportRow.renewed` rows without a replacement.
        """
        verdicts = Counter(r.verdict for r in rows)
        summary = {
            "valid": len(rows),
            "needs_replacing": sum(n for v, n in verdicts.items() if v.needs_replacing),
        }
        summary.update({v.value: verdicts.get(v, 0) for v in Verdict})
        needing = [r for r in rows if r.verdict.needs_replacing]
        summary["outstanding"] = sum(1 for r in needing if r.outstanding)
        summary["replaced"] = sum(1 for r in needing if r.replaced_by)
        summary["possibly_replaced"] = sum(1 for r in needing if r.possibly_replaced_by and not r.replaced_by)
        summary["superseded"] = sum(1 for r in rows if r.superseded)
        summary["possibly_superseded"] = sum(1 for r in rows if r.possibly_superseded)
        summary["errors"] = sum(1 for r in rows if r.facts.error)
        return summary

    @staticmethod
    def breakdown(rows: list[ReportRow], by: GroupBy) -> list[dict[str, Any]]:
        """Count verdicts per originator, group, issuer, or CA.

        Useful for spotting which groups hold automated (ACME) issuance
        without hardcoding any account's group numbers, and for watching the
        migration per CA.

        Args:
            rows: The population to count.
            by: The dimension to group on.

        Returns:
            One dict per distinct value, largest first, with the key, the
            ``valid``/``needs_replacing`` counts, per-verdict counts, and the
            ``outstanding``/``replaced`` counts.
        """
        def key(row: ReportRow) -> str:
            f = row.facts
            if by == "originator":
                return f.originator or ""
            if by == "group":
                return f.group_name or f.group_number or ""
            if by == "ca":
                return f.ca or ""
            return f.issuer or ""

        buckets: dict[str, list[ReportRow]] = defaultdict(list)
        for row in rows:
            buckets[key(row)].append(row)
        out: list[dict[str, Any]] = [
            {by: k, **ReplacementReport.summarize(v)} for k, v in buckets.items()
        ]
        out.sort(key=lambda d: (-d["valid"], d[by]))
        for item in out:
            del item["possibly_replaced"], item["superseded"], item["possibly_superseded"], item["errors"]
        return out


def _common_name(name: "Name") -> str | None:
    """Return the first common name in an X.509 name, if any.

    Args:
        name: A :class:`cryptography.x509.Name`.

    Returns:
        The CN string, or ``None``.
    """
    from cryptography.x509.oid import NameOID

    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def _load_pem(pem: str) -> "Certificate":
    """Parse one PEM certificate block.

    Args:
        pem: A single PEM certificate.

    Returns:
        The parsed certificate.

    Raises:
        ValueError: If the block cannot be parsed.
    """
    from cryptography import x509

    return x509.load_pem_x509_certificate(pem.encode("ascii"))


def describe_key(cert: "Certificate") -> tuple[str, int | None, str]:
    """Classify a certificate's public key.

    Args:
        cert: The parsed certificate.

    Returns:
        ``(key_type, key_size, key_label)``, e.g. ``("EC", 384, "EC P-384")``.
    """
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    key = cert.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        curve = key.curve
        return "EC", curve.key_size, f"EC {_CURVE_LABELS.get(curve.name, curve.name)}"
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, f"RSA {key.key_size}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", None, "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", None, "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, f"DSA {key.key_size}"
    name = type(key).__name__
    return name, None, name


def inspect_download(download: "CertificateDownload") -> Inspection:
    """Parse a downloaded certificate and its chain.

    Args:
        download: The JSON download for an issued order.

    Returns:
        The leaf's key, SANs, and issuer, plus every chain CA's common name.

    Raises:
        ImportError: If the ``cryptography`` package is not installed
            (``pip install certinext[csr]``).
        ValueError: If the download holds no parseable leaf certificate, or
            a certificate in it cannot be parsed.
    """
    try:
        from cryptography import x509
    except ImportError as exc:
        raise ImportError(
            "The 'cryptography' package is required to inspect certificates. "
            "Install it with: pip install certinext[csr] "
            "(or drop --inspect to classify on issuer alone)."
        ) from exc

    leaf_blocks = split_pem_certificates(download.certificate_pem or "")
    if not leaf_blocks:
        raise ValueError("download contains no leaf certificate")
    leaf = _load_pem(leaf_blocks[0])
    key_type, key_size, key_label = describe_key(leaf)

    try:
        sans = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    except x509.DuplicateExtension as exc:  # not a ValueError, so convert it
        raise ValueError(f"leaf has a duplicate extension: {exc}") from exc

    chain_cas: list[str] = []
    for item in download.chain_pem:
        for block in split_pem_certificates(item):
            cn = _common_name(_load_pem(block).subject)
            if cn and cn not in chain_cas:
                chain_cas.append(cn)

    return Inspection(
        key_type=key_type, key_size=key_size, key_label=key_label, sans=list(sans),
        leaf_issuer=_common_name(leaf.issuer), chain_cas=chain_cas,
        leaf_serial=leaf.serial_number,
    )


def _serial_mismatch(facts: CertificateFacts, inspection: Inspection) -> bool:
    """Return whether the inspected leaf is not the certificate the report names.

    Without a report serial or a parsed leaf serial there is nothing to
    compare, so that is not a mismatch.

    Args:
        facts: The row, carrying the orders report's serial.
        inspection: What the download revealed.

    Returns:
        True when both serials are known and differ.
    """
    if not facts.serial_number or inspection.leaf_serial is None:
        return False
    return not serial_matches_leaf(facts.serial_number, inspection.leaf_serial)


def classify(facts: CertificateFacts, criteria: ReplacementCriteria) -> Classification:
    """Score one certificate against the criteria.

    The ca signal uses :attr:`CertificateFacts.ca` and is left unevaluated
    when that is ``None`` or :data:`~certinext.models.domains.UNKNOWN_CA`
    (an unmapped product code is missing evidence, not a non-emSign cert).
    The issuer signal uses the leaf's own issuer when inspected, else the
    orders report's ``issuerCA``. Key and chain signals need inspection; the
    chain signal also needs the download to have served a chain, since an
    absent chain is missing evidence, not a non-matching one.

    Args:
        facts: What is known about the certificate.
        criteria: The replacement criteria.

    Returns:
        The verdict with the signals that matched, were evaluated, and could
        not be evaluated.
    """
    results: dict[Signal, bool] = {}
    active = criteria.active_signals()
    insp = facts.inspection

    if "ca" in active and facts.ca and facts.ca.upper() != UNKNOWN_CA:
        results["ca"] = facts.ca.upper() in criteria.cas
    if "issuer" in active:
        issuer = (insp.leaf_issuer if insp and insp.leaf_issuer else facts.issuer) or ""
        if issuer:
            results["issuer"] = issuer.casefold() in {i.casefold() for i in criteria.issuers}
    if "key" in active and insp:
        results["key"] = insp.key_type in criteria.key_types
    if "chain" in active and insp and insp.chain_cas:
        wanted = {c.casefold() for c in criteria.chain_cas}
        results["chain"] = any(ca.casefold() in wanted for ca in insp.chain_cas)

    evaluated: list[Signal] = [s for s in SIGNALS if s in results]
    matched: list[Signal] = [s for s in evaluated if results.get(s)]
    unevaluated: list[Signal] = [s for s in active if s not in results]
    if not evaluated:
        verdict = Verdict.UNKNOWN
    elif not matched:
        verdict = Verdict.OK
    elif len(matched) < len(evaluated):
        verdict = Verdict.CONFLICT
    else:
        verdict = Verdict.REPLACE
    return Classification(verdict=verdict, matched=matched, evaluated=evaluated, unevaluated=unevaluated)


def _newness(facts: CertificateFacts) -> tuple[dt.datetime, dt.datetime]:
    """Return the key that decides which of two certificates is newer.

    Args:
        facts: The certificate.

    Returns:
        ``(order_date, valid_to)``; a missing order date sorts oldest.
    """
    return (facts.order_date or dt.datetime.min.replace(tzinfo=dt.timezone.utc), facts.valid_to)


def _possible_coverers(scoped: list[CertificateFacts], others: list[CertificateFacts]) -> list[CertificateFacts]:
    """Pick the out-of-scope certificates worth inspecting as possible coverers.

    A certificate can cover an in-scope one only if it is newer and carries
    all of its names, so it must carry at least one name of an in-scope
    certificate that is older than it. Before inspection only an out-of-scope
    certificate's common name is known, so one whose common name is not on
    any in-scope certificate is skipped. Such a certificate (a multi-SAN
    certificate under a different common name) still covers in reality, and
    the in-scope row then stays outstanding: an over-count, never an
    under-count.

    Args:
        scoped: The in-scope certificates, inspected where possible.
        others: The out-of-scope certificates, not yet inspected.

    Returns:
        The subset of ``others`` to inspect, in their original order.
    """
    oldest: dict[str, tuple[dt.datetime, dt.datetime]] = {}
    for f in scoped:
        key = _newness(f)
        for name in f.names():
            if name not in oldest or key < oldest[name]:
                oldest[name] = key
    return [
        o for o in others
        if any(name in oldest and _newness(o) > oldest[name] for name in o.names())
    ]


def mark_superseded(rows: list[ReportRow]) -> None:
    """Flag rows covered by a newer valid certificate, and record replacements.

    "Newer" compares ``(order_date, valid_to)``. Coverage is *confirmed* only
    when the SANs of both this row and the newer row are known: either
    side's common name alone may hide SANs the other lacks. A match with
    either side CN-only sets ``possibly_superseded`` instead, and never
    ``superseded``, ``renewed`` or ``replaced_by``, so it never clears a row
    from :attr:`ReportRow.outstanding`. A row with no names is never flagged.

    In the same pass, a row whose own verdict is not :attr:`Verdict.OK` gets
    ``replaced_by``/``replaced_by_ca`` from the **newest** confirmed covering
    row whose verdict is OK, or failing that ``possibly_replaced_by`` from
    the newest CN-only one. When the
    ``ca`` signal is active, a coverer counts only if its CA was evaluated:
    with another signal active, an unmapped product code can still score OK
    without showing the certificate left the distrusted CA. ``renewed`` is
    set when a confirmed covering row itself needs replacing, and
    ``renewed_by`` names the newest such row. Rows must
    therefore be classified first. Flags are reset and set in place, so
    calling this again on the same rows is safe.

    Args:
        rows: The classified report rows to flag.
    """
    def recency(row: ReportRow) -> tuple[dt.datetime, dt.datetime, str]:
        return (*_newness(row.facts), row.facts.order_number)

    def passing(candidates: list[ReportRow]) -> list[ReportRow]:
        """Return the candidates that count as a replacement.

        OK with the ``ca`` signal unevaluated (an unmapped product code)
        proves no CA move, so those rows are left out.
        """
        return [
            o for o in candidates
            if o.verdict is Verdict.OK and "ca" not in o.classification.unevaluated
        ]

    by_name: dict[str, list[ReportRow]] = defaultdict(list)
    for row in rows:
        for name in row.facts.names():
            by_name[name].append(row)

    for row in rows:
        row.superseded = row.possibly_superseded = row.renewed = False
        row.replaced_by = row.replaced_by_ca = row.possibly_replaced_by = row.renewed_by = None
        names = row.facts.names()
        if not names:
            continue
        mine = recency(row)[:2]
        first = next(iter(names))
        coverers = [
            other for other in by_name[first]
            if other is not row and recency(other)[:2] > mine and names <= other.facts.names()
        ]
        # Coverage is confirmed only when both SAN sets are known: a coverer
        # whose names() fell back to its CN may lack names this row has.
        confirmed = [o for o in coverers if o.facts.sans_known] if row.facts.sans_known else []
        row.superseded = bool(confirmed)
        row.possibly_superseded = bool(coverers) and not confirmed
        if renewers := [o for o in confirmed if o.verdict.needs_replacing]:
            row.renewed = True
            row.renewed_by = max(renewers, key=recency).facts.order_number

        if row.verdict is Verdict.OK:
            continue
        if sure := passing(confirmed):
            newest = max(sure, key=recency)
            row.replaced_by, row.replaced_by_ca = newest.facts.order_number, newest.facts.ca
        elif maybe := passing(coverers):
            row.possibly_replaced_by = max(maybe, key=recency).facts.order_number


def _facts_from_record(
    record: "OrderRecord", group_names: dict[str, str], ca_map: dict[str, str] | None = None
) -> CertificateFacts:
    """Build report-level facts from one orders report row.

    Args:
        record: A row whose ``order_number`` and expiry are set.
        group_names: Group number to group name.
        ca_map: Product code to CA (from the catalog); empty or ``None``
            leaves :attr:`CertificateFacts.ca` unset.

    Returns:
        Facts with no inspection data.
    """
    assert record.order_number and record.certificate_expiry_date  # filtered by caller
    return CertificateFacts(
        order_number=record.order_number,
        common_name=record.common_name,
        issuer=record.issuer_ca or None,
        valid_to=record.certificate_expiry_date,
        order_date=record.order_date,
        originator=record.originator,
        group_number=record.group_number,
        group_name=group_names.get(record.group_number or ""),
        product_code=record.product_code,
        ca=(ca_map or {}).get(record.product_code or "") or None,
        serial_number=record.certificate_serial_number,
    )


def _read_ca_map(sess: "CertiNextSession", *, required: bool) -> dict[str, str]:
    """Read the catalog's product-code → CA map once.

    Args:
        sess: An authenticated session.
        required: Whether the ``ca`` signal is active. If so a failed read is
            fatal: silently turning every emSign row into ``unknown`` would
            look like migration progress.

    Returns:
        The map, or ``{}`` after logging a warning when not ``required``.

    Raises:
        CertiNextAPIError: If the read fails and ``required`` is set.
        httpx.HTTPError: Likewise, for a transport failure.
        ValueError: If ``required`` is set and the read succeeds but lists
            no products: the same silent all-``unknown`` outcome as a failed
            read, so equally fatal.
    """
    try:
        ca_map = sess.catalog.ca_by_product_code()
    except (CertiNextAPIError, httpx.HTTPError) as exc:
        if required:
            raise
        log.warning("Could not read the product catalog; CA left blank", error=str(exc))
        return {}
    if required and not ca_map:
        raise ValueError(
            "The product catalog lists no products, so no order's CA can be told; "
            "refusing to report every certificate as unknown"
        )
    return ca_map


def _warn_ca_gaps(criteria: ReplacementCriteria, ca_map: dict[str, str], facts: list[CertificateFacts]) -> None:
    """Log what a partial catalog or a mistyped CA name would hide.

    A product code missing from the catalog leaves its orders ``unknown``;
    a requested CA the catalog never names (``SSL.COM`` for ``SSLCOM``)
    matches nothing. Both look like quiet progress in the summary, so both
    are named. Does nothing unless the ``ca`` signal is active.

    Args:
        criteria: The replacement criteria.
        ca_map: Product code to CA, as read from the catalog.
        facts: The certificates in the report.
    """
    if "ca" not in criteria.active_signals():
        return
    unmapped = Counter(f.product_code or "(none)" for f in facts if f.ca is None)
    if unmapped:
        log.warning(
            "Orders with a product code the catalog does not list; their CA is unknown",
            orders=sum(unmapped.values()), product_codes=",".join(sorted(unmapped)),
        )
    known = {ca.upper() for ca in ca_map.values()}
    missing = [ca for ca in criteria.cas if ca not in known]
    if missing:
        log.warning(
            "Requested CA not named by the product catalog; it matches nothing",
            cas=",".join(missing), catalog_cas=",".join(sorted(known)),
        )


class _Backoff:
    """Pause every inspection worker while any one of them waits out a 429.

    Without this, parallel workers would keep sending requests while one of
    them sleeps off a rate limit, earning more 429s. Requests already in
    flight are not recalled.
    """

    def __init__(self, sleep: Callable[[float], None]) -> None:
        """
        Args:
            sleep: Delay function (``time.sleep``, or a fake in tests).
        """
        self._sleep = sleep
        self._lock = threading.Lock()
        self._pausing = 0
        self._clear = threading.Event()
        self._clear.set()

    def wait(self) -> None:
        """Block while any worker is waiting out a rate limit."""
        self._clear.wait()

    def pause(self, seconds: float) -> None:
        """Hold every worker for ``seconds``; overlapping pauses all finish first.

        Args:
            seconds: How long to wait (the 429's Retry-After).
        """
        with self._lock:
            self._pausing += 1
            self._clear.clear()
        try:
            self._sleep(seconds)
        finally:
            with self._lock:
                self._pausing -= 1
                if not self._pausing:
                    self._clear.set()

    def pause_then_wait(self, seconds: float) -> None:
        """Pause every worker, then wait out any pause that overlapped this one.

        The :class:`~certinext.retry.RetryPolicy` sleep hook for inspection
        (ADR 0025): the retrying worker holds the others for ``seconds``,
        and before retrying it also waits for any other worker's pause.

        Args:
            seconds: How long to wait (the response's Retry-After, or the
                policy's delay).
        """
        self.pause(seconds)
        self.wait()


def _apply_ordered_by(facts: CertificateFacts, who: Any) -> None:
    """Record who placed the order on ``facts``.

    Args:
        facts: The facts to fill in (mutated).
        who: The order detail's ``orderedBy``/``requestor`` object.
    """
    if isinstance(who, dict):
        facts.ordered_by_name = who.get("name") or None
        facts.ordered_by_email = who.get("email") or None


def _inspect_from_cache(facts: CertificateFacts, cache: InspectionCache) -> bool:
    """Fill ``facts`` from a cache entry, if there is a usable one.

    The cached payload is re-validated and re-parsed, so parser fixes apply
    to it. An entry that no longer parses is a miss, not an error: the live
    download decides.

    Args:
        facts: The facts to fill in (mutated only on a hit).
        cache: The inspection cache.

    Returns:
        True on a hit.

    Raises:
        ImportError: If ``cryptography`` is missing.
    """
    from certinext.models.ssl_certificates import CertificateDownload

    if not facts.serial_number:
        return False
    entry = cache.get(facts.order_number, facts.serial_number)
    if entry is None:
        return False
    try:
        inspection = inspect_download(CertificateDownload.model_validate(entry.download))
    except ValueError as exc:  # includes pydantic.ValidationError
        log.debug("Cached download no longer parses; downloading", order=facts.order_number, error=str(exc))
        return False
    if not inspection.chain_cas:
        return False
    if _serial_mismatch(facts, inspection):
        log.debug("Cached download serial differs from the report; downloading", order=facts.order_number)
        return False
    _apply_ordered_by(facts, entry.ordered_by)
    facts.inspection = inspection
    facts.from_cache = True
    return True


def _inspect_into(
    sess: "CertiNextSession",
    facts: CertificateFacts,
    backoff: _Backoff,
    cache: InspectionCache | None = None,
) -> None:
    """Download, parse, and record one certificate's details on ``facts``.

    Retries after a 429, pausing every worker meanwhile. Any API, transport,
    response-shape, or parse failure is recorded on
    :attr:`CertificateFacts.error` rather than raised, so one bad order
    never aborts a full inventory. A download that serves no chain is
    recorded as an error too, since the chain signal goes unevaluated.
    Safe to run from several threads at once, one ``facts`` per call.

    With a ``cache``, a usable entry replaces both requests, and a clean
    live result (no error of any kind) is stored for next time.

    Args:
        sess: An authenticated session.
        facts: The facts to fill in (mutated).
        backoff: The rate-limit gate shared by all workers.
        cache: Inspection cache to read from and write to, if any.

    Raises:
        ImportError: If ``cryptography`` is missing (fatal for every row).
        CertiNextAuthError: If the token endpoint refuses or fails the
            token request (after its retries). Deliberately not recorded per
            row: every later download would fail the same way. The run stops
            instead, and downloads already cached make a rerun cheap. A
            token request that cannot reach the endpoint at all raises an
            ``httpx`` transport error, which is recorded per row like any
            other; the token's failure hold-off makes those rows fail fast.
    """
    if cache is not None and _inspect_from_cache(facts, cache):
        return
    # Retries happen inside the client under the policy build_report set,
    # whose sleep pauses every worker (ADR 0025).
    backoff.wait()
    try:
        order = sess.ssl.get(facts.order_number)
        download = order.download_certificate()
    except CertiNextRateLimitError as exc:
        facts.error = f"rate limited: {exc}"
        return
    except (CertiNextAPIError, httpx.HTTPError) as exc:
        facts.error = str(exc) or type(exc).__name__
        return
    except ValueError as exc:  # includes pydantic.ValidationError on a malformed payload
        facts.error = f"unexpected response: {(str(exc).splitlines() or [type(exc).__name__])[0]}"
        return

    detail = order.as_dict()
    _apply_ordered_by(facts, detail.get("orderedBy") or detail.get("requestor") or {})
    try:
        inspection = inspect_download(download)
    except ValueError as exc:
        facts.error = f"unparseable certificate: {exc}"
        return
    if _serial_mismatch(facts, inspection):
        # Never classify or cache another certificate's evidence under this serial.
        facts.error = "download serial differs from the orders report"
        return
    facts.inspection = inspection
    if not facts.inspection.chain_cas:
        facts.error = "download served no chain; chain signal not evaluated"
        return
    if cache is not None and facts.serial_number:
        cache.put(
            facts.order_number, facts.serial_number, download.as_dict(),
            {"name": facts.ordered_by_name, "email": facts.ordered_by_email},
        )


def _inspect_all(
    sess: "CertiNextSession",
    facts: list[CertificateFacts],
    *,
    workers: int,
    backoff: _Backoff,
    cache: InspectionCache | None,
    on_progress: Callable[[CertificateFacts], None] | None,
) -> None:
    """Inspect every certificate in ``facts`` on a worker pool.

    Args:
        sess: An authenticated session.
        facts: The facts to fill in (each mutated).
        workers: Certificates to inspect at once.
        backoff: The rate-limit gate shared by all workers.
        cache: Inspection cache to read from and write to, if any.
        on_progress: Called after each certificate, from the calling thread.

    Raises:
        ImportError: If ``cryptography`` is missing.
        CertiNextAuthError: If no token can be had (see :func:`_inspect_into`).
    """
    if not facts:
        return
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="inspect")
    try:
        futures = {pool.submit(_inspect_into, sess, f, backoff, cache): f for f in facts}
        pending = set(futures)
        while pending:
            # A timed wait, so Ctrl+C reaches this thread on Windows too.
            done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
            for future in (f for f in futures if f in done):  # submission order, not set order
                future.result()  # re-raise the fatal cases: ImportError, no token
                if on_progress:
                    on_progress(futures[future])
    finally:
        # On Ctrl+C or a fatal error, drop the queue instead of waiting for it.
        pool.shutdown(wait=True, cancel_futures=True)


def build_report(
    sess: "CertiNextSession",
    criteria: ReplacementCriteria,
    *,
    inspect: bool = False,
    originators: list[str] | None = None,
    groups: list[str] | None = None,
    issued_since: dt.datetime | None = None,
    now: dt.datetime | None = None,
    on_progress: Callable[[CertificateFacts], None] | None = None,
    on_total: Callable[[int], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    workers: int = 1,
    cache: InspectionCache | None = None,
) -> ReplacementReport:
    """Inventory valid certificates and classify each against the criteria.

    Read-only: issues only GET requests. "Valid" means the orders report
    lists it under ``status=issued`` (which excludes revoked, expired, and
    cancelled orders) and its expiry is still in the future. Issued rows
    missing an order number or expiry are listed in
    :attr:`ReplacementReport.incomplete` rather than dropped.

    Args:
        sess: An authenticated session.
        criteria: The replacement criteria.
        inspect: Download and parse every listed certificate, plus the
            out-of-scope possible replacements described below, enabling the
            key and chain signals plus SANs and who ordered it (one
            order-detail and one download request per certificate).
        originators: Keep only these originators (case-insensitive).
        groups: Keep only these groups, by number or name (case-insensitive).
        issued_since: Keep only orders placed at or after this time
            (``order_date >= issued_since``); a naive value is read as UTC.
            Orders with no order date are dropped, since they cannot be
            shown to qualify. Example: the day emSign issuance became
            untrusted, to find certificates broken from day one.

            These three filters choose the rows listed, not the certificates
            replacements are matched against: a certificate replaced under
            another originator or group still shows as replaced. Likewise
            one renewed there is ``renewed``, not outstanding, and its
            ``renewed_by`` names a certificate this report does not list:
            the work is counted once, under the renewal's scope. Without
            ``inspect`` every valid certificate takes part in matching. With
            it, an out-of-scope certificate takes part only if inspected,
            and it is inspected only if it is newer than an in-scope one
            sharing one of its names (see :func:`_possible_coverers`).
            Incomplete rows are listed only when in scope.
        now: Reference time; defaults to the current UTC time.
        on_progress: Called after each certificate is inspected, always from
            the calling thread, including out-of-scope coverers. With several
            workers the order is completion order, not report order.
        on_total: Called with the number of certificates to inspect: once for
            the in-scope rows, then again with a larger total if out-of-scope
            coverers are added.
        sleep: Delay function used for rate-limit backoff.
        workers: Certificates to inspect at once. A 429 pauses them all.
        cache: Reuse downloads up to the cache's max age, and save fresh
            ones. Only used with ``inspect``. Order status is never cached:
            the orders report is always read live.

    Returns:
        The classified :class:`ReplacementReport`.

    Raises:
        ValueError: If ``workers`` is less than 1.
        ImportError: If ``inspect`` is set and ``cryptography`` is missing.
        CertiNextAPIError: If the orders report itself cannot be read; if
            ``groups`` is set and the group names cannot be resolved; or if
            the ``ca`` signal is active and the product catalog cannot be
            read (without it, the catalog failure only blanks the CA).
        ValueError: If the ``ca`` signal is active and the catalog read
            succeeds but lists no products.
    """
    if workers < 1:
        raise ValueError(f"workers must be at least 1, got {workers}")
    if issued_since is not None and issued_since.tzinfo is None:
        issued_since = issued_since.replace(tzinfo=dt.timezone.utc)
    now = now or _utcnow()
    clock_start = time.monotonic()
    try:
        group_names = {
            g.group_number: g.group_name for g in sess.accounts.list_groups()
            if g.group_number and g.group_name
        }
    except (CertiNextAPIError, httpx.HTTPError) as exc:
        if groups:
            # Matching on numbers alone would silently drop a group requested by name.
            raise
        log.warning("Could not resolve group names; showing numbers", error=str(exc))
        group_names = {}
    ca_map = _read_ca_map(sess, required="ca" in criteria.active_signals())

    records = sess.orders.get_list(status="issued")
    issued_rows = len(records)
    wanted_originators = {o.casefold() for o in originators or []}
    wanted_groups = {g.casefold() for g in groups or []}

    def in_scope(r: "OrderRecord") -> bool:
        """Return whether the originator, group and issued-since filters keep ``r``."""
        if wanted_originators and (r.originator or "").casefold() not in wanted_originators:
            return False
        if wanted_groups and not (
            (r.group_number or "").casefold() in wanted_groups
            or group_names.get(r.group_number or "", "").casefold() in wanted_groups
        ):
            return False
        return issued_since is None or (r.order_date is not None and r.order_date >= issued_since)

    facts: list[CertificateFacts] = []  # in scope: the rows listed
    others: list[CertificateFacts] = []  # out of scope: possible replacements only
    incomplete: list[IncompleteRecord] = []
    for r in records:
        if r.certificate_expiry_date and r.certificate_expiry_date <= now:
            continue  # expired
        scoped = in_scope(r)
        missing = [
            label for label, value in
            (("order number", r.order_number), ("certificate expiry date", r.certificate_expiry_date))
            if not value
        ]
        if missing:
            if not scoped:
                continue
            reason = f"no {' or '.join(missing)}"
            log.warning(
                "Issued order could not be classified", order=r.order_number,
                common_name=r.common_name, serial=r.certificate_serial_number, reason=reason,
            )
            incomplete.append(IncompleteRecord(
                order_number=r.order_number, common_name=r.common_name,
                serial_number=r.certificate_serial_number, reason=reason,
            ))
            continue
        (facts if scoped else others).append(_facts_from_record(r, group_names, ca_map))
    log.info("Valid certificates found", count=len(facts), incomplete=len(incomplete), issued_rows=issued_rows)
    _warn_ca_gaps(criteria, ca_map, facts)

    matched_against = others  # without inspection, every out-of-scope cert can match by CN
    if inspect:
        if on_total:
            on_total(len(facts))
        backoff = _Backoff(sleep)
        if cache is not None:
            pruned = cache.prune()
            if pruned:
                log.info("Pruned inspection cache", removed=pruned, dir=str(cache.directory))
        # Set once, before any worker starts (ADR 0025). The caller's own
        # policy keeps its numbers, but its sleep must pause every worker.
        policy = dataclasses.replace(sess.retry or RetryPolicy(), sleep=backoff.pause_then_wait)
        with sess.retrying(policy):
            _inspect_all(sess, facts, workers=workers, backoff=backoff, cache=cache, on_progress=on_progress)
            # Uninspected out-of-scope certs would only add CN-only "possibly" matches to inspected rows.
            matched_against = _possible_coverers(facts, others)
            if matched_against:
                log.info("Inspecting out-of-scope possible replacements", count=len(matched_against))
                if on_total:
                    on_total(len(facts) + len(matched_against))
                _inspect_all(
                    sess, matched_against, workers=workers, backoff=backoff, cache=cache, on_progress=on_progress,
                )

    stats: CacheStats | None = None
    if inspect and cache is not None:
        inspected = facts + matched_against
        hits = sum(1 for f in inspected if f.from_cache)
        stats = CacheStats(
            directory=str(cache.directory), refreshed=cache.refresh, max_age=cache.max_age,
            hits=hits, misses=len(inspected) - hits, writes=cache.writes, coverers=len(matched_against),
        )
        log.info(
            "Inspection cache", dir=stats.directory, hits=stats.hits, misses=stats.misses,
            writes=stats.writes, refreshed=stats.refreshed,
        )

    rows = [ReportRow(facts=f, classification=classify(f, criteria)) for f in facts]
    extra = [ReportRow(facts=f, classification=classify(f, criteria)) for f in matched_against]
    mark_superseded(rows + extra)
    rows.sort(key=lambda r: (r.facts.valid_to, r.facts.order_number))
    log.info("Report built", duration_seconds=round(time.monotonic() - clock_start, 1))
    return ReplacementReport(
        criteria=criteria, rows=rows, inspected=inspect, started_at=now, incomplete=incomplete,
        ended_at=_utcnow(), cache=stats,
    )


__all__ = [
    "DEFAULT_CAS",
    "DEFAULT_CHAIN_CAS",
    "DEFAULT_ISSUERS",
    "DEFAULT_KEY_TYPES",
    "ECC_G3_CHAIN_CAS",
    "ECC_G3_ISSUERS",
    "ECC_G3_KEY_TYPES",
    "SIGNALS",
    "CacheStats",
    "CertificateFacts",
    "Classification",
    "GroupBy",
    "IncompleteRecord",
    "Inspection",
    "InspectionCache",
    "KeyType",
    "ReplacementCriteria",
    "ReplacementReport",
    "ReportRow",
    "Signal",
    "Verdict",
    "build_report",
    "classify",
    "describe_key",
    "inspect_download",
    "mark_superseded",
]
