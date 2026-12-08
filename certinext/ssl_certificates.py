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

"""SSL/TLS Certificates API: full certificate lifecycle.

Covers all ten creation variants (DV, OV, EV; single-domain, wildcard, UCC,
and wildcard-UCC), order tracking, DCV challenges, CSR submission, agreement
acceptance, certificate download, cancellation, rejection, revocation, and
reissue.

All certificate creation uses the single ``POST /api/certinext/v2/ssl-certificates``
endpoint with the ``productVariant`` field in the request body. Certificate
validity is specified in years (1, 2, or 3). A PEM-encoded CSR may be submitted
with the initial order or separately via ``PUT /ssl-certificates/{orderId}/csr``.

.. note:: **Organization Consent Token (prevettingToken)**

    OV and EV orders include ``organization.preVetted: true`` in the request
    body. Providing the Organization Consent Token via ``prevetting_token``
    additionally allows the CA to auto-approve the order without a manual
    approver step, bypassing the ``pending-approval`` stage.

    The token is a static administrative credential — it cannot be generated
    via the REST API. To retrieve it:

    1. Log in to the CertiNext Enterprise Portal.
    2. Go to **Organization Management** (or the Organization Vetting dashboard).
    3. Select the pre-vetted organization or department the certificate is for.
    4. Look for **Organization Consent**, **Consent Tokens**, or
       **API Integration Settings** in that organization's profile.
    5. The alphanumeric string listed there is the ``prevettingToken`` value.

    If your organization uses delegated departments, use the token for the
    specific department matching the certificate request — tokens are bound
    to individual pre-vetted entities.

.. note:: **DCV not required in this environment**

    University of Maine System domains are pre-validated in CertiNext (both
    production and sandbox), so per-certificate DCV challenges are never
    required. Orders will not enter ``pending-dcv`` status in normal
    operation. The :meth:`SslOrder.get_dcv` and :meth:`SslOrder.verify_dcv`
    methods are implemented for completeness but have not been exercised
    against the UMS CertiNext account.

.. note::

    The subscriber-agreement field is named ``agreement`` in the JSON request
    body (both for order creation and the ``/agreement`` endpoint). However,
    the API's validation error messages refer to it as ``agreementDetails``
    (e.g. *"'agreementDetails' block cannot be empty"*). These names refer to
    the same field — do not rename ``agreement`` to ``agreementDetails`` in
    the request body.
"""

import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

import httpx

from ._log import get_logger
from .client import CertiNextClient, path_segment
from .exceptions import (  # noqa: F401 — CertiNextAPIError/CertiNextTimeoutError referenced in Raises docstrings
    CertiNextAPIError,
    CertiNextCreateTimeoutError,
    CertiNextOrderRecoveryError,
    CertiNextTimeoutError,
)
from .models.orders import OrderRecord
from .models.ssl_certificates import (
    _SSL_BASE,
    CertificateDownload,
    DcvChallenge,
    ReissueMode,
    ReissueRevocationReason,
    RevocationReason,
    SslOrder,
    SslOrderStatus,
)
from .orders import OrderAccessor

__all__ = [
    "CertificateDownload",
    "DcvChallenge",
    "OrderWorkflow",
    "ReissueMode",
    "ReissueRevocationReason",
    "RevocationReason",
    "SslAccessor",
    "SslOrder",
    "SslOrderStatus",
]

if TYPE_CHECKING:
    from .session import CertiNextSession

log = get_logger(__name__)

_WORKFLOW_TERMINAL = frozenset({"issued", "revoked", "cancelled", "rejected", "expired"})

class SslAccessor:
    """Accessor for the CertiNext SSL/TLS Certificates API.

    Mounted on a session as ``session.ssl``. Provides ten certificate creation
    methods — one per product variant — and a :meth:`get` method for tracking
    existing orders. Returned :class:`SslOrder` instances expose the full
    certificate lifecycle as methods.

    The ten creation methods are:

    - :meth:`create_dv` / :meth:`create_dv_wildcard` / :meth:`create_dv_ucc` / :meth:`create_dv_wildcard_ucc`
    - :meth:`create_ov` / :meth:`create_ov_wildcard` / :meth:`create_ov_ucc` / :meth:`create_ov_wildcard_ucc`
    - :meth:`create_ev` / :meth:`create_ev_ucc`

    All creation methods post to ``POST /api/certinext/v2/ssl-certificates``
    with the appropriate ``productVariant`` in the request body. Validity is
    specified in years (1, 2, or 3). The CSR must be submitted separately via
    :meth:`SslOrder.submit_csr` after the order is created.

    OV and EV methods require an ``organization_id`` from
    :meth:`certinext.accounts.AccountAccessor.list_organizations`.

    Example::

        sess = certinext.session(client_id="...", client_secret="...")
        order = sess.ssl.create_dv(
            "example.com",
            validity_years=1,
            requestor_name="John Doe",
            requestor_email="john@example.com",
            requestor_phone="+12075551234",
            requestor_designation="IT Administrator",
        )
        order.submit_csr(csr_pem)
        for challenge in order.get_dcv():
            print(f"Add TXT record: {challenge.host}  {challenge.token}")
        order.verify_dcv()
        order.accept_agreement(signer_name="John Doe", signer_place="Portland, ME")
        order.refresh()
        cert = order.download_certificate()
        print(cert.certificate_pem)
    """

    def __init__(self, client: CertiNextClient) -> None:
        """
        Args:
            client: The underlying HTTP client used for all API calls.
        """
        self._client = client

    # --- internal helpers ---

    def _create(self, body: dict[str, Any], product_code: str | None = None) -> SslOrder:
        """POST to the ssl-certificates endpoint and return an SslOrder.

        Args:
            body: JSON request body including ``productVariant`` and all required fields.
            product_code: Optional CERTInext product code sent as the
                ``X-Product-Code`` header to select a specific catalog product.
                ``None`` lets the API pick the default product for the variant.
                On an SSL.com-bound credential, pass the *InCommon* code: the
                vendor translates it (``970`` → SSL.com DV ``1011``, ``955`` →
                SSL.com OV ``1015``), while an
                SSL.com code itself is rejected with EMS-1162 (ADR 0020
                amendment).

        Returns:
            :class:`SslOrder` wrapping the API response.

        Raises:
            CertiNextCreateTimeoutError: When the POST gets no response within
                the client's ``create_timeout``. The order may still exist; see
                :meth:`find_created_orders` / :meth:`recover_timed_out_create`.
        """
        log.debug("POST ssl-certificates", body=body, product_code=product_code)
        extra_headers = {"X-Product-Code": product_code} if product_code else None
        sent_at = datetime.now(timezone.utc)
        try:
            data = self._client.post(
                _SSL_BASE, json=body, extra_headers=extra_headers, timeout=self._client.create_timeout,
            )
        except httpx.ReadTimeout as exc:
            # The request was sent; only the response is missing. Connect/write
            # timeouts mean it never fully arrived, so they propagate unchanged.
            common_name = str((body.get("certificate") or {}).get("domain") or "")
            log.warning(
                "Certificate order timed out; it may still have been created",
                domain=common_name, sent_at=sent_at.isoformat(),
            )
            raise CertiNextCreateTimeoutError(
                common_name, sent_at, body.get("productVariant"), request=getattr(exc, "_request", None),
            ) from exc
        return SslOrder.from_payload(self._client, data)

    def find_created_orders(
        self,
        common_name: str,
        sent_at: datetime,
        *,
        clock_skew: timedelta = timedelta(minutes=1),
    ) -> list[OrderRecord]:
        """List orders for ``common_name`` placed at or after ``sent_at``.

        One lookup, no waiting, nothing adopted — use it to show a person the
        candidates after a :class:`~certinext.exceptions.CertiNextCreateTimeoutError`.

        Args:
            common_name: The order's primary domain (CN), case-insensitive.
            sent_at: Timezone-aware time the create request was sent.
            clock_skew: Allowance for client/server clock difference.

        Returns:
            Matching :class:`~certinext.orders.OrderRecord` rows, oldest first.

        Raises:
            CertiNextAPIError: On a non-2xx API response.
        """
        cutoff = sent_at - clock_skew
        rows = OrderAccessor(self._client).find_by_domain(common_name, status=None)
        matches = [r for r in rows if r.order_number and r.order_date is not None and r.order_date >= cutoff]
        return sorted(matches, key=lambda r: r.order_date or cutoff)

    def recover_timed_out_create(
        self,
        exc: CertiNextCreateTimeoutError,
        *,
        wait: float = 180.0,
        interval: float = 10.0,
        clock_skew: timedelta = timedelta(minutes=1),
    ) -> SslOrder:
        """Find and return the order a timed-out create request produced.

        Opt-in: call it only where adopting the order is safe for you — e.g.
        when the CN is unique to this run. Polls :meth:`find_created_orders`
        because the order can appear after the timeout. Never guesses: zero or
        several candidates raise.

        Args:
            exc: The error raised by the create call.
            wait: Seconds to keep looking before giving up.
            interval: Seconds between lookups.
            clock_skew: Allowance for client/server clock difference.

        Returns:
            The single matching :class:`SslOrder`, freshly fetched.

        Raises:
            CertiNextOrderRecoveryError: When no order, or more than one,
                matches. ``.candidates`` lists the order numbers.
            CertiNextAPIError: On a non-2xx API response.
        """
        deadline = time.monotonic() + wait
        while True:
            matches = self.find_created_orders(exc.common_name, exc.sent_at, clock_skew=clock_skew)
            if len(matches) > 1:
                raise CertiNextOrderRecoveryError(exc.common_name, [str(m.order_number) for m in matches])
            if len(matches) == 1:
                order_number = str(matches[0].order_number)
                log.warning("Recovered timed-out order", domain=exc.common_name, order_number=order_number)
                return self.get(order_number)
            if time.monotonic() >= deadline:
                raise CertiNextOrderRecoveryError(exc.common_name, [])
            time.sleep(interval)

    @staticmethod
    def _build_body(
        product_variant: str,
        domain: str,
        validity_years: int,
        requestor_name: str,
        requestor_email: str,
        requestor_phone: str,
        requestor_designation: str,
        additional_domains: list[str] | None = None,
        organization_id: str | None = None,
        prevetting_token: str | None = None,
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build the JSON body for a certificate creation request.

        Args:
            product_variant: Product variant string (e.g. ``"dv"``, ``"ov-wildcard"``).
            domain: Primary FQDN for the certificate.
            validity_years: Certificate validity period in years (1, 2, or 3).
            requestor_name: Full name of the person requesting the certificate.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format (e.g. ``"+12075551234"``).
            requestor_designation: Job title or designation of the requestor.
            additional_domains: Optional SANs beyond the primary domain.
            organization_id: Organization number for OV/EV orders; ``None`` for DV.
            prevetting_token: Organization Consent Token for OV/EV orders. When
                provided alongside ``organization_id``, the CA automatically
                approves the order without a manual approver step.
            signer_name: Full name of the person accepting the subscriber agreement.
                Defaults to ``requestor_name`` when empty.
            signer_place: City or location of the signer (e.g. ``"Portland, ME"``).
            auto_secure_www: Whether to request automatic www-redirect coverage.
                Defaults to ``False``; omitting this field from the request
                causes the API to default to ``True``, so it is always sent
                explicitly.
            csr: PEM-encoded CSR to include with the initial order. When provided,
                the CA may skip the ``pending-csr`` stage entirely.
            group_number: Account sub-group to associate with this order.
                Contact your CertiNext account manager for the correct value.
            request_id: Custom request identifier for correlating this order with
                an internal ticketing or provisioning system. Must be unique per
                account.
            renew_before_days: Days before expiry to begin the renewal process.
                Sent in the ``subscription`` block. ``None`` uses the account default.
            remarks: Free-text remarks stored with the order.
            tags: Tag strings attached to the order for filtering and reporting.
            recipient_emails: Email addresses notified when the certificate is issued,
                in addition to the account's default notification settings.
            email_notifications: Email addresses included in all notification events
                for this order (creation, issuance, expiry). Overrides the account
                default notification list when provided.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email address of the technical point of contact.
            technical_poc_phone: Phone number of the technical POC in E.164 format.
            technical_poc_designation: Job title or designation of the technical POC.
            delegation: Raw delegation block as a dict. Contact your CertiNext
                account manager for the correct structure and valid values.

        Returns:
            Dict ready to be serialised as the JSON request body. The
            subscriber-agreement block is keyed as ``"agreement"`` per the API
            docs; ignore API error messages that call it ``"agreementDetails"``
            — that is a vendor-side naming inconsistency.
        """
        subscription: dict[str, Any] = {"validityYears": validity_years, "autoRenew": False}
        if renew_before_days is not None:
            subscription["renewBeforeDays"] = renew_before_days

        cert: dict[str, Any] = {"domain": domain, "autoSecureWww": auto_secure_www}
        if additional_domains:
            cert["additionalDomains"] = additional_domains

        body: dict[str, Any] = {
            "productVariant": product_variant,
            "certificate": cert,
            "subscription": subscription,
            "requestor": {
                "name": requestor_name,
                "email": requestor_email,
                "phone": requestor_phone,
                "designation": requestor_designation,
            },
            "agreement": {
                "signerName": signer_name or requestor_name,
                "signerPlace": signer_place,
                "accepted": True,
            },
        }
        if organization_id is not None:
            org: dict[str, Any] = {
                "organizationNumber": organization_id,
                "preVetted": True,
            }
            if prevetting_token:
                org["preVettingToken"] = prevetting_token
            body["organization"] = org
        if csr:
            body["csr"] = csr
        if group_number is not None:
            body["groupNumber"] = group_number
        if request_id is not None:
            body["requestId"] = request_id
        if remarks is not None:
            body["remarks"] = remarks
        if tags is not None:
            body["tags"] = tags
        if recipient_emails is not None:
            body["recipientEmails"] = recipient_emails
        if email_notifications is not None:
            body["emailNotifications"] = email_notifications
        if any([technical_poc_name, technical_poc_email, technical_poc_phone, technical_poc_designation]):
            body["technicalPointOfContact"] = {
                "name": technical_poc_name,
                "email": technical_poc_email,
                "phone": technical_poc_phone,
                "designation": technical_poc_designation,
            }
        if delegation is not None:
            body["delegation"] = delegation
        return body

    # --- create methods ---

    def create(
        self,
        product: str,
        domain: str,
        *,
        organization_id: str | None = None,
        **kwargs: Any,
    ) -> SslOrder:
        """Create an SSL order, dispatching on validation level.

        Convenience wrapper over :meth:`create_dv`, :meth:`create_ov`, and
        :meth:`create_ev` so callers that take the product as configuration or
        CLI input don't have to branch on it themselves.

        Args:
            product: Validation level — ``"dv"``, ``"ov"``, or ``"ev"``
                (case-insensitive).
            domain: Primary domain (common name) for the certificate.
            organization_id: CertiNext organization ID. Required for ``"ov"``
                and ``"ev"`` orders; ignored for ``"dv"``.
            **kwargs: Forwarded verbatim to the underlying ``create_*`` method
                (e.g. ``validity_years``, ``additional_domains``, ``csr``,
                requestor/signer fields).

        Returns:
            The created :class:`SslOrder`.

        Raises:
            ValueError: If *product* is not one of ``dv``/``ov``/``ev``, or if
                *organization_id* is missing for an ``ov``/``ev`` order.
            CertiNextAPIError: On a non-2xx API response.
        """
        level = product.strip().lower()
        if level == "dv":
            return self.create_dv(domain, **kwargs)
        if level in ("ov", "ev"):
            if not organization_id:
                raise ValueError(
                    f"organization_id is required for {level!r} certificates"
                )
            if level == "ov":
                return self.create_ov(domain, organization_id, **kwargs)
            return self.create_ev(domain, organization_id, **kwargs)
        raise ValueError(
            f"Unknown product {product!r}; expected one of 'dv', 'ov', 'ev'"
        )

    def create_dv(
        self,
        domain: str,
        validity_years: int = 1,
        additional_domains: list[str] | None = None,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create a DV (Domain Validated) single-domain certificate order.

        The CSR may be included with the initial order via ``csr`` or submitted
        separately via :meth:`SslOrder.submit_csr` after the order is created.

        Args:
            domain: Primary FQDN (e.g. ``"example.com"``).
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            additional_domains: Optional list of additional SAN domains.
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format (e.g. ``"+12075551234"``).
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer (e.g. ``"Portland, ME"``).
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` with status ``"pending-csr"`` or a later stage.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        return self._create(self._build_body(
            "dv", domain, validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=additional_domains,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_dv_wildcard(
        self,
        domain: str,
        validity_years: int = 1,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create a DV wildcard certificate order.

        ``domain`` must start with ``*.``.

        Args:
            domain: Wildcard FQDN (e.g. ``"*.example.com"``).
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the wildcard certificate.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        return self._create(self._build_body(
            "dv-wildcard", domain, validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_dv_ucc(
        self,
        domains: list[str],
        validity_years: int = 1,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create a DV UCC (multi-domain / Unified Communications) certificate order.

        The first entry in ``domains`` is the primary domain; the remainder
        become subject alternative names.

        Args:
            domains: List of all FQDNs to include. The first is the primary domain.
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the multi-domain certificate.

        Raises:
            ValueError: If ``domains`` is empty.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        if not domains:
            raise ValueError("domains must not be empty")
        return self._create(self._build_body(
            "dv-ucc", domains[0], validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=domains[1:] or None,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_dv_wildcard_ucc(
        self,
        domains: list[str],
        validity_years: int = 1,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create a DV wildcard UCC certificate order.

        ``domains`` may contain wildcard entries such as ``"*.example.com"``.
        The first entry is the primary domain; the remainder become SANs.

        Args:
            domains: List of all FQDNs (may include wildcard entries).
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the wildcard UCC certificate.

        Raises:
            ValueError: If ``domains`` is empty.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        if not domains:
            raise ValueError("domains must not be empty")
        return self._create(self._build_body(
            "dv-wildcard-ucc", domains[0], validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=domains[1:] or None,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_ov(
        self,
        domain: str,
        organization_id: str,
        validity_years: int = 1,
        additional_domains: list[str] | None = None,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        prevetting_token: str | None = None,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create an OV (Organization Validated) single-domain certificate order.

        Requires a pre-vetted ``organization_id`` from
        :meth:`certinext.accounts.AccountAccessor.list_organizations`.

        Args:
            domain: Primary FQDN.
            organization_id: :attr:`~certinext.accounts.Organization.organization_number`
                of the pre-vetted organization.
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            additional_domains: Optional list of additional SAN domains.
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            prevetting_token: Organization Consent Token; when provided the CA
                auto-approves without a manual approver step.
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the OV certificate.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        return self._create(self._build_body(
            "ov", domain, validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=additional_domains,
            organization_id=organization_id, prevetting_token=prevetting_token,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_ov_wildcard(
        self,
        domain: str,
        organization_id: str,
        validity_years: int = 1,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        prevetting_token: str | None = None,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create an OV wildcard certificate order.

        ``domain`` must start with ``*.``.

        Args:
            domain: Wildcard FQDN (e.g. ``"*.example.com"``).
            organization_id: :attr:`~certinext.accounts.Organization.organization_number`
                of the pre-vetted organization.
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            prevetting_token: Organization Consent Token; when provided the CA
                auto-approves without a manual approver step.
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the OV wildcard certificate.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        return self._create(self._build_body(
            "ov-wildcard", domain, validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            organization_id=organization_id, prevetting_token=prevetting_token,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_ov_ucc(
        self,
        domains: list[str],
        organization_id: str,
        validity_years: int = 1,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        prevetting_token: str | None = None,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create an OV UCC (multi-domain) certificate order.

        The first entry in ``domains`` is the primary domain; the remainder
        become subject alternative names.

        Args:
            domains: List of all FQDNs to include.
            organization_id: :attr:`~certinext.accounts.Organization.organization_number`
                of the pre-vetted organization.
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            prevetting_token: Organization Consent Token; when provided the CA
                auto-approves without a manual approver step.
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the OV multi-domain certificate.

        Raises:
            ValueError: If ``domains`` is empty.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        if not domains:
            raise ValueError("domains must not be empty")
        return self._create(self._build_body(
            "ov-ucc", domains[0], validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=domains[1:] or None,
            organization_id=organization_id, prevetting_token=prevetting_token,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_ov_wildcard_ucc(
        self,
        domains: list[str],
        organization_id: str,
        validity_years: int = 1,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        prevetting_token: str | None = None,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create an OV wildcard UCC certificate order.

        The first entry in ``domains`` is the primary domain; the remainder
        become subject alternative names.

        Args:
            domains: List of all FQDNs (may include wildcard entries).
            organization_id: :attr:`~certinext.accounts.Organization.organization_number`
                of the pre-vetted organization.
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            prevetting_token: Organization Consent Token; when provided the CA
                auto-approves without a manual approver step.
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the OV wildcard UCC certificate.

        Raises:
            ValueError: If ``domains`` is empty.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        if not domains:
            raise ValueError("domains must not be empty")
        return self._create(self._build_body(
            "ov-wildcard-ucc", domains[0], validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=domains[1:] or None,
            organization_id=organization_id, prevetting_token=prevetting_token,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_ev(
        self,
        domain: str,
        organization_id: str,
        validity_years: int = 1,
        additional_domains: list[str] | None = None,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        prevetting_token: str | None = None,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create an EV (Extended Validation) single-domain certificate order.

        Requires a pre-vetted ``organization_id`` from
        :meth:`certinext.accounts.AccountAccessor.list_organizations`.

        Args:
            domain: Primary FQDN.
            organization_id: :attr:`~certinext.accounts.Organization.organization_number`
                of the pre-vetted organization.
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            additional_domains: Optional list of additional SAN domains.
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            prevetting_token: Organization Consent Token; when provided the CA
                auto-approves without a manual approver step.
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the EV certificate.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        return self._create(self._build_body(
            "ev", domain, validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=additional_domains,
            organization_id=organization_id, prevetting_token=prevetting_token,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def create_ev_ucc(
        self,
        domains: list[str],
        organization_id: str,
        validity_years: int = 1,
        requestor_name: str = "",
        requestor_email: str = "",
        requestor_phone: str = "",
        requestor_designation: str = "",
        signer_name: str = "",
        signer_place: str = "",
        auto_secure_www: bool = False,
        prevetting_token: str | None = None,
        csr: str | None = None,
        group_number: str | None = None,
        request_id: str | None = None,
        renew_before_days: int | None = None,
        remarks: str | None = None,
        tags: list[str] | None = None,
        recipient_emails: list[str] | None = None,
        email_notifications: list[str] | None = None,
        technical_poc_name: str = "",
        technical_poc_email: str = "",
        technical_poc_phone: str = "",
        technical_poc_designation: str = "",
        delegation: dict[str, Any] | None = None,
        product_code: str | None = None,
    ) -> SslOrder:
        """Create an EV UCC (multi-domain) certificate order.

        The first entry in ``domains`` is the primary domain; the remainder
        become subject alternative names.

        Args:
            domains: List of all FQDNs to include.
            organization_id: :attr:`~certinext.accounts.Organization.organization_number`
                of the pre-vetted organization.
            validity_years: Certificate validity in years (1, 2, or 3; default: 1).
            requestor_name: Full name of the certificate requestor.
            requestor_email: Email address of the requestor.
            requestor_phone: Phone number in E.164 format.
            requestor_designation: Job title or designation of the requestor.
            signer_name: Name of the subscriber agreement signer (defaults to requestor_name).
            signer_place: City or location of the signer.
            auto_secure_www: Request automatic www-redirect coverage (default: ``False``).
            prevetting_token: Organization Consent Token; when provided the CA
                auto-approves without a manual approver step.
            csr: PEM-encoded CSR to include with the initial order (optional).
            group_number: Account sub-group for this order (optional).
            request_id: Custom request identifier for internal correlation (optional).
            renew_before_days: Days before expiry to begin renewal (``None`` = account default).
            remarks: Free-text remarks stored with the order.
            tags: Tag strings for filtering and reporting.
            recipient_emails: Email addresses notified on issuance.
            email_notifications: Email addresses for all order notifications.
            technical_poc_name: Full name of the technical point of contact.
            technical_poc_email: Email of the technical point of contact.
            technical_poc_phone: Phone of the technical POC (E.164 format).
            technical_poc_designation: Job title of the technical POC.
            delegation: Raw delegation block (see CertiNext account manager).
            product_code: Optional CERTInext product code (from the Catalog API)
                sent as the ``X-Product-Code`` header to select a specific
                product; ``None`` uses the API default for this variant.

        Returns:
            :class:`SslOrder` for the EV multi-domain certificate.

        Raises:
            ValueError: If ``domains`` is empty.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        if not domains:
            raise ValueError("domains must not be empty")
        return self._create(self._build_body(
            "ev-ucc", domains[0], validity_years,
            requestor_name, requestor_email, requestor_phone, requestor_designation,
            additional_domains=domains[1:] or None,
            organization_id=organization_id, prevetting_token=prevetting_token,
            signer_name=signer_name, signer_place=signer_place,
            auto_secure_www=auto_secure_www, csr=csr,
            group_number=group_number, request_id=request_id,
            renew_before_days=renew_before_days, remarks=remarks, tags=tags,
            recipient_emails=recipient_emails, email_notifications=email_notifications,
            technical_poc_name=technical_poc_name, technical_poc_email=technical_poc_email,
            technical_poc_phone=technical_poc_phone, technical_poc_designation=technical_poc_designation,
            delegation=delegation,
        ), product_code=product_code)

    def get(self, order_id: str) -> SslOrder:
        """Return an existing SSL order by its order ID.

        Args:
            order_id: The ``orderId`` returned when the order was created.

        Returns:
            :class:`SslOrder` reflecting the current order state.

        Raises:
            ValueError: If ``order_id`` is not a single path segment.
            ValueError: If the API returns an unexpected (non-dict) response.
            CertiNextAPIError: On a non-2xx API response (404 if not found).
                Provides ``.status_code`` and ``.body``.
        """
        result = self._client.get(f"{_SSL_BASE}/{path_segment(order_id)}")
        if not isinstance(result, dict):
            raise ValueError(f"Unexpected response type for order {order_id!r}")
        return SslOrder.from_payload(self._client, result)


class OrderWorkflow:
    """Drives a CertiNext SSL certificate order through to issuance.

    Encapsulates the full certificate lifecycle state machine — agreement
    acceptance, CSR submission, DCV challenge handling, polling, and
    certificate download — so scripts don't need to reimplement it.

    The simplest usage::

        order = sess.ssl.create_ov("example.com", org_id, ...)
        pem = OrderWorkflow(order, signer_name="Jane Doe", signer_place="Portland, ME").run(csr=csr_pem)

    Or, when you have a CSR, use :meth:`from_csr` to fill defaults automatically::

        pem = OrderWorkflow.from_csr(order, csr_pem, signer_name="Jane Doe").run()

    For more control, drive the workflow step by step::

        wf = (
            OrderWorkflow.from_csr(order, csr_pem, signer_name="Jane Doe")
            .on("status_change", lambda old, new: print(f"{old} → {new}"))
            .on("dcv_available", lambda cs: publish_dns(cs))
            .on("issued", lambda o: print(f"Issued: {o.order_id}"))
        )
        wf.submit_csr(csr_pem, force=True)
        if not wf.poll(wait=600):
            raise TimeoutError("timed out")
        pem = wf.download()

    **Events**

    Register handlers with :meth:`on`. All handlers receive positional arguments:

    - ``"status_change"`` — ``(old_status: str | None, new_status: str | None)``
    - ``"dcv_available"`` — ``(challenges: list[DcvChallenge])``
    - ``"poll"`` — ``(order: SslOrder)`` — fired each tick while waiting
    - ``"issued"`` — ``(order: SslOrder)``
    """

    def __init__(
        self,
        order: SslOrder,
        *,
        signer_name: str = "",
        signer_place: str = "",
        auto_verify_dcv: bool = True,
    ) -> None:
        """
        Args:
            order: The :class:`SslOrder` to drive.
            signer_name: Full name of the person accepting the subscriber
                agreement. Required when the order enters ``pending-agreement``.
            signer_place: City and state of the signer (e.g. ``"Portland, ME"``).
                Required when the order enters ``pending-agreement``. Can be
                derived from the CSR via :meth:`from_csr`.
            auto_verify_dcv: When ``True`` (default), :meth:`advance` calls
                :meth:`~SslOrder.verify_dcv` automatically for each challenge
                when the order is in ``pending-dcv``. Set ``False`` for
                environments where you must publish DNS records manually before
                triggering verification — in that case call :meth:`verify_dcv`
                yourself after publishing, then resume :meth:`poll`.
        """
        self._order = order
        self._signer_name = signer_name
        self._signer_place = signer_place
        self._auto_verify_dcv = auto_verify_dcv
        self._handlers: dict[str, list[Callable[..., None]]] = {}

    @classmethod
    def from_csr(
        cls,
        order: SslOrder,
        csr_pem: str,
        *,
        signer_name: str = "",
        signer_place: str = "",
        auto_verify_dcv: bool = True,
    ) -> "OrderWorkflow":
        """Create an :class:`OrderWorkflow`, filling defaults from the CSR subject.

        Parses ``csr_pem`` with :func:`~certinext.csr.parse_csr` and uses
        :attr:`~certinext.csr.CsrInfo.signer_place` as the default for
        ``signer_place`` when not explicitly provided.

        Falls back to an empty string if the ``cryptography`` package is not
        installed or the CSR cannot be parsed — no exception is raised.

        Args:
            order: The :class:`SslOrder` to drive.
            csr_pem: PEM-encoded CSR to parse for subject fields.
            signer_name: Signer name; not inferred from the CSR.
            signer_place: Signer location. Defaults to ``"<L>, <ST>"`` from the
                CSR subject when not provided.
            auto_verify_dcv: Passed through to :meth:`__init__`.

        Returns:
            A configured :class:`OrderWorkflow`.
        """
        if not signer_place:
            try:
                from .csr import parse_csr
                info = parse_csr(csr_pem)
                signer_place = info.signer_place or ""
            except (ImportError, ValueError):
                pass
        return cls(order, signer_name=signer_name, signer_place=signer_place, auto_verify_dcv=auto_verify_dcv)

    @classmethod
    def from_order_id(
        cls,
        session: "CertiNextSession",
        order_id: str,
        *,
        signer_name: str = "",
        signer_place: str = "",
        auto_verify_dcv: bool = True,
    ) -> "OrderWorkflow":
        """Create an :class:`OrderWorkflow` for an existing order by its ID.

        Fetches the live order with :meth:`SslAccessor.get` and wraps it. This
        is the resume pattern for callers that persist only the ``order_id``
        (e.g. an externally-retried finalizer) and re-derive order state from
        the API on each attempt.

        Args:
            session: A :class:`~certinext.session.CertiNextSession`.
            order_id: The ``orderId`` returned when the order was created.
            signer_name: Signer name for agreement acceptance (see
                :meth:`__init__`).
            signer_place: Signer location for agreement acceptance.
            auto_verify_dcv: Passed through to :meth:`__init__`.

        Returns:
            A configured :class:`OrderWorkflow` wrapping the fetched order.

        Raises:
            CertiNextAPIError: On a non-2xx API response (404 if not found).
        """
        order = session.ssl.get(order_id)
        return cls(
            order,
            signer_name=signer_name,
            signer_place=signer_place,
            auto_verify_dcv=auto_verify_dcv,
        )

    # --- Event registration ---

    def on(self, event: str, handler: Callable[..., None]) -> "OrderWorkflow":
        """Register an event handler. Returns ``self`` for method chaining.

        Args:
            event: One of ``"status_change"``, ``"dcv_available"``,
                ``"poll"``, or ``"issued"``.
            handler: Callable invoked when the event fires. Arguments depend
                on the event — see class docstring for signatures.

        Returns:
            ``self``, so calls can be chained: ``wf.on(...).on(...)``.
        """
        self._handlers.setdefault(event, []).append(handler)
        return self

    def _emit(self, event: str, *args: Any) -> None:
        """Invoke all handlers registered for *event*."""
        for handler in self._handlers.get(event, []):
            handler(*args)

    # --- Properties ---

    @property
    def order(self) -> SslOrder:
        """The underlying :class:`SslOrder`."""
        return self._order

    @property
    def status(self) -> str | None:
        """Current order status (passthrough to :attr:`SslOrder.status`)."""
        return self._order.status

    @property
    def is_terminal(self) -> bool:
        """``True`` when the order is in any terminal status.

        Terminal statuses are ``issued``, ``revoked``, ``cancelled``,
        ``rejected``, and ``expired``.
        """
        return self._order.status in _WORKFLOW_TERMINAL

    @property
    def is_complete(self) -> bool:
        """``True`` when the order has been issued successfully."""
        return self._order.status == "issued"

    # --- Step-by-step API ---

    def submit_csr(self, csr: str, *, force: bool = False) -> bool:
        """Submit the CSR to the order (best-effort).

        Skips silently when the order is already in a terminal status
        (unless ``force=True``) or when ``csr`` is empty. A 422 response is
        treated as "not needed" (the CSR was already submitted or not required
        at this stage) rather than an error.

        Args:
            csr: PEM-encoded CSR string.
            force: When ``True``, attempt submission even if the order is not
                in ``pending-csr`` status. Useful immediately after order
                creation when the CA may have already advanced the order.

        Returns:
            ``True`` if the CSR was accepted, ``False`` if skipped or not needed.

        Raises:
            CertiNextAPIError: On any non-422 API error during submission.
        """
        if not csr.strip():
            return False
        if not force and self.is_terminal:
            return False
        try:
            self._order.submit_csr(csr)
            self._order.refresh()
            return True
        except CertiNextAPIError as exc:
            if exc.status_code == 422:
                return False
            raise

    def advance(self, csr: str = "") -> str:
        """Perform one state-machine step based on the current order status.

        Refreshes the order first, fires ``"status_change"`` if the status
        changed since the last refresh, then acts on the current state:

        - ``pending-agreement``: accepts the subscriber agreement (errors are
          logged and swallowed — the CA may advance the order on its own).
        - ``pending-csr``: submits ``csr``; raises :exc:`ValueError` if no CSR
          was provided.
        - ``pending-dcv``: fires ``"dcv_available"``; calls
          :meth:`~SslOrder.verify_dcv` for each challenge when
          ``auto_verify_dcv`` is ``True``.
        - Terminal states: fires ``"issued"`` if issued.
        - All other states (``pending-approval``, etc.): fires ``"poll"``
          and returns ``"waiting"``.

        Args:
            csr: PEM-encoded CSR. Required when the order reaches
                ``pending-csr``.

        Returns:
            One of ``"accepted-agreement"``, ``"submitted-csr"``,
            ``"triggered-dcv"``, ``"dcv-pending"``, ``"waiting"``,
            or ``"complete"``.

        Raises:
            CertiNextAPIError: On an API error during any state action.
            ValueError: If the order is in ``pending-csr`` and no CSR was provided.
        """
        prev = self._order.status
        self._order.refresh()
        current = self._order.status

        if current != prev:
            self._emit("status_change", prev, current)

        if current in _WORKFLOW_TERMINAL:
            if current == "issued":
                self._emit("issued", self._order)
            return "complete"

        if current == "pending-agreement":
            try:
                self._order.accept_agreement(self._signer_name, self._signer_place)
                self._order.refresh()
                if self._order.status != current:
                    self._emit("status_change", current, self._order.status)
            except CertiNextAPIError as exc:
                # Not raised: the order may still advance on its own, and the
                # next advance() refreshes and tries again. But a refusal that
                # never clears (auth, permissions) must be visible, not left
                # at debug while the workflow polls to its timeout (R2b finding 11).
                log.warning(
                    "accept_agreement returned HTTP error - order may advance on its own",
                    status_code=exc.status_code, order_id=self._order.order_id,
                )
            return "accepted-agreement"

        if current == "pending-csr":
            if not csr.strip():
                raise ValueError(
                    f"Order {self._order.order_id!r} is in pending-csr "
                    "but no CSR was provided to advance()"
                )
            self._order.submit_csr(csr)
            self._order.refresh()
            if self._order.status != current:
                self._emit("status_change", current, self._order.status)
            return "submitted-csr"

        if current == "pending-dcv":
            challenges: list[DcvChallenge] = []
            try:
                challenges = self._order.get_dcv()
            except CertiNextAPIError as exc:
                log.debug(
                    "get_dcv returned HTTP error",
                    status_code=exc.status_code, order_id=self._order.order_id,
                )
            if challenges:
                self._emit("dcv_available", challenges)
            if self._auto_verify_dcv:
                for c in challenges:
                    if c.domain and c.method:
                        try:
                            self._order.verify_dcv(c.domain, c.method)
                        except CertiNextAPIError as exc:
                            log.debug(
                                "verify_dcv returned HTTP error",
                                status_code=exc.status_code, domain=c.domain, order_id=self._order.order_id,
                            )
                self._order.refresh()
                if self._order.status != current:
                    self._emit("status_change", current, self._order.status)
                return "triggered-dcv"
            return "dcv-pending"

        self._emit("poll", self._order)
        return "waiting"

    def poll(self, wait: int = 300, interval: int = 5) -> bool:
        """Poll the order by calling :meth:`advance` repeatedly until terminal.

        Calls :meth:`advance` immediately on entry (no initial sleep), then
        sleeps ``interval`` seconds between subsequent calls. Returns as soon
        as the order reaches a terminal status or the deadline passes.

        Args:
            wait: Maximum seconds to wait before returning ``False``.
            interval: Seconds between :meth:`advance` calls.

        Returns:
            ``True`` if the order reached ``issued``, ``False`` if the
            deadline was reached before a terminal status.

        Raises:
            CertiNextAPIError: On an unrecoverable API error during polling.
        """
        deadline = time.monotonic() + wait
        while not self.is_terminal:
            self.advance()
            if self.is_terminal:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(interval, remaining))
        return self.is_complete

    def verify_dcv(self) -> None:
        """Manually trigger DCV verification for all pending challenges.

        Fetches the current DCV challenges and calls
        :meth:`~SslOrder.verify_dcv` for each. Use this when
        ``auto_verify_dcv=False`` — publish your DNS records first, then
        call this method, then resume :meth:`poll`.

        Raises:
            CertiNextAPIError: On an API error during verification.
        """
        challenges: list[DcvChallenge] = []
        try:
            challenges = self._order.get_dcv()
        except CertiNextAPIError:
            pass
        for c in challenges:
            if c.domain and c.method:
                self._order.verify_dcv(c.domain, c.method)
        self._order.refresh()

    def download(self, *, retries: int = 5, retry_delay: int = 5) -> str:
        """Download the issued certificate as a PEM string.

        Retries on HTTP 422 (certificate file not yet ready after issuance)
        up to ``retries`` times, waiting ``retry_delay`` seconds between
        attempts.

        Args:
            retries: Maximum number of download attempts (default 5).
            retry_delay: Seconds between retries (default 5).

        Returns:
            PEM-encoded certificate string.

        Raises:
            CertiNextAPIError: If all attempts fail.
        """
        for attempt in range(1, retries + 1):
            try:
                return self._order.download_certificate_pem()
            except CertiNextAPIError as exc:
                if exc.status_code == 422 and attempt < retries:
                    log.debug(
                        "Certificate not ready yet, retrying",
                        retry_delay=retry_delay, attempt=attempt, retries=retries,
                    )
                    time.sleep(retry_delay)
                else:
                    raise
        raise AssertionError("unreachable")  # pragma: no cover

    def download_chain(self, *, retries: int = 5, retry_delay: int = 5) -> str:
        """Download the issued certificate as a leaf-first PEM fullchain.

        Behaves like :meth:`download` (same HTTP 422 "not ready yet" retry
        loop) but returns :meth:`CertificateDownload.as_pem_chain` — the
        end-entity certificate followed by its intermediates, normalised to a
        single trailing newline. Prefer this over :meth:`download` when you
        need a deterministically ordered ``fullchain``.

        Args:
            retries: Maximum number of download attempts (default 5).
            retry_delay: Seconds between retries (default 5).

        Returns:
            Leaf-first PEM fullchain string.

        Raises:
            CertiNextAPIError: If all attempts fail.
        """
        for attempt in range(1, retries + 1):
            try:
                return self._order.download_certificate().as_pem_chain()
            except CertiNextAPIError as exc:
                if exc.status_code == 422 and attempt < retries:
                    log.debug(
                        "Certificate not ready yet, retrying",
                        retry_delay=retry_delay, attempt=attempt, retries=retries,
                    )
                    time.sleep(retry_delay)
                else:
                    raise
        raise AssertionError("unreachable")  # pragma: no cover

    # --- High-level API ---

    def run(self, csr: str = "", *, wait: int = 300) -> str:
        """Run the complete workflow and return the issued PEM certificate.

        Calls :meth:`submit_csr` (``force=True``) to attempt an upfront CSR
        submission, then :meth:`poll` to drive the order to issuance, then
        :meth:`download` to retrieve the certificate.

        Args:
            csr: PEM-encoded CSR. Required unless the CSR was already
                submitted at order creation time.
            wait: Maximum seconds to wait for issuance.

        Returns:
            PEM-encoded certificate string.

        Raises:
            CertiNextTimeoutError: If the order does not reach ``issued``
                within ``wait`` seconds. :attr:`CertiNextTimeoutError.order_id`
                can be used to resume with
                :meth:`~certinext.ssl_certificates.SslAccessor.get`.
            CertiNextAPIError: On an unrecoverable API error.
            ValueError: If the order reaches ``pending-csr`` and no CSR
                was provided.
        """
        self.submit_csr(csr, force=True)
        if not self.poll(wait=wait):
            raise CertiNextTimeoutError(self._order.order_id, wait)
        return self.download()
