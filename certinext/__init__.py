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

"""CertiNext API client library.

Typical usage::

    import certinext

    sess = certinext.session(
        client_id="YOUR_ACCOUNT_NUMBER",
        client_secret="YOUR_CLIENT_SECRET",
    )

    for domain in sess.domain.get_list():
        print(domain)

Known API limitations (vendor bugs, pending fix):
    - The ``search`` parameter to :meth:`~certinext.domains.DomainAccessor.get_list`
      is partially fixed (re-tested 2026-06-05): exact FQDN matches now work, but
      substring searches (values without ``"."``) return 0 results. Use ``pattern``
      for client-side filtering.
    - Passing both ``domain_status`` and ``dcv_status`` to
      :meth:`~certinext.domains.DomainAccessor.get_list` returns a 400 error.
      :meth:`~certinext.domains.DomainAccessor.get_pending_dcv` works around this
      by fetching all domains and filtering client-side.

Errors:
    All API errors raise a subclass of :class:`CertiNextAPIError` (a plain
    :class:`Exception` — deliberately independent of the HTTP transport
    library; transport-level failures raise :class:`httpx.HTTPError`
    instead). Typed subclasses are raised for
    specific status codes: :class:`CertiNextNotFoundError` (404),
    :class:`CertiNextConflictError` (409), and :class:`CertiNextRateLimitError`
    (429). All carry ``.status_code`` (int) and ``.body`` (dict or str). When
    the body is RFC 7807 JSON, ``.ems_code`` extracts the ``EMS-xxx`` code and
    ``.field_errors`` surfaces the ``errors`` array.

    A failed OAuth token request raises :class:`CertiNextAuthError` (a
    :class:`RuntimeError`, not an API error) with ``.status_code`` and
    ``.transient`` (502/503/504). The token request alone is retried twice
    on a transport error or a transient status. API calls are not retried
    unless the session has a :class:`RetryPolicy`, and then only reads
    (429 and 502/503/504 by default; ADR 0025).
"""

import os
import sys
import warnings

from ._secret_file import read_secret_file
from ._tls import ProxySpec, VerifySpec
from .accounts import (
    AccountAccessor,
    AccountInfo,
    BusinessCategory,
    CaLevelValidation,
    Group,
    Organization,
    OrgCaValidation,
)
from .api_credentials import ApiCredential, ApiCredentialAccessor
from .audit import AuditAccessor, AuditLogEntry
from .catalog import CatalogAccessor, CustomField, Product, ProductCategory
from .client import CertiNextClient, TimeoutSpec
from .csr import CsrInfo
from .domains import (
    VALID_DCV_METHODS,
    CaStatus,
    CertificateAuthority,
    DcvInfo,
    DcvMethod,
    DcvOption,
    DcvStatus,
    DcvVerifyResult,
    Domain,
    DomainAccessor,
    DomainStatus,
    filter_needs_dcv,
)
from .exceptions import (
    CertiNextAPIError,
    CertiNextAuthError,
    CertiNextConflictError,
    CertiNextCreateTimeoutError,
    CertiNextIncompleteListError,
    CertiNextNotFoundError,
    CertiNextOrderRecoveryError,
    CertiNextRateLimitError,
    CertiNextSecretFileError,
    CertiNextTimeoutError,
)
from .ledger import LedgerAccessor, LedgerRecord
from .models.dcv_attempts import SSLCOM_LATEST, DcvAttempt, DcvAttemptSummary, DcvDiagnostics
from .orders import CertificateStatus, OrderAccessor, OrderRecord
from .retry import DEFAULT_RETRY_STATUSES, RetryPolicy
from .session import CertiNextSession
from .ssl_certificates import (
    CertificateDownload,
    DcvChallenge,
    OrderWorkflow,
    ReissueMode,
    SslAccessor,
    SslOrder,
    SslOrderStatus,
)
from .users import CustomRole, GroupMember, RoleDetail, RolePermission, User, UserAccessor, UserDetail
from .v3_orders import V3CertificateInfo, V3IssuerCA, V3Order, V3OrderAccessor, V3OrderDetail, V3Requestor

# Python 3.10 is deprecated (ADR 0027): still supported and tested, but it will
# be dropped when one of the ADR's triggers fires. FutureWarning, not
# DeprecationWarning, because the latter is hidden by default outside __main__,
# and the people who need to see this run scheduled jobs, not test suites.
if sys.version_info < (3, 11):  # pragma: no cover - exercised by the 3.10 CI job
    warnings.warn(
        "certinext support for Python 3.10 is deprecated and will be removed in a future "
        "release; upgrade to Python 3.11 or newer.",
        FutureWarning,
        stacklevel=2,
    )

BASE_URL: str = "https://us-api.certinext.io"
"""Base URL for the CertiNext US production environment."""

TOKEN_URL: str = "https://us-api.certinext.io/oauth/token"
"""OAuth 2.0 token endpoint for the CertiNext US production environment."""

SANDBOX_BASE_URL: str = "https://sandbox-us-api.certinext.io"
"""Base URL for the CertiNext US sandbox environment."""

SANDBOX_TOKEN_URL: str = "https://sandbox-us-api.certinext.io/oauth/token"
"""OAuth 2.0 token endpoint for the CertiNext US sandbox environment."""

KNOWN_API_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("Production - US", BASE_URL),
    ("Production - India", "https://api.certinext.io"),
    ("QA", "https://qa-api.certinext.io"),
    ("Demo", "https://demo-api.certinext.io"),
)
"""Known CERTInext REST API endpoints as ``(label, base_url)`` pairs, taken from
the certinext-v2 OpenAPI ``servers`` list
(``https://<host>/v3/api-docs/certinext-v2``). ``certinext-setup-defaults``
presents these as a menu. The token endpoint for each is
``<base_url>/oauth/token``; the US sandbox is selected via the ``sandbox`` flag
rather than listed here. ``https://api.certinext.io`` is the India (global)
production region."""


def session(
    base_url: str = "",
    token_url: str = "",
    client_id: str = "",
    client_secret: str = "",
    scope: str = "",
    sandbox: bool = False,
    timeout: TimeoutSpec | None = None,
    create_timeout: TimeoutSpec | None = None,
    client_secret_file: str | os.PathLike[str] | None = None,
    retry: RetryPolicy | None = None,
    *,
    proxy: ProxySpec | None = None,
    verify: VerifySpec | None = None,
) -> CertiNextSession:
    """Create and return a new `CertiNextSession`.

    This is the recommended entry point for the library. The session obtains
    and caches an OAuth 2.0 bearer token automatically.

    When ``sandbox=True`` the sandbox endpoints are used by default — you do
    not need to pass explicit ``base_url`` / ``token_url`` values.  Explicit
    URL arguments always take precedence over the ``sandbox`` flag.

    Args:
        base_url: CertiNext API base URL. Defaults to the US production
            endpoint, or the US sandbox endpoint when ``sandbox=True``.
        token_url: OAuth 2.0 token endpoint URL. Defaults to
            ``<base_url>/oauth/token`` when ``base_url`` is given, otherwise
            to the production (or sandbox) token endpoint.
        client_id: Your CertiNext account number (used as the OAuth client ID).
        client_secret: OAuth client secret generated in the CertiNext portal
            under Integrations → APIs → OAuth mode.
        scope: Optional OAuth scope string. Leave empty if not required.
        sandbox: When ``True``, connect to the sandbox environment and default
            ``base_url`` / ``token_url`` to the sandbox endpoints.
        timeout: Default request timeout — an :class:`httpx.Timeout` or
            seconds. Default: 10s connect, 60s read.
        create_timeout: Timeout for certificate creation only. Default: 10s
            connect, 180s read, because the vendor can take over a minute to
            answer while still creating the order.
        client_secret_file: Path to a file holding the client secret, used
            instead of ``client_secret`` (ADR 0024). On POSIX the file must
            not be world-readable or world-writable; its trailing newline is
            stripped. Read once, here.
        retry: Retry policy for reads (GETs), or None (the default) to raise
            on the first failure. ``retry=RetryPolicy()`` retries 429 and
            502/503/504 up to three tries, honouring ``Retry-After``. Writes
            are never retried. See :class:`RetryPolicy` (ADR 0025).
        proxy: Proxy URL (``"http://proxy.example.edu:3128"``) for every
            request, the token request included. Overrides the environment's
            proxy settings, ``NO_PROXY`` too. None (the default) keeps them.
        verify: TLS trust: an :class:`ssl.SSLContext` or a CA bundle path.
            Wins over ``SSL_CERT_FILE``/``SSL_CERT_DIR``. None (the default)
            honours those when they name something that exists; one naming a
            missing path (Splunk 10.2 exports such an ``SSL_CERT_FILE``) is
            ignored with one WARNING and the bundled ``certifi`` store is
            used (ADR 0034).

    Returns:
        A configured `CertiNextSession` ready to make API calls.

    Raises:
        ValueError: If both ``client_secret`` and ``client_secret_file`` are
            given.
        CertiNextSecretFileError: If ``client_secret_file`` is missing,
            unreadable, unsafe or empty.
        FileNotFoundError: If ``verify`` is a CA bundle path that does not
            exist.
    """
    if client_secret_file is not None and os.fspath(client_secret_file).strip():
        if client_secret:
            raise ValueError("pass client_secret or client_secret_file, not both")
        client_secret = read_secret_file(client_secret_file)
    resolved_base = base_url or (SANDBOX_BASE_URL if sandbox else BASE_URL)
    if token_url:
        resolved_token = token_url
    elif base_url:
        # Every CertiNext deployment serves its token at <base>/oauth/token;
        # falling back to the production endpoint would send a custom host's
        # credentials to the wrong deployment (R2b finding 7).
        resolved_token = f"{base_url.rstrip('/')}/oauth/token"
    else:
        resolved_token = SANDBOX_TOKEN_URL if sandbox else TOKEN_URL
    return CertiNextSession(
        resolved_base, resolved_token, client_id, client_secret, scope, sandbox,
        timeout=timeout, create_timeout=create_timeout, retry=retry,
        proxy=proxy, verify=verify,
    )


__all__ = [
    "session",
    "BASE_URL",
    "TOKEN_URL",
    "SANDBOX_BASE_URL",
    "SANDBOX_TOKEN_URL",
    "KNOWN_API_ENDPOINTS",
    # CSR parsing
    "CsrInfo",
    # Exceptions
    "CertiNextAPIError",
    "CertiNextAuthError",
    "CertiNextConflictError",
    "CertiNextNotFoundError",
    "CertiNextRateLimitError",
    "CertiNextSecretFileError",
    "CertiNextTimeoutError",
    "CertiNextCreateTimeoutError",
    "CertiNextOrderRecoveryError",
    "CertiNextIncompleteListError",
    # Core
    "CertiNextClient",
    "TimeoutSpec",
    "CertiNextSession",
    "RetryPolicy",
    "DEFAULT_RETRY_STATUSES",
    # Accounts
    "AccountAccessor",
    "AccountInfo",
    "BusinessCategory",
    "CaLevelValidation",
    "Group",
    "Organization",
    "OrgCaValidation",
    # Catalog
    "CatalogAccessor",
    "CustomField",
    "Product",
    "ProductCategory",
    # Domains
    "Domain",
    "DomainAccessor",
    "DcvInfo",
    "DcvOption",
    "filter_needs_dcv",
    "CaStatus",
    "CertificateAuthority",
    "DcvMethod",
    "DcvStatus",
    "DcvVerifyResult",
    "DomainStatus",
    "VALID_DCV_METHODS",
    "DcvAttempt",
    "DcvAttemptSummary",
    "DcvDiagnostics",
    "SSLCOM_LATEST",
    # Ledger
    "LedgerAccessor",
    "LedgerRecord",
    # Orders
    "CertificateStatus",
    "OrderAccessor",
    "OrderRecord",
    # SSL/TLS Certificates
    "CertificateDownload",
    "DcvChallenge",
    "OrderWorkflow",
    "ReissueMode",
    "SslAccessor",
    "SslOrder",
    "SslOrderStatus",
    # v3 CLM (read-only)
    "ApiCredential",
    "ApiCredentialAccessor",
    "AuditAccessor",
    "AuditLogEntry",
    "CustomRole",
    "GroupMember",
    "RoleDetail",
    "RolePermission",
    "User",
    "UserAccessor",
    "UserDetail",
    "V3CertificateInfo",
    "V3IssuerCA",
    "V3Order",
    "V3OrderAccessor",
    "V3OrderDetail",
    "V3Requestor",
]
