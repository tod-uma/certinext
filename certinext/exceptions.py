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

"""CertiNext exception classes."""

import re
from datetime import datetime
from typing import Any, Literal, Optional

import httpx

#: Response header carrying the vendor's ID for one API call. CertiNext
#: support asks for it to trace a request in their logs (#45). Unrelated to
#: our own per-run ``correlation_id`` log field (ADR 0011).
_VENDOR_CORRELATION_HEADER = "x-correlation-id"

#: Longest body text quoted in a :class:`CertiNextAPIError` message when the
#: body has no recognised error field. A proxy's HTML error page or a large
#: JSON body would otherwise land whole in every log line (#47).
_MAX_BODY_CHARS = 500


def _vendor_correlation_id(response: httpx.Response | None) -> str | None:
    """Return the vendor's ``x-correlation-id`` header from a response.

    Args:
        response: The HTTP response, or None.

    Returns:
        The header value, or None when there is no response or no header.
    """
    if response is None:
        return None
    return response.headers.get(_VENDOR_CORRELATION_HEADER) or None


def _redirect_target(response: httpx.Response | None) -> str | None:
    """Return where a 3xx response pointed, without its query or fragment.

    The client never follows redirects (ADR 0035), so the ``Location``
    header is the only clue to why a request "failed" with a 3xx. The query
    and fragment are dropped because a redirect URL can carry tokens.

    Args:
        response: The HTTP response, or None.

    Returns:
        ``scheme://host/path`` (or the relative path) from ``Location``, or
        None when there is no response, it isn't a 3xx, or it has no
        ``Location`` header.
    """
    if response is None or not 300 <= response.status_code < 400:
        return None
    location = response.headers.get("location")
    if not location:
        return None
    return location.split("#", 1)[0].split("?", 1)[0] or None


def _truncate(text: str, limit: int = _MAX_BODY_CHARS) -> str:
    """Shorten ``text`` to ``limit`` characters, saying how much was cut.

    Args:
        text: The text to shorten.
        limit: Maximum characters kept.

    Returns:
        ``text`` unchanged when it fits; otherwise its first ``limit``
        characters followed by ``... (N more chars)``.
    """
    if len(text) <= limit:
        return text
    return f"{text[:limit]}... ({len(text) - limit} more chars)"


class CertiNextAPIError(Exception):
    """An HTTP error response from the CertiNext API.

    Subclasses plain :class:`Exception` — deliberately *not* the transport
    library's error type (it subclassed ``requests.HTTPError`` before 1.0),
    so the exception contract survives transport changes. Catch
    ``CertiNextAPIError`` for API-level errors and ``httpx.HTTPError`` for
    transport-level failures (timeouts, connection errors).

    The API returns RFC 7807 ``application/problem+json`` bodies. When the
    response is parsed JSON, ``__str__`` extracts the ``detail`` field for a
    human-readable message, and :attr:`ems_code` and :attr:`field_errors`
    expose the structured diagnostic fields. When the body has none of the
    known message fields, the message quotes at most 500 characters of it;
    :attr:`body` always holds the whole value. When the response carried the
    vendor's ``x-correlation-id`` header, the message ends with it, so it can
    be given to CertiNext support (:attr:`vendor_correlation_id`).

    Attributes:
        status_code: The HTTP status code (e.g. 422).
        body: Parsed JSON response body as a dict, or raw text if the
            response was not valid JSON.
        response: The underlying :class:`httpx.Response`, when available
            (``None`` for exceptions constructed outside the client).
    """

    def __init__(
        self,
        status_code: int,
        body: dict[str, Any] | str,
        *args: Any,
        response: Optional["httpx.Response"] = None,
    ) -> None:
        """
        Args:
            status_code: The HTTP status code returned by the API.
            body: Parsed JSON response body, or raw response text.
            *args: Forwarded to :class:`Exception`.
            response: The originating HTTP response, for callers that need
                headers or other response metadata.
        """
        self.status_code = status_code
        self.body = body
        self.response = response
        super().__init__(*args)

    def __str__(self) -> str:
        """Return a string with the status code and the most useful error message available.

        Checks RFC 7807 fields (``detail``, ``title``) first, then Spring Boot
        fields (``error``, ``message``). Appends ``path`` when present so
        404/405 responses identify the missing endpoint. Falls back to the
        body itself, capped at 500 characters. A 3xx names its ``Location``
        (query and fragment dropped), since the client never follows
        redirects. Ends with the vendor's correlation ID when the response
        had one.
        """
        if isinstance(self.body, dict):
            message = (
                self.body.get("detail")
                or self.body.get("title")
                or self.body.get("message")
                or self.body.get("error")
                or _truncate(str(self.body))
            )
            path = self.body.get("path")
            if path:
                message = f"{message} ({path})"
        else:
            message = _truncate(str(self.body))
        target = _redirect_target(self.response)
        if target:
            message = f"{message} (redirect to {target}, not followed)".lstrip()
        vendor_id = self.vendor_correlation_id
        if vendor_id:
            message = f"{message} [{_VENDOR_CORRELATION_HEADER}: {vendor_id}]"
        return f"HTTP {self.status_code}: {message}"

    @property
    def vendor_correlation_id(self) -> str | None:
        """Return the vendor's ``x-correlation-id`` for the failed call, or None.

        CertiNext support uses this ID to find the request in their logs.
        None when the exception has no :attr:`response` or the response did
        not carry the header. It is not our per-run ``correlation_id`` log
        field.
        """
        return _vendor_correlation_id(self.response)

    @property
    def ems_code(self) -> str | None:
        """Return the EMS error code from the response body, or None.

        Searches the RFC 7807 ``detail`` field first, then the ``type`` URL.
        Matches codes of the form ``EMS-NNN`` or ``EMS-WORD-NNN``.
        """
        if not isinstance(self.body, dict):
            return None
        for field in ("detail", "type"):
            value = self.body.get(field)
            if isinstance(value, str):
                m = re.search(r'\b(EMS-[A-Z0-9]+(?:-[A-Z0-9]+)*)', value)
                if m:
                    return m.group(1)
        return None

    @property
    def field_errors(self) -> list[dict[str, str]]:
        """Return field-level validation errors from the RFC 7807 ``errors`` array.

        Returns an empty list when the body is not JSON or contains no ``errors`` key.
        """
        if not isinstance(self.body, dict):
            return []
        errors = self.body.get("errors", [])
        return errors if isinstance(errors, list) else []


class CertiNextNotFoundError(CertiNextAPIError):
    """Raised when the API returns 404 Not Found.

    The requested resource (domain, order, certificate, etc.) does not exist
    or the caller's account does not have access to it.
    """


class CertiNextRateLimitError(CertiNextAPIError):
    """Raised when the API returns 429 Too Many Requests.

    The API includes a ``Retry-After`` response header when rate-limiting.

    Attributes:
        retry_after: Seconds to wait before retrying, taken from the
            ``Retry-After`` response header. ``None`` if the header was absent
            or could not be parsed as a number.
    """

    def __init__(
        self,
        status_code: int,
        body: dict[str, Any] | str,
        *args: Any,
        retry_after: float | None = None,
        response: Optional["httpx.Response"] = None,
    ) -> None:
        """
        Args:
            status_code: HTTP status code (429).
            body: Parsed JSON or raw response text.
            retry_after: Value of the ``Retry-After`` response header in seconds.
            response: Forwarded to :class:`CertiNextAPIError`.
            *args: Forwarded to :class:`CertiNextAPIError`.
        """
        self.retry_after = retry_after
        super().__init__(status_code, body, *args, response=response)


#: HTTP statuses that mean CertiNext (or its gateway) is down or overloaded,
#: not that the request was wrong. Worth retrying later.
TRANSIENT_STATUS_CODES = frozenset({502, 503, 504})


class CertiNextAuthError(RuntimeError):
    """Raised when the OAuth token endpoint refuses or fails a token request.

    Subclasses :exc:`RuntimeError`, which the token fetch raised before
    1.4.0rc9, so existing ``except RuntimeError`` handlers keep working. The
    message is unchanged too (status, URL and raw body); the healthcheck
    classifies auth failures by matching it.

    It is deliberately *not* a :class:`CertiNextAPIError`: handlers that
    catch API errors to degrade one feature must opt in to token failures,
    since a failed token request affects every later call, not one.

    Attributes:
        status_code: The token endpoint's HTTP status.
        reason: Its reason phrase (e.g. ``"Bad Gateway"``).
        body: The parsed JSON object or the raw response text, if supplied.
            Scrub a copy before logging because the endpoint may echo request
            details. When a 2xx token response is rejected (no usable
            ``access_token``, or an invalid ``expires_in``), its
            ``access_token``, ``refresh_token`` and ``id_token`` values are
            already replaced by ``"[REDACTED]"``. A cached failure shares this
            exception with other callers.
    """

    def __init__(
        self, message: str, status_code: int, reason: str = "", *, body: dict[str, Any] | str | None = None
    ) -> None:
        """
        Args:
            message: The full error message.
            status_code: The HTTP status the token endpoint returned.
            reason: The HTTP reason phrase.
            body: The token endpoint's response body.
        """
        self.status_code = status_code
        self.reason = reason
        self.body = body
        super().__init__(message)

    @property
    def transient(self) -> bool:
        """Whether the status means the service is down or overloaded (502/503/504)."""
        return self.status_code in TRANSIENT_STATUS_CODES

    @property
    def summary(self) -> str:
        """One line without the response body, e.g. ``"token request: 502 Bad Gateway"``."""
        return f"token request: {self.status_code} {self.reason}".rstrip()


class CertiNextTimeoutError(TimeoutError):
    """Raised when polling for order issuance exceeds the configured wait limit.

    Subclasses the built-in :exc:`TimeoutError` so callers can catch it
    with either ``CertiNextTimeoutError`` or the standard ``TimeoutError``.

    Attributes:
        order_id: The order that did not issue in time. Pass this value to
            ``--order-id`` (or :meth:`~certinext.ssl_certificates.SslAccessor.get`)
            to resume polling.
        wait: The wait limit in seconds that was exceeded.
    """

    def __init__(self, order_id: str | None, wait: int) -> None:
        """
        Args:
            order_id: The order ID that timed out.
            wait: The wait limit in seconds that was exceeded.
        """
        self.order_id = order_id
        self.wait = wait
        super().__init__(
            f"Order {order_id!r} did not reach 'issued' status within {wait}s"
        )


class CertiNextConflictError(CertiNextAPIError):
    """Raised when the API returns 409 Conflict.

    Occurs for duplicate resource creation, most commonly when registering a
    domain that already exists (EMS-DOMAIN-002 or EMS-DOMAIN-101).

    Attributes:
        existing_domain_id: The ID of the pre-existing domain, if the API
            included ``existingDomainId`` in the response body (EMS-DOMAIN-101).
            ``None`` when not present.
    """

    @property
    def existing_domain_id(self) -> str | None:
        """Return the pre-existing domain's ID from the response body, if present."""
        if isinstance(self.body, dict):
            return self.body.get("existingDomainId")
        return None


class CertiNextCreateTimeoutError(httpx.ReadTimeout):
    """Raised when a certificate-creation POST gets no response in time.

    The request reached the server, so the order **may already exist** — the
    vendor can create (and even issue) it after the client stops waiting.
    Re-sending the same CSR then fails as a duplicate (EMS-1099). Look the
    order up instead: :meth:`~certinext.ssl_certificates.SslAccessor.find_created_orders`
    lists candidates, and
    :meth:`~certinext.ssl_certificates.SslAccessor.recover_timed_out_create`
    adopts exactly one match. Neither runs automatically.

    Subclasses :class:`httpx.ReadTimeout`, so existing ``except
    httpx.ReadTimeout`` / ``httpx.TimeoutException`` / ``httpx.HTTPError``
    handlers still catch it.

    Attributes:
        common_name: The primary domain (CN) the order was created for.
        sent_at: Timezone-aware UTC time just before the POST was sent.
        product_variant: The ``productVariant`` of the request, if known.
    """

    def __init__(
        self,
        common_name: str,
        sent_at: datetime,
        product_variant: str | None = None,
        *,
        request: Optional["httpx.Request"] = None,
    ) -> None:
        """
        Args:
            common_name: The primary domain (CN) of the timed-out order.
            sent_at: Timezone-aware UTC time just before the POST was sent.
            product_variant: The request's ``productVariant``, if known.
            request: The timed-out :class:`httpx.Request`, if available.
        """
        self.common_name = common_name
        self.sent_at = sent_at
        self.product_variant = product_variant
        super().__init__(
            f"No response to the certificate order for {common_name!r} (sent "
            f"{sent_at.isoformat()}); the order may still have been created. Look it "
            "up with SslAccessor.find_created_orders() or recover_timed_out_create() "
            "rather than re-sending the CSR.",
            request=request,
        )


class CertiNextOrderRecoveryError(LookupError):
    """Raised when a timed-out order cannot be identified unambiguously.

    Attributes:
        common_name: The CN that was searched for.
        candidates: Order numbers that matched (empty when none did). More
            than one means the caller must choose; this library never guesses.
    """

    def __init__(self, common_name: str, candidates: list[str]) -> None:
        """
        Args:
            common_name: The CN that was searched for.
            candidates: Matching order numbers (possibly empty).
        """
        self.common_name = common_name
        self.candidates = candidates
        if candidates:
            detail = f"{len(candidates)} candidate orders: {', '.join(candidates)}; choose one by order number"
        else:
            detail = "no order was found (the vendor may not have created it)"
        super().__init__(f"Could not recover the order for {common_name!r}: {detail}")


class CertiNextSecretFileError(ValueError):
    """Raised when a client-secret file is missing, unreadable, unsafe or empty.

    A configured secret file that cannot be used is a configuration error,
    so this subclasses :exc:`ValueError`. It never falls through to a
    lower-precedence credential source: a path that was set but is broken
    fails closed rather than quietly authenticating with something else.

    The message names the path and the problem, never the file's content.

    Attributes:
        path: The configured path, as given.
    """

    def __init__(self, path: str, problem: str) -> None:
        """
        Args:
            path: The configured path, as given.
            problem: What is wrong with it, e.g. ``"file not found"``.
        """
        self.path = path
        super().__init__(f"Client secret file {path!r}: {problem}")


IncompleteReason = Literal["short_of_total", "repeated_page", "unexpected_envelope"]
"""Why a strict v3 list walk was judged incomplete; see :class:`CertiNextIncompleteListError`."""


class CertiNextIncompleteListError(RuntimeError):
    """Raised when a v3 list walk run with ``require_complete=True`` stops early.

    A default (non-strict) walk logs the same conditions and returns the rows
    it got. A strict walk raises instead, so a caller that advances a
    checkpoint never treats a partial list as the whole list. The rows already
    fetched are discarded.

    ``reason`` keeps three different signals apart:

    - ``"short_of_total"``: an empty page ended the walk with fewer rows than
      the server's ``totalResults``. The total is advisory, so this can be a
      stale total (rows removed during the walk) as well as a server fault.
    - ``"repeated_page"``: the server returned the previous page again before
      the total was reached, or when it sent no total at all. This is
      detected from the rows themselves, independent of the total.
    - ``"unexpected_envelope"``: a 200 response in an unexpected shape (not a
      list or a dict, or a dict whose list key is missing or does not hold a
      list) ended the walk before the total
      was reached, or when no total had been sent. A changed envelope is not
      proof the list is empty.

    A repeated page or an unexpected envelope after the total has been
    reached is a normal end and does not raise.

    Attributes:
        path: The API path that was being walked.
        reason: ``"short_of_total"``, ``"repeated_page"`` or ``"unexpected_envelope"``.
        rows_seen: Rows received before the walk stopped.
        total: The server's ``totalResults``, or None when it sent none.
        pages: The page number the walk stopped on.
    """

    def __init__(self, path: str, reason: IncompleteReason, rows_seen: int, total: int | None, pages: int) -> None:
        """
        Args:
            path: The API path that was being walked.
            reason: ``"short_of_total"``, ``"repeated_page"`` or ``"unexpected_envelope"``.
            rows_seen: Rows received before the walk stopped.
            total: The server's ``totalResults``, or None.
            pages: The page number the walk stopped on.
        """
        self.path = path
        self.reason = reason
        self.rows_seen = rows_seen
        self.total = total
        self.pages = pages
        of_total = f" of {total}" if total is not None else " (no total reported)"
        super().__init__(f"Incomplete list walk of {path} ({reason}): got {rows_seen} rows{of_total} by page {pages}")
