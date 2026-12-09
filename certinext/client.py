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

from collections.abc import Callable
from typing import Any, TypeVar, cast
from urllib.parse import urlsplit

import httpx

from ._log import get_logger
from ._tls import ProxySpec, VerifySpec, resolve_verify
from .auth import OAuth2ClientCredentials
from .exceptions import (
    CertiNextAPIError,
    CertiNextConflictError,
    CertiNextNotFoundError,
    CertiNextRateLimitError,
    _vendor_correlation_id,
)
from .retry import RetryPolicy, retry_after_seconds

#: Timeouts for API requests. The old ``requests`` implementation had no
#: timeout at all, so any finite value is stricter. The read timeout is
#: generous because report/list endpoints can be slow server-side.
_TIMEOUT = httpx.Timeout(10.0, read=60.0)

#: Read timeout for certificate creation (``POST /ssl-certificates``). The
#: vendor can take over a minute to answer it while still creating (and even
#: issuing) the order — observed in the sandbox on 2026-11-06 — so it gets a
#: longer limit than every other call. Override with ``create_timeout=``.
_CREATE_TIMEOUT = httpx.Timeout(10.0, read=180.0)

_T = TypeVar("_T")

log = get_logger(__name__)

TimeoutSpec = httpx.Timeout | float
"""A timeout setting: an :class:`httpx.Timeout`, or seconds applied to every phase."""

_PATH_FORBIDDEN = frozenset("?#\\%;")


def _validate_endpoint(url: str, name: str) -> str:
    """Require an absolute HTTPS endpoint without query or fragment.

    A bare ``?`` or ``#`` is refused too, although :func:`urlsplit` reports
    an empty query or fragment for it: request paths are appended to
    ``base_url``, so ``https://host?`` would put every API path into the
    query string (ADR 0035).

    Args:
        url: The endpoint URL to check.
        name: The setting's name, used in the error message.

    Returns:
        ``url`` unchanged.

    Raises:
        ValueError: If the URL has surrounding whitespace or a control
            character, is not an absolute ``https`` URL with a host, or
            contains ``?`` or ``#``.
    """
    if url != url.strip() or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"{name} contains whitespace or a control character")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or "?" in url or "#" in url:
        raise ValueError(f"{name} must be an absolute HTTPS URL without query or fragment")
    return url


def _check_path(path: str) -> None:
    """Reject an API path that could leave the route it was built for.

    Paths are built by interpolating ids into f-strings, so an id carrying
    ``?``, ``#``, ``\\``, an empty segment or a ``.``/``..`` segment would
    add a query, drop the tail, or climb to another route. Query parameters
    always travel in ``params=``, so none of these is ever legitimate here.

    Args:
        path: API path relative to ``base_url``.

    Raises:
        ValueError: If the path has a forbidden character or segment, including
            encoded or matrix delimiters and control characters.
    """
    if not path.startswith("/"):
        raise ValueError("API path must start with /")
    if _PATH_FORBIDDEN & set(path) or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError(f"API path {path!r} contains a forbidden URL character")
    segments = path[1:].split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"API path {path!r} has an empty, '.' or '..' segment")


def path_segment(value: object) -> str:
    """Return ``value`` as a string that is safe to use as one URL path segment.

    The value is returned unchanged (no percent-encoding, so every id that
    worked before still reaches the server byte for byte); anything that is
    not a single opaque segment is rejected instead.

    Args:
        value: A caller-supplied id, e.g. an order id or role id.

    Returns:
        ``str(value)``.

    Raises:
        ValueError: If the value is empty, ``.`` or ``..``, or contains a URL
            delimiter, percent escape, whitespace or control character.
    """
    text = str(value)
    if (
        text in ("", ".", "..")
        or "/" in text
        or _PATH_FORBIDDEN & set(text)
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text)
    ):
        raise ValueError(f"{text!r} is not a valid id: it must be one opaque path segment")
    return text


def _as_timeout(value: TimeoutSpec | None, default: httpx.Timeout) -> httpx.Timeout:
    """Normalise a user-supplied timeout.

    Args:
        value: An :class:`httpx.Timeout`, a number of seconds, or ``None``.
        default: Returned when ``value`` is ``None``.

    Returns:
        The resolved :class:`httpx.Timeout`.
    """
    if value is None:
        return default
    return value if isinstance(value, httpx.Timeout) else httpx.Timeout(float(value))


def _log_response(resp: httpx.Response) -> None:
    """Log one API response at DEBUG with the vendor's correlation ID (#45).

    The CLI's always-on debug log (ADR 0011) then holds the ID of every
    call, so a request that succeeded but returned wrong data can be traced
    by CertiNext support without re-running it. Only the method, path and
    status are logged, never the query string, headers or body.

    Args:
        resp: The response to log.
    """
    try:
        request = resp.request
    except RuntimeError:  # a Response built without a request (tests)
        method, path = None, None
    else:
        method, path = request.method, request.url.path
    log.debug(
        "CertiNext API response",
        method=method,
        path=path,
        status=resp.status_code,
        vendor_correlation_id=_vendor_correlation_id(resp),
    )


def _bearer_token(resp: httpx.Response) -> str | None:
    """Return the bearer token a response's request was sent with.

    Lets a 401 invalidate only the token that was actually rejected, so one
    thread's 401 doesn't discard a token another thread just fetched.

    Args:
        resp: The HTTP response.

    Returns:
        The token, or None if the response carries no request (e.g. one
        built by hand in a test) or no bearer header.
    """
    try:
        header = resp.request.headers.get("Authorization", "")
    except RuntimeError:
        return None
    if not isinstance(header, str) or not header.startswith("Bearer "):
        return None
    return header.removeprefix("Bearer ")


class CertiNextClient:
    """Low-level HTTP client for the CertiNext REST API.

    Handles authentication automatically by delegating to
    `OAuth2ClientCredentials`. All requests include a Bearer token and
    JSON content-type headers. HTTP errors raise `CertiNextAPIError`.

    Every API request flows through this class (the single HTTP choke
    point); do not issue ad-hoc ``httpx`` calls elsewhere, so that a
    caching transport can wrap the client later without touching accessors
    (wishlist IDEA-006). The token endpoint in :mod:`certinext.auth` is the
    one allowed exception.

    Attributes:
        timeout: Default timeout applied to every request.
        create_timeout: Timeout for certificate creation
            (``POST /ssl-certificates``) only.
    """

    # Class-level defaults (overridden per instance in __init__) so that
    # MagicMock(spec=CertiNextClient) in callers' tests exposes them.
    timeout: httpx.Timeout = _TIMEOUT
    create_timeout: httpx.Timeout = _CREATE_TIMEOUT
    retry: RetryPolicy | None = None

    def __init__(
        self,
        base_url: str,
        token_url: str,
        client_id: str,
        client_secret: str,
        scope: str = "",
        timeout: TimeoutSpec | None = None,
        create_timeout: TimeoutSpec | None = None,
        retry: RetryPolicy | None = None,
        *,
        proxy: ProxySpec | None = None,
        verify: VerifySpec | None = None,
    ) -> None:
        """
        Args:
            base_url: CertiNext API base URL (e.g. ``https://us-api.certinext.io``).
            token_url: OAuth 2.0 token endpoint URL.
            client_id: OAuth client ID (your CertiNext account number).
            client_secret: OAuth client secret.
            scope: Optional OAuth scope string.
            timeout: Default timeout for every request — an
                :class:`httpx.Timeout` or seconds. Default: 10s connect, 60s read.
            create_timeout: Timeout for certificate creation only. Default:
                10s connect, 180s read (the vendor can be slow to answer).
            retry: Retry policy for :meth:`get` and :meth:`get_bytes`, or
                None (the default) to raise on the first failure. Writes are
                never retried. See :class:`~certinext.retry.RetryPolicy`.
            proxy: Proxy URL for every request, the token request included.
                Overrides the environment's proxy settings (``HTTPS_PROXY``
                and ``NO_PROXY`` alike); None keeps them.
            verify: TLS trust: an :class:`ssl.SSLContext` or a CA bundle
                path. Wins over ``SSL_CERT_FILE``/``SSL_CERT_DIR``. None
                honours those when they exist, and ignores one that names a
                missing path with a WARNING, using ``certifi`` (ADR 0034).

        Raises:
            FileNotFoundError: If *verify* is a CA bundle path that does
                not exist.
            IsADirectoryError: If *verify* names a directory, or *verify* is
                None and the selected ``SSL_CERT_FILE`` names an existing one.
            NotADirectoryError: If *verify* is None and the selected
                ``SSL_CERT_DIR`` names an existing non-directory.
            OSError: If the CA bundle (*verify*, or the selected
                ``SSL_CERT_FILE``) is a special file such as a FIFO
                (``EINVAL``), or the path can't be stat'ed for a reason
                other than not existing. See ADR 0034.
        """
        self.base_url = _validate_endpoint(base_url, "base_url").rstrip("/")
        _validate_endpoint(token_url, "token_url")
        # Resolved once, so a missing SSL_CERT_FILE warns once per client and
        # the token request trusts exactly what the API requests trust.
        resolved_verify = resolve_verify(verify)
        self._auth = OAuth2ClientCredentials(
            token_url,
            client_id,
            client_secret,
            scope,
            verify=resolved_verify,
            proxy=proxy,
        )
        self.timeout = _as_timeout(timeout, _TIMEOUT)
        self.create_timeout = _as_timeout(create_timeout, _CREATE_TIMEOUT)
        self.retry = retry
        # Do not allow a server response to change the destination of an
        # authenticated request without the caller selecting that route.
        # A 3xx raises CertiNextAPIError naming its Location (ADR 0035).
        self._session = httpx.Client(
            timeout=self.timeout,
            follow_redirects=False,
            verify=resolved_verify,
            proxy=proxy,
        )

    def close(self) -> None:
        """Release the HTTP connection pool owned by this client."""
        self._session.close()

    def __enter__(self) -> "CertiNextClient":
        """Return this client for a managed lifetime."""
        return self

    def __exit__(self, _exc_type: object, _exc_value: object, _traceback: object) -> None:
        """Close the HTTP connection pool when leaving a managed lifetime."""
        self.close()

    def _headers(self) -> dict[str, str]:
        """Build request headers with a fresh bearer token."""
        return {
            "Authorization": f"Bearer {self._auth.get_token()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _raise_api_error(self, resp: httpx.Response) -> None:
        """Raise a typed CertiNextAPIError subclass if the response has a non-2xx status.

        Parses the RFC 7807 ``application/problem+json`` body and raises the
        most specific exception type available:

        - :class:`~certinext.exceptions.CertiNextNotFoundError` for 404
        - :class:`~certinext.exceptions.CertiNextConflictError` for 409
        - :class:`~certinext.exceptions.CertiNextRateLimitError` for 429
          (with :attr:`~certinext.exceptions.CertiNextRateLimitError.retry_after`
          from the ``Retry-After`` header)
        - :class:`~certinext.exceptions.CertiNextAPIError` for all other errors

        Args:
            resp: The HTTP response to check.

        Raises:
            CertiNextAPIError: On a non-2xx response.
        """
        if 200 <= resp.status_code < 300:
            return
        try:
            payload = resp.json()
            body = payload if isinstance(payload, dict) else resp.text
        except (ValueError, RecursionError):
            body = resp.text

        status = resp.status_code
        if status == 404:
            raise CertiNextNotFoundError(status, body, response=resp)
        if status == 409:
            raise CertiNextConflictError(status, body, response=resp)
        if status == 429:
            raise CertiNextRateLimitError(status, body, retry_after=retry_after_seconds(resp), response=resp)
        raise CertiNextAPIError(status, body, response=resp)

    def _execute(self, make_request: Callable[[], httpx.Response]) -> httpx.Response:
        """Execute a request callable, retrying once with a fresh token on 401.

        If the server returns 401 (e.g. ``ACCESS_TOKEN_REVOKED`` when the token
        expires mid-poll), the cached token is invalidated and the request is
        retried once. If the retry also returns 401, the error propagates normally.

        No other retry or backoff happens here. Reads opt into
        :attr:`retry` (see :meth:`_retrying`); writes leave retries to
        callers and :class:`~certinext.orders.OrderWorkflow` deliberately.

        Args:
            make_request: Zero-argument callable that performs the HTTP request
                and returns the response. Called a second time on 401 after the
                token cache is cleared, so the callable must call
                ``self._headers()`` rather than capturing pre-built headers.

        Every response is logged at DEBUG with the vendor's
        ``x-correlation-id`` (see :func:`_log_response`).

        Returns:
            The HTTP response (from the original call or the retry).
        """
        resp = make_request()
        _log_response(resp)
        if resp.status_code == 401:
            self._auth.invalidate(_bearer_token(resp))
            resp = make_request()
            _log_response(resp)
        return resp

    def _retrying(self, call: Callable[[], _T]) -> _T:
        """Run one read, retrying it as :attr:`retry` allows (ADR 0025).

        Retries happen on the typed error, so the wait honours a 429's
        ``retry_after`` and a 5xx's ``Retry-After`` header alike. With no
        policy the first error propagates unchanged. Nothing sleeps after the
        final attempt.

        Args:
            call: Zero-argument callable performing a single read.

        Returns:
            Whatever ``call`` returns on its first successful attempt.

        Raises:
            CertiNextAPIError: The last attempt's error, when it is not
                retryable or the attempts are used up.
        """
        attempt = 1
        while True:
            try:
                return call()
            except CertiNextAPIError as exc:
                policy = self.retry
                wait = policy.wait_before_retry(exc, attempt) if policy is not None else None
                if policy is None or wait is None:
                    raise
                log.warning(
                    "CertiNext read failed; retrying",
                    status=exc.status_code,
                    attempt=attempt,
                    attempts=policy.attempts,
                    wait_seconds=wait,
                    vendor_correlation_id=exc.vendor_correlation_id,
                )
                policy.sleep(wait)
                attempt += 1

    def _url(self, path: str) -> str:
        """Return the absolute URL for ``path`` after checking it.

        Every request method builds its URL here, so :func:`_check_path`
        guards all of them.

        Args:
            path: API path relative to ``base_url``.

        Returns:
            ``base_url`` + ``path``.

        Raises:
            ValueError: If the path has a forbidden character or segment.
        """
        _check_path(path)
        return f"{self.base_url}{path}"

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any] | list[Any]:
        """Send a GET request and return the parsed JSON response.

        Retried as :attr:`retry` allows; see :meth:`_retrying`.

        Args:
            path: API path relative to ``base_url`` (e.g. ``/api/certinext/v2/domains``).
            params: Optional query-string parameters.

        Returns:
            Parsed JSON response as a dict or list.

        Raises:
            CertiNextAPIError: On a non-2xx response. Provides ``.status_code`` and ``.body``.
        """
        return self._retrying(lambda: self._get_json(path, params))

    def _get_json(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any] | list[Any]:
        """Send one GET request, without retrying, and return the parsed JSON.

        Args:
            path: API path relative to ``base_url``.
            params: Optional query-string parameters.

        Returns:
            Parsed JSON response as a dict or list.

        Raises:
            CertiNextAPIError: On a non-2xx response.
        """
        resp = self._execute(lambda: self._session.get(self._url(path), headers=self._headers(), params=params))
        self._raise_api_error(resp)
        return cast(dict[str, Any], resp.json())

    def get_bytes(self, path: str, accept: str, params: dict[str, Any] | None = None) -> bytes:
        """Send a GET request with a custom Accept header and return raw response bytes.

        Used for endpoints that return binary or non-JSON content (e.g. DER
        certificates or PEM text). Retried as :attr:`retry` allows; see
        :meth:`_retrying`.

        Args:
            path: API path relative to ``base_url``.
            accept: Value for the ``Accept`` request header (e.g.
                ``"application/x-pem-file"`` or ``"application/pkix-cert"``).
            params: Optional query-string parameters.

        Returns:
            Raw response body as bytes.

        Raises:
            CertiNextAPIError: On a non-2xx response. Provides ``.status_code`` and ``.body``.
        """

        def _req() -> httpx.Response:
            headers = self._headers()
            headers["Accept"] = accept
            return self._session.get(self._url(path), headers=headers, params=params)

        def _once() -> bytes:
            """Send the request once and return the body, raising on an error status."""
            resp = self._execute(_req)
            self._raise_api_error(resp)
            return resp.content

        return self._retrying(_once)

    def post(
        self,
        path: str,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: TimeoutSpec | None = None,
    ) -> dict[str, Any]:
        """Send a POST request with an optional JSON body and return the parsed response.

        Args:
            path: API path relative to ``base_url``.
            json: Optional request body to serialize as JSON.
            extra_headers: Optional additional HTTP headers to include (e.g.
                ``{"X-Product-Code": "842"}`` for SSL certificate creation).
            timeout: Per-request timeout; ``None`` uses the client default.

        Returns:
            Parsed JSON response as a dict.

        Raises:
            CertiNextAPIError: On a non-2xx response. Provides ``.status_code`` and ``.body``.
            httpx.TimeoutException: When the request times out.
        """
        # Only pass timeout when set, so the default call stays byte-identical.
        kwargs: dict[str, Any] = {"timeout": timeout} if timeout is not None else {}

        def _req() -> httpx.Response:
            headers = self._headers()
            if extra_headers:
                headers.update(extra_headers)
            return self._session.post(self._url(path), headers=headers, json=json, **kwargs)

        resp = self._execute(_req)
        self._raise_api_error(resp)
        return cast(dict[str, Any], resp.json() if resp.content else {})

    def put(
        self,
        path: str,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Send a PUT request with an optional JSON body and return the parsed response.

        Args:
            path: API path relative to ``base_url``.
            json: Optional request body to serialize as JSON.
            extra_headers: Optional additional HTTP headers to include.

        Returns:
            Parsed JSON response as a dict.

        Raises:
            CertiNextAPIError: On a non-2xx response. Provides ``.status_code`` and ``.body``.
        """

        def _req() -> httpx.Response:
            headers = self._headers()
            if extra_headers:
                headers.update(extra_headers)
            return self._session.put(self._url(path), headers=headers, json=json)

        resp = self._execute(_req)
        self._raise_api_error(resp)
        return cast(dict[str, Any], resp.json() if resp.content else {})

    def patch(self, path: str, json: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a PATCH request with an optional JSON body and return the parsed response.

        Args:
            path: API path relative to ``base_url``.
            json: Optional request body to serialize as JSON.

        Returns:
            Parsed JSON response as a dict.

        Raises:
            CertiNextAPIError: On a non-2xx response. Provides ``.status_code`` and ``.body``.
        """
        resp = self._execute(lambda: self._session.patch(self._url(path), headers=self._headers(), json=json))
        self._raise_api_error(resp)
        return cast(dict[str, Any], resp.json() if resp.content else {})

    def delete(self, path: str) -> dict[str, Any] | None:
        """Send a DELETE request and return the parsed response body if present.

        Args:
            path: API path relative to ``base_url``.

        Returns:
            Parsed JSON response as a dict, or ``None`` if the response has no body.

        Raises:
            CertiNextAPIError: On a non-2xx response. Provides ``.status_code`` and ``.body``.
        """
        resp = self._execute(lambda: self._session.delete(self._url(path), headers=self._headers()))
        self._raise_api_error(resp)
        return resp.json() if resp.content else None
