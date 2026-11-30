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

"""Shared envelope and paging helpers for the v3 CLM paths (``/api/v3/certinext/``).

v3 list envelopes differ from v2:

- ``totalResults``, ``pageNumber`` and ``pageSize`` plus one list key that
  differs per path (``orders``, ``auditLogs``, ``users``, ``customRoles``,
  ``credentials``, ``members``). The orders envelope sends the three numbers
  as strings.
- There is no ``totalPages``.
- The page-size parameter is ``pageSize`` on most paths but ``recordLimit``
  on ``users`` and ``users/roles``, where ``pageSize`` is silently ignored
  and the page defaults to 20.

:func:`iter_v3_rows` treats ``totalResults`` as a hint, never as proof that
the list is exhausted; see its docstring for the termination rules. The walk
is offset paging, not a snapshot: rows inserted or removed between page
requests can be yielded twice or skipped, so pollers should dedupe on the
row's id and re-read an overlapping window.
"""

from collections.abc import Iterator
from typing import Any, Literal

from ._log import get_logger
from .client import CertiNextClient
from .exceptions import CertiNextIncompleteListError

log = get_logger(__name__)

V3_BASE = "/api/v3/certinext"
"""Path prefix of every v3 CLM endpoint."""

SizeParam = Literal["pageSize", "recordLimit"]


def _as_int(value: Any) -> int | None:
    """Return ``value`` as an int when it is an int or a digit string.

    Args:
        value: A wire value such as ``totalResults``.

    Returns:
        The integer, or ``None`` when absent or not numeric.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    return None


def unwrap_v3(body: Any, list_key: str) -> tuple[list[dict[str, Any]], int | None]:
    """Split a v3 response body into its row dicts and reported total.

    An unexpected shape (not a list or dict, or a dict whose ``list_key`` is
    missing or not a list) still yields no rows, per ADR 0005 leniency, but
    logs ``v3_envelope_unexpected``: a 200 with a changed envelope must not
    pass silently as an empty list.

    Args:
        body: The decoded JSON body (an envelope dict or a bare list).
        list_key: The envelope key holding the rows.

    Returns:
        ``(rows, total)``. ``rows`` holds only dict items; ``total`` is
        ``totalResults`` as an int, or ``None`` for a bare list or a missing
        or non-numeric total.
    """
    rows, total, _ = _unwrap_v3_checked(body, list_key)
    return rows, total


def _unwrap_v3_checked(body: Any, list_key: str) -> tuple[list[dict[str, Any]], int | None, bool]:
    """Unwrap a v3 body as :func:`unwrap_v3` does, also reporting an unexpected shape.

    The strict walk needs to tell a legitimately empty list from a changed
    envelope; both unwrap to no rows.

    Args:
        body: The decoded JSON body (an envelope dict or a bare list).
        list_key: The envelope key holding the rows.

    Returns:
        ``(rows, total, unexpected)``; ``unexpected`` is True when the body
        was not a list or a dict holding a list under ``list_key`` (the case
        that logs ``v3_envelope_unexpected``).
    """
    if isinstance(body, list):
        return [r for r in body if isinstance(r, dict)], None, False
    if not isinstance(body, dict):
        log.warning("v3_envelope_unexpected", list_key=list_key, body_type=type(body).__name__)
        return [], None, True
    rows = body.get(list_key)
    if not isinstance(rows, list):
        log.warning("v3_envelope_unexpected", list_key=list_key, keys=sorted(body))
        return [], _as_int(body.get("totalResults")), True
    return [r for r in rows if isinstance(r, dict)], _as_int(body.get("totalResults")), False


def get_v3_page(
    client: CertiNextClient,
    path: str,
    list_key: str,
    *,
    page: int = 1,
    page_size: int = 100,
    size_param: SizeParam = "pageSize",
    params: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], int | None]:
    """Fetch one page of a v3 list.

    Args:
        client: The HTTP client.
        path: Full API path (``V3_BASE`` + endpoint).
        list_key: The envelope key holding the rows.
        page: 1-based page number.
        page_size: Rows per page.
        size_param: The page-size parameter name this path takes.
        params: Extra query parameters (filters).

    Returns:
        ``(rows, total)`` as :func:`unwrap_v3` returns them.

    Raises:
        CertiNextAPIError: On a non-2xx API response.
    """
    rows, total, _ = _get_v3_page_checked(
        client, path, list_key, page=page, page_size=page_size, size_param=size_param, params=params
    )
    return rows, total


def _get_v3_page_checked(
    client: CertiNextClient,
    path: str,
    list_key: str,
    *,
    page: int,
    page_size: int,
    size_param: SizeParam,
    params: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], int | None, bool]:
    """Fetch one page as :func:`get_v3_page` does, also reporting an unexpected envelope.

    Args:
        client: The HTTP client.
        path: Full API path (``V3_BASE`` + endpoint).
        list_key: The envelope key holding the rows.
        page: 1-based page number.
        page_size: Rows per page.
        size_param: The page-size parameter name this path takes.
        params: Extra query parameters (filters).

    Returns:
        ``(rows, total, unexpected)`` as :func:`_unwrap_v3_checked` returns them.

    Raises:
        CertiNextAPIError: On a non-2xx API response.
    """
    query = {**(params or {}), "pageNumber": page, size_param: page_size}
    return _unwrap_v3_checked(client.get(path, params=query), list_key)


def iter_v3_rows(
    client: CertiNextClient,
    path: str,
    list_key: str,
    *,
    page_size: int = 100,
    size_param: SizeParam = "pageSize",
    params: dict[str, Any] | None = None,
    require_complete: bool = False,
) -> Iterator[dict[str, Any]]:
    """Yield every row of a paged v3 list, fetching pages as needed.

    ``totalResults`` is a hint, not proof of exhaustion. The walk stops on:

    - an empty page;
    - a short page, unless a known total says rows remain (the server capped
      ``page_size`` below what was asked, e.g. 100 on audit logs);
    - a page identical to the previous one (the server clamped an
      out-of-range page, as the v2 report does).

    A full page never ends the walk, even when the total has been reached, so
    a stale or zero total cannot truncate it; the cost is one extra request
    when the last page is exactly full. Ending with fewer rows than a known
    total logs ``v3_walk_incomplete``.

    The repeated-page check compares whole row dicts. Every paged v3 list
    carries a unique id per row, so two equal adjacent pages mean the server
    repeated itself, not that the data did.

    This is offset paging, not a snapshot: rows inserted or removed while the
    walk runs can be yielded twice or skipped. Callers that need completeness
    should dedupe on the row id and re-read an overlapping window.

    With ``require_complete=True`` the walk raises
    :class:`~certinext.exceptions.CertiNextIncompleteListError` where it
    would otherwise log and stop early: ``unexpected_envelope`` when a page
    in an unexpected shape ends it before the total is reached or with no
    total at all, ``short_of_total`` when an empty page ends it below a known
    total, ``repeated_page`` when a repeated page comes before the total is
    reached or with no total at all. The error is raised
    after the rows already fetched have been yielded, so a caller must not act
    on any of them until the walk finishes; the ``get_list`` methods
    materialize the list first, which does this for them. Strict mode cannot
    detect rows inserted or removed mid-walk.

    Args:
        client: The HTTP client.
        path: Full API path (``V3_BASE`` + endpoint).
        list_key: The envelope key holding the rows.
        page_size: Rows per page.
        size_param: The page-size parameter name this path takes.
        params: Extra query parameters (filters), sent on every page.
        require_complete: Raise instead of warning when the walk stops early.

    Yields:
        Each row dict, in server order.

    Raises:
        ValueError: If ``page_size`` is less than 1.
        CertiNextAPIError: On a non-2xx API response.
        CertiNextIncompleteListError: With ``require_complete=True``, when
            the walk stops early (see above).
    """
    if page_size < 1:
        raise ValueError(f"page_size must be at least 1, got {page_size}")
    page = 1
    seen = 0
    previous: list[dict[str, Any]] | None = None
    # The newest total any page reported. The completeness checks use it, so
    # a final page that drops totalResults (or arrives as an unexpected
    # envelope, which unwraps to no rows and no total) cannot hide a short
    # walk. The stop rule below still uses each page's own total.
    known_total: int | None = None
    while True:
        rows, total, unexpected = _get_v3_page_checked(
            client, path, list_key, page=page, page_size=page_size, size_param=size_param, params=params
        )
        if total is not None:
            known_total = total
        if not rows:
            # A changed envelope is not proof the list ended, unless the
            # total was already reached (the same rule as a repeated page).
            reached = known_total is not None and seen >= known_total
            if unexpected and require_complete and not reached:
                raise CertiNextIncompleteListError(path, "unexpected_envelope", seen, known_total, page)
            break
        if rows == previous:
            # Past the end once the total is reached; a server fault before it.
            reached = known_total is not None and seen >= known_total
            emit = log.debug if reached else log.warning
            emit("v3_page_repeated", path=path, page=page, rows_seen=seen, total=known_total)
            if require_complete and not reached:
                raise CertiNextIncompleteListError(path, "repeated_page", seen, known_total, page)
            break
        yield from rows
        seen += len(rows)
        if len(rows) < page_size and (total is None or seen >= total):
            break
        previous = rows
        page += 1
    if known_total is not None and seen < known_total:
        log.warning("v3_walk_incomplete", path=path, pages=page, rows_seen=seen, total=known_total)
        if require_complete:
            raise CertiNextIncompleteListError(path, "short_of_total", seen, known_total, page)
