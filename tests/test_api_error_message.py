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

"""``CertiNextAPIError``'s message: body cap (#47) and vendor correlation ID (#45)."""

import httpx
import pytest

from certinext.exceptions import (
    CertiNextAPIError,
    CertiNextNotFoundError,
    CertiNextRateLimitError,
)


def test_long_text_body_is_capped_and_body_kept() -> None:
    """A proxy's HTML error page is quoted up to 500 characters; ``.body`` stays whole."""
    page = "<html>" + "x" * 2000 + "</html>"
    exc = CertiNextAPIError(502, page)
    assert str(exc) == f"HTTP 502: {page[:500]}... ({len(page) - 500} more chars)"
    assert exc.body == page


def test_long_json_without_known_fields_is_capped() -> None:
    """A JSON body with no message field is quoted up to 500 characters."""
    body = {"items": ["y" * 50] * 40}
    exc = CertiNextAPIError(500, body)
    text = str(body)
    assert str(exc) == f"HTTP 500: {text[:500]}... ({len(text) - 500} more chars)"
    assert exc.body == body


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Bad Gateway", "HTTP 502: Bad Gateway"),
        ({"unexpected": 1}, "HTTP 502: {'unexpected': 1}"),
        ({"detail": "EMS-1099 duplicate", "path": "/x"}, "HTTP 502: EMS-1099 duplicate (/x)"),
        ("z" * 500, "HTTP 502: " + "z" * 500),
    ],
)
def test_short_bodies_unchanged(body: dict[str, int] | str, expected: str) -> None:
    """Bodies at or under the cap, and recognised message fields, read as before.

    Args:
        body: The response body.
        expected: The message text.
    """
    assert str(CertiNextAPIError(502, body)) == expected


def test_known_message_field_is_not_capped() -> None:
    """The vendor's own ``detail`` text is the useful part and is never shortened."""
    detail = "EMS-1162 " + "d" * 900
    assert str(CertiNextAPIError(422, {"detail": detail})) == f"HTTP 422: {detail}"


def _response(status: int, headers: dict[str, str]) -> httpx.Response:
    """Build a response with the given headers.

    Args:
        status: HTTP status.
        headers: Response headers.

    Returns:
        The response.
    """
    return httpx.Response(status, headers=headers, request=httpx.Request("GET", "https://api.example.test/x"))


@pytest.mark.parametrize("cls", [CertiNextAPIError, CertiNextNotFoundError, CertiNextRateLimitError])
def test_vendor_correlation_id_in_attribute_and_message(cls: type[CertiNextAPIError]) -> None:
    """Every API error subclass exposes the header and ends its message with it.

    Args:
        cls: The exception class under test.
    """
    exc = cls(404, {"title": "Not Found"}, response=_response(404, {"X-Correlation-Id": "vendor-9"}))
    assert exc.vendor_correlation_id == "vendor-9"
    assert str(exc) == "HTTP 404: Not Found [x-correlation-id: vendor-9]"


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ("https://login.example.test/sso", "https://login.example.test/sso"),
        ("https://other.example.test/p?access_token=SECRET#frag", "https://other.example.test/p"),
        ("/api/certinext/v2/domains/", "/api/certinext/v2/domains/"),
    ],
)
def test_redirect_names_location_without_query(location: str, expected: str) -> None:
    """A 3xx is never followed (ADR 0035), so its message says where it pointed, minus query and fragment.

    Args:
        location: The ``Location`` header.
        expected: The target the message should name.
    """
    exc = CertiNextAPIError(302, "", response=_response(302, {"Location": location}))
    assert str(exc) == f"HTTP 302: (redirect to {expected}, not followed)"
    assert "SECRET" not in str(exc)


def test_redirect_keeps_body_and_correlation_id() -> None:
    """The redirect note sits between the body text and the vendor correlation ID."""
    response = _response(301, {"Location": "https://x.example.test/", "x-correlation-id": "v-1"})
    exc = CertiNextAPIError(301, "Moved", response=response)
    assert str(exc) == "HTTP 301: Moved (redirect to https://x.example.test/, not followed) [x-correlation-id: v-1]"


@pytest.mark.parametrize(
    "response",
    [
        _response(302, {}),
        _response(302, {"Location": "?only=query"}),
        _response(404, {"Location": "https://x.example.test/"}),
    ],
)
def test_no_redirect_note(response: httpx.Response) -> None:
    """No note without a usable ``Location``, or on a non-3xx that happens to carry one.

    Args:
        response: The response.
    """
    assert "redirect" not in str(CertiNextAPIError(response.status_code, "x", response=response))


@pytest.mark.parametrize("response", [None, _response(500, {}), _response(500, {"x-correlation-id": ""})])
def test_no_vendor_correlation_id(response: httpx.Response | None) -> None:
    """Without a response, or without the header, the attribute is None and the message unchanged.

    Args:
        response: The response, if any.
    """
    exc = CertiNextAPIError(500, "boom", response=response)
    assert exc.vendor_correlation_id is None
    assert str(exc) == "HTTP 500: boom"
