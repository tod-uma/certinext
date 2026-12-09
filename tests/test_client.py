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

"""Tests for certinext.client.CertiNextClient."""

from typing import Any, cast
from unittest.mock import MagicMock

import httpx
import pytest

from certinext.client import CertiNextClient, path_segment
from certinext.exceptions import CertiNextAPIError, CertiNextNotFoundError


def _make_client() -> tuple[CertiNextClient, MagicMock]:
    """Return a CertiNextClient with auth and the httpx client mocked out."""
    client = CertiNextClient(
        base_url="https://us-api.certinext.io",
        token_url="https://us-api.certinext.io/oauth/token",
        client_id="test",
        client_secret="secret",
    )
    client._auth = MagicMock()
    client._auth.get_token.return_value = "test-token"
    mock_session = MagicMock()
    client._session = mock_session
    return client, mock_session


def test_client_does_not_follow_redirects() -> None:
    """API redirects must surface as errors instead of issuing a second request."""
    client = CertiNextClient(
        base_url="https://us-api.certinext.io",
        token_url="https://us-api.certinext.io/oauth/token",
        client_id="test",
        client_secret="secret",
    )
    assert client._session.follow_redirects is False


def test_client_context_closes_connection_pool() -> None:
    """Managed clients close their owned HTTP connection pools."""
    client, transport = _make_client()
    with client as managed:
        assert managed is client
    transport.close.assert_called_once_with()


@pytest.mark.parametrize(
    "token_url",
    [
        "http://example.invalid/oauth/token",
        "https://example.invalid/t?x=1",
        "https://example.invalid/oauth/token?",
        "https://example.invalid/oauth/token#",
    ],
)
def test_client_rejects_insecure_or_malformed_token_url(token_url: str) -> None:
    """OAuth credentials must be sent only to a validated HTTPS endpoint."""
    with pytest.raises(ValueError):
        CertiNextClient("https://example.invalid", token_url, "test", "secret")


def _ok_response(payload: object = None) -> MagicMock:
    """Return a mock response with a 200 status and the given JSON payload."""
    resp = MagicMock()
    resp.status_code = 200
    resp.is_error = False
    resp.json.return_value = payload if payload is not None else {}
    resp.content = b"{}"
    return resp


def _error_response(status_code: int, body: dict[str, Any] | None = None) -> MagicMock:
    """Return a mock response with a 4xx/5xx status and an RFC 7807 JSON body."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.is_error = True
    resp.headers = {}
    resp.json.return_value = body if body is not None else {"status": status_code}
    resp.content = b"{}"
    return resp


class TestHeaders:
    """CertiNextClient._headers includes the required fields."""

    def test_includes_bearer_token(self) -> None:
        """Authorization header contains the Bearer token from auth."""
        client, _ = _make_client()
        headers = client._headers()
        assert headers["Authorization"] == "Bearer test-token"

    def test_includes_json_content_type(self) -> None:
        """Content-Type and Accept headers are set to application/json."""
        client, _ = _make_client()
        headers = client._headers()
        assert headers["Content-Type"] == "application/json"
        assert headers["Accept"] == "application/json"


class TestGet:
    """CertiNextClient.get sends the correct request."""

    def test_calls_correct_url(self) -> None:
        """get() constructs the full URL from base_url and path."""
        client, mock_session = _make_client()
        mock_session.get.return_value = _ok_response({"domainId": "abc"})
        client.get("/api/certinext/v2/domains/abc")
        mock_session.get.assert_called_once_with(
            "https://us-api.certinext.io/api/certinext/v2/domains/abc",
            headers=client._headers(),
            params=None,
        )

    def test_passes_query_params(self) -> None:
        """get() forwards the params argument to the underlying session."""
        client, mock_session = _make_client()
        mock_session.get.return_value = _ok_response([])
        client.get("/api/certinext/v2/domains", params={"limit": 10})
        _, kwargs = mock_session.get.call_args
        assert kwargs["params"] == {"limit": 10}

    def test_raises_on_http_error(self) -> None:
        """get() raises CertiNextAPIError on a 4xx response."""
        client, mock_session = _make_client()
        mock_session.get.return_value = _error_response(404, {"title": "Not Found"})
        with pytest.raises(CertiNextNotFoundError):
            client.get("/api/certinext/v2/domains/missing")


class TestPost:
    """CertiNextClient.post sends the correct request."""

    def test_calls_correct_url_with_json(self) -> None:
        """post() constructs the full URL and passes the json body."""
        client, mock_session = _make_client()
        mock_session.post.return_value = _ok_response({"domainId": "new"})
        client.post("/api/certinext/v2/domains", json={"name": "test.example.edu"})
        _, kwargs = mock_session.post.call_args
        assert kwargs["json"] == {"name": "test.example.edu"}

    def test_returns_parsed_json(self) -> None:
        """post() returns the parsed JSON payload from the response."""
        client, mock_session = _make_client()
        mock_session.post.return_value = _ok_response({"domainId": "xyz"})
        result = client.post("/api/certinext/v2/domains", json={"name": "test.example.edu"})
        assert result == {"domainId": "xyz"}


@pytest.mark.parametrize(("status", "text"), [(302, ""), (404, "null"), (429, "[]"), (500, '"failure"')])
def test_non_success_preserves_non_object_error_text(status: int, text: str) -> None:
    """A terminal redirect or non-object error keeps the status and original text."""
    client, transport = _make_client()
    transport.get.return_value = httpx.Response(status, text=text)
    with pytest.raises(CertiNextAPIError) as caught:
        client.get("/test")
    assert caught.value.status_code == status
    assert caught.value.body == text


class TestDelete:
    """CertiNextClient.delete handles responses with and without a body."""

    def test_returns_none_when_no_body(self) -> None:
        """delete() returns None when the response has no content."""
        client, mock_session = _make_client()
        resp = MagicMock()
        resp.status_code = 204
        resp.is_error = False
        resp.content = b""
        mock_session.delete.return_value = resp
        result = client.delete("/api/certinext/v2/domains/abc")
        assert result is None

    def test_returns_parsed_json_when_body_present(self) -> None:
        """delete() returns the parsed JSON body when content is present."""
        client, mock_session = _make_client()
        resp = MagicMock()
        resp.status_code = 200
        resp.is_error = False
        resp.content = b'{"status": "deleted"}'
        resp.json.return_value = {"status": "deleted"}
        mock_session.delete.return_value = resp
        result = client.delete("/api/certinext/v2/domains/abc")
        assert result == {"status": "deleted"}


class TestPostExtraHeaders:
    """CertiNextClient.post() merges extra_headers into the request headers."""

    def test_extra_headers_are_included(self) -> None:
        """post() sends the extra_headers merged with default headers."""
        client, mock_session = _make_client()
        mock_session.post.return_value = _ok_response({"orderId": "X"})
        client.post("/api/certinext/v2/ssl/dv", extra_headers={"X-Product-Code": "842"})
        _, kwargs = mock_session.post.call_args
        assert kwargs["headers"]["X-Product-Code"] == "842"

    def test_extra_headers_do_not_remove_auth(self) -> None:
        """post() retains the Authorization header when extra_headers are provided."""
        client, mock_session = _make_client()
        mock_session.post.return_value = _ok_response({})
        client.post("/api/certinext/v2/ssl/dv", extra_headers={"X-Product-Code": "842"})
        _, kwargs = mock_session.post.call_args
        assert "Bearer" in kwargs["headers"]["Authorization"]

    def test_no_extra_headers_does_not_raise(self) -> None:
        """post() with no extra_headers works as before."""
        client, mock_session = _make_client()
        mock_session.post.return_value = _ok_response({"domainId": "new"})
        result = client.post("/api/certinext/v2/domains", json={"name": "test.example.edu"})
        assert result == {"domainId": "new"}


class TestGetBytes:
    """CertiNextClient.get_bytes() returns raw bytes with a custom Accept header."""

    def test_calls_correct_url(self) -> None:
        """get_bytes() constructs the full URL from base_url and path."""
        client, mock_session = _make_client()
        resp = MagicMock()
        resp.status_code = 200
        resp.is_error = False
        resp.content = b"-----BEGIN CERTIFICATE-----\n..."
        mock_session.get.return_value = resp
        client.get_bytes("/api/certinext/v2/ssl/ORDER-1/certificate", accept="application/x-pem-file")
        url = mock_session.get.call_args[0][0]
        assert url.endswith("/ssl/ORDER-1/certificate")

    def test_sets_accept_header(self) -> None:
        """get_bytes() sends the Accept header provided by the caller."""
        client, mock_session = _make_client()
        resp = MagicMock()
        resp.status_code = 200
        resp.is_error = False
        resp.content = b"\x30\x82"
        mock_session.get.return_value = resp
        client.get_bytes(
            "/api/certinext/v2/ssl/ORDER-1/certificate",
            accept="application/pkix-cert",
        )
        _, kwargs = mock_session.get.call_args
        assert kwargs["headers"]["Accept"] == "application/pkix-cert"

    def test_returns_raw_bytes(self) -> None:
        """get_bytes() returns the response content as bytes."""
        client, mock_session = _make_client()
        resp = MagicMock()
        resp.status_code = 200
        resp.is_error = False
        resp.content = b"raw-cert-bytes"
        mock_session.get.return_value = resp
        result = client.get_bytes("/api/certinext/v2/ssl/ORDER-1/certificate", accept="application/pkix-cert")
        assert result == b"raw-cert-bytes"

    def test_passes_query_params(self) -> None:
        """get_bytes() forwards the params argument."""
        client, mock_session = _make_client()
        resp = MagicMock()
        resp.status_code = 200
        resp.is_error = False
        resp.content = b""
        mock_session.get.return_value = resp
        client.get_bytes("/path", accept="application/x-pem-file", params={"format": "pem"})
        _, kwargs = mock_session.get.call_args
        assert kwargs["params"] == {"format": "pem"}


def _401_response() -> MagicMock:
    """Return a mock 401 response with ACCESS_TOKEN_REVOKED body."""
    resp = MagicMock()
    resp.status_code = 401
    resp.is_error = True
    resp.headers = {}
    resp.json.return_value = {"error": "ACCESS_TOKEN_REVOKED"}
    resp.text = "ACCESS_TOKEN_REVOKED"
    resp.content = b'{"error":"ACCESS_TOKEN_REVOKED"}'
    return resp


class TestTokenRefreshOn401:
    """CertiNextClient retries once with a fresh token when the server returns 401."""

    def test_get_retries_on_401(self) -> None:
        """get() retries with a fresh token when the server returns ACCESS_TOKEN_REVOKED."""
        client, mock_session = _make_client()
        mock_session.get.side_effect = [_401_response(), _ok_response({"orderId": "abc"})]
        result = client.get("/api/certinext/v2/ssl-certificates/abc")
        assert mock_session.get.call_count == 2
        cast(MagicMock, client._auth.invalidate).assert_called_once()
        assert result == {"orderId": "abc"}

    def test_401_invalidates_only_the_rejected_token(self) -> None:
        """The token passed to invalidate() is the one the rejected request carried."""
        client, mock_session = _make_client()
        rejected = httpx.Response(
            401,
            json={"error": "ACCESS_TOKEN_REVOKED"},
            request=httpx.Request("GET", "https://example.test/x", headers={"Authorization": "Bearer t-old"}),
        )
        mock_session.get.side_effect = [rejected, _ok_response({"orderId": "abc"})]
        client.get("/x")
        cast(MagicMock, client._auth.invalidate).assert_called_once_with("t-old")

    def test_get_raises_if_retry_also_401(self) -> None:
        """get() propagates CertiNextAPIError when the retry also returns 401."""
        client, mock_session = _make_client()
        mock_session.get.side_effect = [_401_response(), _401_response()]
        with pytest.raises(CertiNextAPIError):
            client.get("/api/certinext/v2/ssl-certificates/abc")
        assert mock_session.get.call_count == 2

    def test_post_retries_on_401(self) -> None:
        """post() retries with a fresh token when the server returns 401."""
        client, mock_session = _make_client()
        mock_session.post.side_effect = [_401_response(), _ok_response({"status": "created"})]
        result = client.post("/api/certinext/v2/domains", json={"name": "test.com"})
        assert mock_session.post.call_count == 2
        assert result == {"status": "created"}

    def test_non_401_error_not_retried(self) -> None:
        """get() does not retry on non-401 errors (e.g. 404)."""
        client, mock_session = _make_client()
        mock_session.get.return_value = _error_response(404, {"detail": "Not found"})
        with pytest.raises(CertiNextAPIError):
            client.get("/api/certinext/v2/missing")
        assert mock_session.get.call_count == 1


class TestPathGuard:
    """Ids interpolated into paths cannot re-route a request (R2 finding 4)."""

    @pytest.mark.parametrize("good", ["12345", "a1b2-c3d4", "example.edu", "*.example.edu", 678])
    def test_path_segment_passes_valid_ids_unchanged(self, good: object) -> None:
        """Valid ids, including domain names, come back byte for byte (no percent-encoding)."""
        assert path_segment(good) == str(good)

    @pytest.mark.parametrize(
        "bad", ["", ".", "..", "a/b", "../x", "a?b=1", "a#b", "a\\b", "%2e%2e", "a;b", "a b", "a\n"]
    )
    def test_path_segment_rejects(self, bad: str) -> None:
        """Anything that is not one opaque segment is refused."""
        with pytest.raises(ValueError):
            path_segment(bad)

    @pytest.mark.parametrize(
        "path",
        [
            "missing-leading-slash",
            "/api/certinext/v2/domains/../organizations",
            "/api/certinext/v2/domains/./5",
            "/api/certinext/v2/domains//deactivate",
            "/api/certinext/v2/domains/5?x=1",
            "/api/certinext/v2/domains/5#frag",
            "/api/certinext/v2/domains/5\\deactivate",
            "/api/certinext/v2/domains/..",
            "/api/certinext/v2/domains/%2e%2e",
            "/api/certinext/v2/domains/a;b",
            "/api/certinext/v2/domains/a b",
        ],
    )
    @pytest.mark.parametrize("method", ["get", "post", "put", "patch", "delete"])
    def test_client_refuses_bad_paths_before_sending(self, method: str, path: str) -> None:
        """Every verb checks its path, so model methods that interpolate self.id are covered too."""
        client, mock_session = _make_client()
        with pytest.raises(ValueError):
            getattr(client, method)(path)
        getattr(mock_session, method).assert_not_called()

    def test_client_sends_a_normal_path(self) -> None:
        """A normal path reaches the session as base_url + path."""
        client, mock_session = _make_client()
        mock_session.get.return_value = _ok_response({"ok": True})
        assert client.get("/api/certinext/v2/domains/5") == {"ok": True}
        assert mock_session.get.call_args.args[0] == "https://us-api.certinext.io/api/certinext/v2/domains/5"
