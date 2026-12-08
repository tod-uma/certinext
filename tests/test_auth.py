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

"""Tests for certinext.auth.OAuth2ClientCredentials."""

import math
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import httpx
import pytest

from certinext.auth import OAuth2ClientCredentials
from certinext.exceptions import CertiNextAuthError


def _make_auth(client_id: str = "test-account", client_secret: str = "test-secret") -> OAuth2ClientCredentials:
    """Return an OAuth2ClientCredentials with test defaults."""
    return OAuth2ClientCredentials(
        token_url="https://us-api.certinext.io/oauth/token",
        client_id=client_id,
        client_secret=client_secret,
    )


def _mock_token_response(token: str = "test-bearer-token-abc123", expires_in: int = 3600) -> MagicMock:
    """Return a mock response that yields a valid token payload."""
    resp = MagicMock()
    resp.is_success = True
    resp.json.return_value = {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": expires_in,
    }
    return resp


class TestGetToken:
    """OAuth2ClientCredentials.get_token fetches and caches bearer tokens."""

    def test_fetches_token_on_first_call(self) -> None:
        """get_token fetches a new token when none is cached."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            token = auth.get_token()
        assert token == "test-bearer-token-abc123"
        mock_post.assert_called_once()

    def test_returns_cached_token(self) -> None:
        """get_token returns the cached token without making a second request."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            first = auth.get_token()
            second = auth.get_token()
        assert first == second
        mock_post.assert_called_once()

    def test_refreshes_expired_token(self) -> None:
        """get_token fetches a new token when the cached one is within 60s of expiry."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            auth.get_token()
            # Wind the expiry back so the token appears about to expire.
            auth._expires_at = time.monotonic() + 30
            auth.get_token()
        assert mock_post.call_count == 2

    @pytest.mark.parametrize(("lifetime", "expected"), [
        ({}, 3600.0),
        ({"expires_in": 3600.5}, 3600.5),
        ({"expires_in": 30}, 30.0),
        ({"expires_in": sys.float_info.max}, sys.float_info.max),
    ])
    def test_token_lifetime(self, lifetime: dict[str, float], expected: float) -> None:
        """Missing and positive numeric lifetimes set the expected deadline."""
        auth = _make_auth()
        resp = httpx.Response(200, json={"access_token": "tok", **lifetime})
        with (
            patch("certinext.auth.httpx.post", return_value=resp),
            patch("certinext.auth.time.monotonic", return_value=10),
        ):
            assert auth.get_token() == "tok"
        assert auth._expires_at == 10 + expected

    def test_sends_correct_form_fields(self) -> None:
        """get_token POSTs the expected client_credentials form fields."""
        auth = _make_auth(client_id="my-account", client_secret="my-secret")
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            auth.get_token()
        _, kwargs = mock_post.call_args
        data = kwargs["data"]
        assert data["grant_type"] == "client_credentials"
        assert data["client_id"] == "my-account"
        assert data["client_secret"] == "my-secret"

    def test_includes_scope_when_set(self) -> None:
        """get_token includes the scope field when one is configured."""
        auth = OAuth2ClientCredentials(
            token_url="https://us-api.certinext.io/oauth/token",
            client_id="acct",
            client_secret="secret",
            scope="read:domains",
        )
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            auth.get_token()
        _, kwargs = mock_post.call_args
        assert kwargs["data"]["scope"] == "read:domains"

    def test_omits_scope_when_empty(self) -> None:
        """get_token omits the scope field when scope is an empty string."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            auth.get_token()
        _, kwargs = mock_post.call_args
        assert "scope" not in kwargs["data"]

    def test_sets_request_timeout(self) -> None:
        """get_token sends the token request with a finite timeout."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            auth.get_token()
        _, kwargs = mock_post.call_args
        assert kwargs["timeout"] is not None


class TestFetchTokenErrors:
    """OAuth2ClientCredentials surfaces clear errors on failed token requests."""

    @pytest.mark.parametrize(("text", "expected"), [
        ('{"error": "invalid_client"}', {"error": "invalid_client"}),
        ("<html>Unauthorized</html>", "<html>Unauthorized</html>"),
        ('["denied"]', '["denied"]'),
        ("null", "null"),
        ("", ""),
    ])
    def test_raises_on_http_error(self, text: str, expected: dict[str, str] | str) -> None:
        """A 401 exposes JSON objects as dicts and preserves other bodies verbatim."""
        auth = _make_auth()
        bad_resp = httpx.Response(401, text=text, request=httpx.Request("POST", auth.token_url))

        with patch("certinext.auth.httpx.post", return_value=bad_resp):
            with pytest.raises(CertiNextAuthError) as info:
                auth.get_token()
        assert info.value.body == expected
        assert info.value.summary == "token request: 401 Unauthorized"
        assert str(info.value) == f"Token request failed: 401 Unauthorized\nURL: {auth.token_url}\nBody: {text!r}"

    def test_raises_on_non_json_response(self) -> None:
        """get_token raises RuntimeError when the response body is not valid JSON."""
        auth = _make_auth()
        text = "<html>Service Unavailable</html>"
        bad_resp = httpx.Response(200, text=text, request=httpx.Request("POST", auth.token_url))

        with patch("certinext.auth.httpx.post", return_value=bad_resp):
            with pytest.raises(CertiNextAuthError) as info:
                auth.get_token()
        assert info.value.body == text
        expected = f"Token endpoint returned non-JSON (status 200)\nURL: {auth.token_url}\nBody: {text!r}"
        assert str(info.value) == expected

    def test_body_defaults_to_none(self) -> None:
        """Callers can construct an auth error without a response body."""
        assert CertiNextAuthError("token failed", 401, "Unauthorized").body is None
        assert CertiNextAuthError("token failed", 502).summary == "token request: 502"
        assert CertiNextAuthError("token failed", 401, body={"error": "invalid_client"}).body == {
            "error": "invalid_client"
        }
        with pytest.raises(TypeError):
            CertiNextAuthError("token failed", 401, "Unauthorized", "body")  # type: ignore[call-arg]

    @pytest.mark.parametrize(("text", "expected"), [
        ("null", "null"),
        ('["token"]', '["token"]'),
        ('{"error":"invalid_client"}', {"error": "invalid_client"}),
        ('{"access_token":null}', {"access_token": None}),
        ('{"access_token":123}', {"access_token": "[REDACTED]"}),
        ('{"access_token":["tok"]}', {"access_token": "[REDACTED]"}),
        ('{"access_token":""}', {"access_token": ""}),
        ('{"access_token":"tok","expires_in":null}', {"access_token": "[REDACTED]", "expires_in": None}),
        ('{"access_token":"tok","expires_in":"3600"}', {"access_token": "[REDACTED]", "expires_in": "3600"}),
    ])
    def test_invalid_success_payload_is_cached(self, text: str, expected: dict[str, object] | str) -> None:
        """Invalid successful responses keep a (token-redacted) body and enter failure holdoff."""
        auth = _make_auth()
        resp = httpx.Response(200, text=text, request=httpx.Request("POST", auth.token_url))
        with patch("certinext.auth.httpx.post", return_value=resp) as post:
            with pytest.raises(CertiNextAuthError) as first:
                auth.get_token()
            with pytest.raises(CertiNextAuthError) as second:
                auth.get_token()
        assert first.value.body == expected
        assert second.value is first.value
        assert auth._access_token is None
        post.assert_called_once()

    @pytest.mark.parametrize("literal", ["true", "false", "0", "-10", "9" * 400, "NaN", "Infinity", "-Infinity"])
    def test_invalid_lifetime_on_refresh(self, literal: str) -> None:
        """Invalid lifetimes preserve the previous cache and share the refresh failure."""
        auth = _make_auth()
        text = '{"access_token":"replacement","expires_in":' + literal + '}'
        resp = httpx.Response(200, text=text, request=httpx.Request("POST", auth.token_url))
        with patch("certinext.auth.httpx.post", side_effect=[_mock_token_response("original", 30), resp]) as post:
            assert auth.get_token() == "original"
            deadline = auth._expires_at
            with pytest.raises(CertiNextAuthError, match="invalid expires_in") as first:
                auth.get_token()
            with pytest.raises(CertiNextAuthError) as second:
                auth.get_token()
        assert second.value is first.value
        assert first.value.summary == "token request: 200 OK"
        assert "replacement" not in str(first.value)
        body = first.value.body
        assert isinstance(body, dict) and body["access_token"] == "[REDACTED]"
        if literal == "NaN":
            assert math.isnan(body["expires_in"])
        else:
            assert body == {**resp.json(), "access_token": "[REDACTED]"}
        assert (auth._access_token, auth._expires_at) == ("original", deadline)
        assert post.call_count == 2

    def test_rejected_success_response_redacts_tokens(self) -> None:
        """A 2xx response rejected for its lifetime keeps every token out of the error."""
        auth = _make_auth()
        secrets = {"access_token": "live-access", "refresh_token": "live-refresh", "id_token": "live-id"}
        resp = httpx.Response(200, json={**secrets, "expires_in": "3600", "token_type": "Bearer"},
                              request=httpx.Request("POST", auth.token_url))
        with patch("certinext.auth.httpx.post", return_value=resp):
            with pytest.raises(CertiNextAuthError, match="invalid expires_in") as info:
                auth.get_token()
        exc = info.value
        for secret in secrets.values():
            assert secret not in str(exc)
            assert secret not in repr(exc.body)
            assert secret not in exc.summary
        assert exc.body == {
            "access_token": "[REDACTED]", "refresh_token": "[REDACTED]", "id_token": "[REDACTED]",
            "expires_in": "3600", "token_type": "Bearer",
        }

    def test_parser_memory_error_propagates(self) -> None:
        """A local parser failure leaves the next token fetch free to retry."""
        auth = _make_auth()
        resp = _mock_token_response()
        resp.json.side_effect = MemoryError
        with patch("certinext.auth.httpx.post", side_effect=[resp, _mock_token_response("ok")]):
            with pytest.raises(MemoryError):
                auth.get_token()
            assert auth.get_token() == "ok"

    @pytest.mark.parametrize("status", [200, 401])
    def test_deeply_nested_error_body_is_preserved(self, status: int) -> None:
        """A JSON parser recursion failure still exposes the raw error response."""
        auth = _make_auth()
        text = "[" * 2000 + "]" * 2000
        resp = httpx.Response(status, text=text, request=httpx.Request("POST", auth.token_url))
        with patch("certinext.auth.httpx.post", return_value=resp):
            with pytest.raises(CertiNextAuthError) as info:
                auth.get_token()
        assert info.value.body == text


def _status_response(status: int, _reason: str) -> httpx.Response:
    """Return a real non-2xx response with an HTML gateway error body."""
    return httpx.Response(
        status,
        text="<html><center><h1>502 Bad Gateway</h1></center></html>",
        request=httpx.Request("POST", "https://us-api.certinext.io/oauth/token"),
    )


class TestTokenRetry:
    """Transient token failures are retried; others fail at once; a recent failure is re-raised."""

    def test_retries_a_gateway_error_then_succeeds(self) -> None:
        """A 502 is retried after the first delay, and the next success is used."""
        auth = _make_auth()
        posts = [_status_response(502, "Bad Gateway"), _mock_token_response("ok")]
        with patch("certinext.auth.httpx.post", side_effect=posts) as mock_post, \
                patch("certinext.auth.time.sleep") as sleep:
            assert auth.get_token() == "ok"
        assert mock_post.call_count == 2
        assert [c.args[0] for c in sleep.call_args_list] == [2.0]

    def test_gives_up_after_two_retries(self) -> None:
        """Three 503s raise a transient CertiNextAuthError carrying the status, still a RuntimeError."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_status_response(503, "Service Unavailable")) \
                as mock_post, patch("certinext.auth.time.sleep") as sleep:
            with pytest.raises(CertiNextAuthError, match="Token request failed: 503") as info:
                auth.get_token()
        assert isinstance(info.value, RuntimeError)
        assert (info.value.status_code, info.value.transient) == (503, True)
        assert info.value.summary == "token request: 503 Service Unavailable"
        assert info.value.body == "<html><center><h1>502 Bad Gateway</h1></center></html>"
        assert mock_post.call_count == 3
        assert [c.args[0] for c in sleep.call_args_list] == [2.0, 5.0]

    def test_retries_a_transport_error(self) -> None:
        """A read timeout is retried; three in a row re-raise the httpx error unchanged."""
        auth = _make_auth()
        timeout = httpx.ReadTimeout("The read operation timed out")
        with patch("certinext.auth.httpx.post", side_effect=[timeout, _mock_token_response("ok")]), \
                patch("certinext.auth.time.sleep"):
            assert auth.get_token() == "ok"

        auth = _make_auth()
        with patch("certinext.auth.httpx.post", side_effect=timeout) as mock_post, \
                patch("certinext.auth.time.sleep"):
            with pytest.raises(httpx.ReadTimeout):
                auth.get_token()
        assert mock_post.call_count == 3

    def test_does_not_retry_a_credentials_error(self) -> None:
        """401 cannot be fixed by retrying: one request, no sleep, not transient."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_status_response(401, "Unauthorized")) \
                as mock_post, patch("certinext.auth.time.sleep") as sleep:
            with pytest.raises(CertiNextAuthError) as info:
                auth.get_token()
        assert mock_post.call_count == 1 and not sleep.called
        assert not info.value.transient

    def test_recent_failure_is_reraised_without_a_request(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Within the hold-off a second caller fails at once; after it, a new fetch is tried."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_status_response(401, "Unauthorized")) \
                as mock_post:
            with pytest.raises(CertiNextAuthError) as first:
                auth.get_token()
            with pytest.raises(CertiNextAuthError) as second:
                auth.get_token()
        assert second.value is first.value
        assert second.value.body == "<html><center><h1>502 Bad Gateway</h1></center></html>"
        assert mock_post.call_count == 1

        monkeypatch.setattr("certinext.auth._FAILURE_HOLDOFF", 0.0)
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response("ok")):
            assert auth.get_token() == "ok"


class TestInvalidate:
    """OAuth2ClientCredentials.invalidate() clears the cached token."""

    def test_invalidate_causes_fresh_fetch(self) -> None:
        """invalidate() forces get_token() to fetch a new token on the next call."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()) as mock_post:
            auth.get_token()
            auth.invalidate()
            auth.get_token()
        assert mock_post.call_count == 2

    def test_invalidate_clears_cached_token(self) -> None:
        """After invalidate(), the cached token attribute is None."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response()):
            auth.get_token()
        auth.invalidate()
        assert auth._access_token is None

    def test_invalidate_ignores_an_already_replaced_token(self) -> None:
        """A 401 for an old token doesn't discard the newer one another thread fetched."""
        auth = _make_auth()
        with patch("certinext.auth.httpx.post", return_value=_mock_token_response("new-token")):
            auth.get_token()
        auth.invalidate("old-token")
        assert auth._access_token == "new-token"
        auth.invalidate("new-token")
        assert auth._access_token is None


def test_concurrent_get_token_fetches_once() -> None:
    """Threads sharing a session wait for one token fetch instead of each making their own."""
    auth = _make_auth()
    start = threading.Barrier(8)

    def slow_post(*_a: object, **_kw: object) -> MagicMock:
        """Hold the fetch open long enough for the other threads to pile up."""
        time.sleep(0.05)
        return _mock_token_response()

    def worker() -> str:
        """Start together, then ask for a token."""
        start.wait()
        return auth.get_token()

    with patch("certinext.auth.httpx.post", side_effect=slow_post) as mock_post:
        with ThreadPoolExecutor(8) as pool:
            tokens = list(pool.map(lambda _: worker(), range(8)))
    assert set(tokens) == {"test-bearer-token-abc123"}
    mock_post.assert_called_once()
