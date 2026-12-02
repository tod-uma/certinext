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

"""Tests for proxy=/verify= and the SSL_CERT_FILE/SSL_CERT_DIR handling (#49, ADR 0034)."""

import errno
import os
import ssl
import stat
import sys
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import certifi
import httpx
import pytest
from structlog.testing import capture_logs

import certinext
from certinext._tls import resolve_verify
from certinext.client import CertiNextClient

_ENV_VARS = (
    "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
)
_API = httpx.URL("https://us-api.certinext.io/api/v1/accounts")
_PROXY = "http://proxy.example.edu:3128"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove every TLS and proxy variable httpx reads, so the host can't leak in.

    Args:
        monkeypatch: Used to unset the variables for the test only.
    """
    for name in _ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _client(sess: certinext.CertiNextSession) -> CertiNextClient:
    """Return a session's underlying low-level client.

    Args:
        sess: A session built by :func:`certinext.session`.

    Returns:
        Its :class:`CertiNextClient`.
    """
    return sess._client


def _tls_warnings(logs: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Return the captured warnings about a missing SSL_CERT_* path.

    Args:
        logs: Events from :func:`structlog.testing.capture_logs`.

    Returns:
        The events that carry a ``variable`` field at warning level.
    """
    return [e for e in logs if e["log_level"] == "warning" and "variable" in e]


def _uses_proxy(client: httpx.Client) -> bool:
    """Report whether *client* routes an API URL through a proxy.

    Args:
        client: The httpx client to inspect.

    Returns:
        True when the transport for the API URL is backed by an httpcore
        proxy pool.
    """
    transport = client._transport_for_url(_API)
    return type(getattr(transport, "_pool", None)).__name__ == "HTTPProxy"


def _token_response() -> MagicMock:
    """Return a mock successful token response.

    Returns:
        A MagicMock shaped like a 200 token response.
    """
    resp = MagicMock()
    resp.is_success = True
    resp.json.return_value = {"access_token": "tok", "expires_in": 3600}
    return resp


def _fake_stat(monkeypatch: pytest.MonkeyPatch, target: str, result: os.stat_result | OSError) -> None:
    """Make ``os.stat`` report *result* for *target* only, delegating every other path.

    Args:
        monkeypatch: Used to patch ``os.stat`` for the test only.
        target: The path whose stat is faked.
        result: The stat result to return, or the exception to raise.
    """
    real_stat = os.stat

    def fake(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        """Return or raise *result* for *target*; call the real ``os.stat`` otherwise."""
        if os.fspath(path) == target:
            if isinstance(result, OSError):
                raise result
            return result
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", fake)


def _fifo_stat() -> os.stat_result:
    """Return a stat result describing a FIFO, for platforms that can't make one.

    Returns:
        An :class:`os.stat_result` whose mode is ``S_IFIFO``.
    """
    return os.stat_result((stat.S_IFIFO | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))


class TestMissingCertEnv:
    """A SSL_CERT_FILE/SSL_CERT_DIR that names nothing is ignored with one warning."""

    def test_missing_cert_file_warns_once_and_uses_certifi(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """Splunk 10.2's case: the session builds, warns once, and trusts certifi."""
        missing = tmp_path / "openssl" / "cert.pem"
        monkeypatch.setenv("SSL_CERT_FILE", str(missing))
        with capture_logs() as logs, patch("certinext.client.httpx.Client") as client_cls:
            sess = certinext.session(client_id="a", client_secret="b")
        warnings = _tls_warnings(logs)
        assert len(warnings) == 1
        assert warnings[0]["variable"] == "SSL_CERT_FILE"
        assert warnings[0]["path"] == str(missing)
        verify = _client(sess)._auth._verify
        assert isinstance(verify, ssl.SSLContext)
        assert client_cls.call_args.kwargs["verify"] is verify
        certifi_count = ssl.create_default_context(cafile=certifi.where()).cert_store_stats()["x509_ca"]
        assert verify.cert_store_stats()["x509_ca"] == certifi_count

    def test_missing_cert_file_token_request_shares_the_fallback(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """The token POST gets the same certifi context, so it can't hit the bare FileNotFoundError."""
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "nope.pem"))
        client = CertiNextClient("https://us-api.certinext.io", "https://us-api.certinext.io/oauth/token", "a", "b")
        with patch("certinext.auth.httpx.post", return_value=_token_response()) as post:
            client._auth.get_token()
        assert post.call_args.kwargs["verify"] is client._auth._verify
        assert isinstance(post.call_args.kwargs["verify"], ssl.SSLContext)

    def test_missing_cert_dir_warns_and_uses_certifi(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """A missing SSL_CERT_DIR would fail every request later; it is caught here instead."""
        monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path / "certs"))
        with capture_logs() as logs:
            verify = resolve_verify(None)
        assert isinstance(verify, ssl.SSLContext)
        assert [e["variable"] for e in _tls_warnings(logs)] == ["SSL_CERT_DIR"]

    def test_missing_cert_file_wins_over_existing_cert_dir(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """httpx's order: a set SSL_CERT_FILE is chosen even when missing, so SSL_CERT_DIR is not consulted."""
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing.pem"))
        monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
        with capture_logs() as logs, patch("certinext._tls.ssl.create_default_context") as create:
            assert resolve_verify(None) is create.return_value
        assert [e["variable"] for e in _tls_warnings(logs)] == ["SSL_CERT_FILE"]
        create.assert_called_once_with(cafile=certifi.where())

    def test_unstatable_cert_file_raises_instead_of_falling_back(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """Only a missing path falls back; a PermissionError (say) is a config error and surfaces."""
        target = str(tmp_path / "locked" / "ca.pem")
        monkeypatch.setenv("SSL_CERT_FILE", target)
        _fake_stat(monkeypatch, target, PermissionError(errno.EACCES, "Permission denied", target))
        with capture_logs() as logs, pytest.raises(PermissionError) as excinfo:
            resolve_verify(None)
        assert excinfo.value.filename == target
        assert _tls_warnings(logs) == []

    def test_empty_cert_file_counts_as_unset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """httpx reads the variable with os.environ.get(); an empty value is unset there too."""
        monkeypatch.setenv("SSL_CERT_FILE", "")
        with capture_logs() as logs:
            assert resolve_verify(None) is True
        assert _tls_warnings(logs) == []


class TestExistingCertEnv:
    """An SSL_CERT_FILE/SSL_CERT_DIR that exists is honoured, loaded once."""

    def test_existing_cert_file_is_used(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """The file really is loaded: one with no certificates makes building the session fail."""
        bundle = tmp_path / "empty.pem"
        bundle.write_text("")
        monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
        with capture_logs() as logs, pytest.raises(ssl.SSLError):
            certinext.session(client_id="a", client_secret="b")
        assert _tls_warnings(logs) == []

    def test_existing_cert_file_with_cas_builds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A real bundle (e.g. a TLS-inspecting proxy's CA) builds one shared context, no warning."""
        monkeypatch.setenv("SSL_CERT_FILE", certifi.where())
        with capture_logs() as logs, patch("certinext.client.httpx.Client") as client_cls:
            sess = certinext.session(client_id="a", client_secret="b")
        verify = _client(sess)._auth._verify
        assert isinstance(verify, ssl.SSLContext)
        assert client_cls.call_args.kwargs["verify"] is verify
        assert _tls_warnings(logs) == []

    def test_existing_cert_dir_is_loaded(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """An existing SSL_CERT_DIR becomes a capath context, with no warning."""
        monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
        with capture_logs() as logs:
            assert isinstance(resolve_verify(None), ssl.SSLContext)
        assert _tls_warnings(logs) == []

    def test_cert_file_is_passed_as_cafile(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """The usable-file branch loads that file, not some other store (a path distinct from certifi's)."""
        bundle = tmp_path / "proxy-ca.pem"
        bundle.write_text("placeholder; the loader is mocked\n", encoding="utf-8")
        monkeypatch.setenv("SSL_CERT_FILE", str(bundle))
        with patch("certinext._tls.ssl.create_default_context") as create:
            assert resolve_verify(None) is create.return_value
        create.assert_called_once_with(cafile=str(bundle))

    def test_relative_cert_dir_is_pinned_as_absolute_capath(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """OpenSSL reads capath lazily, so a relative SSL_CERT_DIR must survive a later chdir()."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("SSL_CERT_DIR", ".")
        with patch("certinext._tls.ssl.create_default_context") as create:
            assert resolve_verify(None) is create.return_value
        capath = create.call_args.kwargs["capath"]
        assert os.path.isabs(capath)
        assert os.path.samefile(capath, tmp_path)

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX resolves .. after a symlink; Windows doesn't")
    def test_cert_dir_through_symlink_dotdot_keeps_the_kernels_directory(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """link/../ca names the symlink target's sibling; abspath would pick cwd's own ca/ (R10)."""
        app, team = tmp_path / "app", tmp_path / "team"
        (team / "current").mkdir(parents=True)
        (team / "ca").mkdir()
        (app / "ca").mkdir(parents=True)
        (app / "link").symlink_to(team / "current", target_is_directory=True)
        monkeypatch.chdir(app)
        monkeypatch.setenv("SSL_CERT_DIR", "link/../ca")
        with patch("certinext._tls.ssl.create_default_context") as create:
            resolve_verify(None)
        capath = create.call_args.kwargs["capath"]
        assert os.path.isabs(capath)
        assert os.path.samefile(capath, team / "ca")

    def test_env_change_after_build_does_not_reach_token_request(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """The token request keeps the context resolved at build time, whatever the env says later."""
        monkeypatch.setenv("SSL_CERT_FILE", certifi.where())
        client = CertiNextClient("https://us-api.certinext.io", "https://us-api.certinext.io/oauth/token", "a", "b")
        built = client._auth._verify
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "gone.pem"))
        with capture_logs() as logs, patch("certinext.auth.httpx.post", return_value=_token_response()) as post:
            client._auth.get_token()
        assert post.call_args.kwargs["verify"] is built
        assert _tls_warnings(logs) == []


class TestWrongTypeCertEnv:
    """An SSL_CERT_FILE/SSL_CERT_DIR naming an existing path of the wrong type raises."""

    def test_cert_file_naming_a_directory_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Before rc4 this failed opaquely at build; it must never fall back to certifi silently."""
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path))
        with capture_logs() as logs, pytest.raises(IsADirectoryError) as excinfo:
            certinext.session(client_id="a", client_secret="b")
        assert excinfo.value.filename == str(tmp_path)
        assert "SSL_CERT_FILE" in str(excinfo.value)
        assert _tls_warnings(logs) == []

    def test_cert_dir_naming_a_file_raises(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Before rc4 every request failed CERTIFICATE_VERIFY_FAILED; now the build fails, naming it."""
        bundle = tmp_path / "ca.pem"
        bundle.write_text("")
        monkeypatch.setenv("SSL_CERT_DIR", str(bundle))
        with capture_logs() as logs, pytest.raises(NotADirectoryError) as excinfo:
            resolve_verify(None)
        assert excinfo.value.filename == str(bundle)
        assert "SSL_CERT_DIR" in str(excinfo.value)
        assert _tls_warnings(logs) == []


    def test_cert_file_naming_a_special_file_raises(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """A FIFO would block OpenSSL's open forever at build; it is refused before any open (R9)."""
        target = str(tmp_path / "ca.pem")
        monkeypatch.setenv("SSL_CERT_FILE", target)
        _fake_stat(monkeypatch, target, _fifo_stat())
        with (
            capture_logs() as logs,
            pytest.raises(OSError) as excinfo,
            patch("certinext._tls.ssl.create_default_context") as create,
        ):
            resolve_verify(None)
        assert excinfo.value.errno == errno.EINVAL
        assert excinfo.value.filename == target
        assert "SSL_CERT_FILE" in str(excinfo.value)
        create.assert_not_called()
        assert _tls_warnings(logs) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="needs a POSIX FIFO")
    def test_real_fifo_in_cert_file_does_not_hang(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """The real thing: with no writer, opening the FIFO would block; the build must fail fast."""
        fifo = tmp_path / "ca.pem"
        if sys.platform != "win32":  # always true here (skipif); lets type checkers see os.mkfifo
            os.mkfifo(fifo)
        monkeypatch.setenv("SSL_CERT_FILE", str(fifo))
        raised: list[BaseException] = []

        def build() -> None:
            """Resolve from the environment, recording what it raised."""
            try:
                resolve_verify(None)
            except BaseException as exc:
                raised.append(exc)

        worker = threading.Thread(target=build, daemon=True)
        worker.start()
        worker.join(timeout=5)
        assert not worker.is_alive(), "resolve_verify blocked opening a FIFO"
        assert len(raised) == 1
        assert isinstance(raised[0], OSError)
        assert raised[0].errno == errno.EINVAL


class TestExplicitVerify:
    """An explicit verify= wins over the environment."""

    def test_context_wins_over_missing_env(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """No warning, and both the API client and the token request get the caller's context."""
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing.pem"))
        ctx = ssl.create_default_context()
        with capture_logs() as logs, patch("certinext.client.httpx.Client") as client_cls:
            sess = certinext.session(client_id="a", client_secret="b", verify=ctx)
        assert _tls_warnings(logs) == []
        assert client_cls.call_args.kwargs["verify"] is ctx
        assert _client(sess)._auth._verify is ctx

    def test_path_wins_over_existing_env(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """A CA bundle path becomes a context, even when SSL_CERT_FILE names a usable file."""
        broken = tmp_path / "empty.pem"
        broken.write_text("")
        monkeypatch.setenv("SSL_CERT_FILE", str(broken))
        sess = certinext.session(client_id="a", client_secret="b", verify=Path(certifi.where()))
        assert isinstance(_client(sess)._auth._verify, ssl.SSLContext)

    def test_missing_path_names_the_file(self, tmp_path: Path) -> None:
        """Unlike ssl's own error, the FileNotFoundError says which file."""
        missing = tmp_path / "ca.pem"
        with pytest.raises(FileNotFoundError) as excinfo:
            certinext.session(client_id="a", client_secret="b", verify=str(missing))
        assert excinfo.value.filename == str(missing)

    def test_directory_path_says_directory(self, tmp_path: Path) -> None:
        """A directory exists, so 'does not exist' would mislead; it raises IsADirectoryError."""
        with pytest.raises(IsADirectoryError) as excinfo:
            certinext.session(client_id="a", client_secret="b", verify=tmp_path)
        assert excinfo.value.filename == str(tmp_path)

    def test_special_file_path_raises_before_opening(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    ) -> None:
        """An explicit FIFO is refused by type rather than handed to OpenSSL's blocking open (R9)."""
        target = str(tmp_path / "ca.pem")
        _fake_stat(monkeypatch, target, _fifo_stat())
        with pytest.raises(OSError) as excinfo, patch("certinext._tls.ssl.create_default_context") as create:
            resolve_verify(target)
        assert excinfo.value.errno == errno.EINVAL
        assert excinfo.value.filename == target
        create.assert_not_called()


class TestProxy:
    """proxy= reaches the transport; without it, environment proxies still apply."""

    def test_proxy_reaches_api_transport(self) -> None:
        """The API client routes through the given proxy."""
        sess = certinext.session(client_id="a", client_secret="b", proxy=_PROXY)
        assert _uses_proxy(_client(sess)._session)

    def test_proxy_reaches_token_request(self) -> None:
        """The token POST is sent with the same proxy."""
        sess = certinext.session(client_id="a", client_secret="b", proxy=_PROXY)
        with patch("certinext.auth.httpx.post", return_value=_token_response()) as post:
            _client(sess)._auth.get_token()
        assert post.call_args.kwargs["proxy"] == _PROXY

    def test_explicit_proxy_overrides_no_proxy(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """NO_PROXY is an environment setting too, so an explicit proxy overrides it (documented)."""
        monkeypatch.setenv("NO_PROXY", "certinext.io")
        sess = certinext.session(client_id="a", client_secret="b", proxy=_PROXY)
        assert _uses_proxy(_client(sess)._session)

    def test_environment_proxy_still_works(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """With no proxy=, HTTPS_PROXY is honoured as before."""
        monkeypatch.setenv("HTTPS_PROXY", _PROXY)
        sess = certinext.session(client_id="a", client_secret="b")
        assert _uses_proxy(_client(sess)._session)

    def test_no_proxy_anywhere_is_direct(self) -> None:
        """Control case: no proxy configured means a direct connection."""
        sess = certinext.session(client_id="a", client_secret="b")
        assert not _uses_proxy(_client(sess)._session)

    def test_token_request_without_proxy_passes_none(self) -> None:
        """proxy=None lets httpx.post fall back to environment proxies."""
        sess = certinext.session(client_id="a", client_secret="b")
        with patch("certinext.auth.httpx.post", return_value=_token_response()) as post:
            _client(sess)._auth.get_token()
        assert post.call_args.kwargs["proxy"] is None
