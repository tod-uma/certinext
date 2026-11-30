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

"""Where library log output goes (ADR 0031, #46) and the vendor correlation ID (#45).

Library modules log through :func:`certinext._log.get_logger`. Unconfigured,
that must never write to stdout; configured (by the CLI or an embedder), it
must behave exactly as ``structlog.get_logger`` did.
"""

import json
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest
import structlog
from structlog.testing import capture_logs

from certinext import RetryPolicy
from certinext._log import get_logger
from certinext.cli_support import DebugLogFormat, LogFormat, LogMode, setup_logging
from certinext.client import CertiNextClient

_BASE = "https://api.example.test"

#: Runs a real retried read in a fresh interpreter with neither structlog nor
#: stdlib logging configured, as an embedder that never touches logging would.
_UNCONFIGURED_SCRIPT = textwrap.dedent(
    """
    from unittest.mock import MagicMock

    import httpx

    from certinext import RetryPolicy
    from certinext.client import CertiNextClient

    responses = [
        httpx.Response(503, json={"title": "down"}, headers={"x-correlation-id": "vendor-123"}),
        httpx.Response(200, json={"ok": True}),
    ]
    client = CertiNextClient(
        "https://api.example.test", "https://api.example.test/oauth/token", "id", "secret",
        retry=RetryPolicy(sleep=lambda _: None),
    )
    client._auth = MagicMock()
    client._auth.get_token.return_value = "token"
    client._session = httpx.Client(transport=httpx.MockTransport(lambda request: responses.pop(0)))
    client.get("/x")
    """
)


def test_unconfigured_logging_never_writes_stdout() -> None:
    """With nothing configured, a retry warning goes to stderr and stdout stays empty.

    Before ADR 0031 structlog's default ``PrintLoggerFactory`` printed every
    event, debug included, to stdout, corrupting a Splunk modular input's
    XML stream.
    """
    result = subprocess.run(
        [sys.executable, "-c", _UNCONFIGURED_SCRIPT],
        capture_output=True, text=True, timeout=60, check=True,
    )
    assert result.stdout == ""
    assert "CertiNext read failed; retrying" in result.stderr
    assert "vendor-123" in result.stderr
    # stdlib's last-resort handler drops below WARNING.
    assert "CertiNext API response" not in result.stderr


def test_embedder_structlog_configuration_is_honoured(capsys: pytest.CaptureFixture[str]) -> None:
    """An embedder that configures structlog without stdlib logging keeps every level.

    UMS_certinext configures a print factory on stderr; pinning library
    loggers to stdlib would silently drop its INFO and DEBUG lines.
    """
    structlog.configure(
        processors=[structlog.processors.add_log_level, structlog.processors.JSONRenderer()],
        logger_factory=structlog.PrintLoggerFactory(sys.stderr),
    )
    log = get_logger("certinext.example")
    log.debug("library debug", n=1)
    log.info("library info", n=2)

    captured = capsys.readouterr()
    assert captured.out == ""
    lines = [json.loads(line) for line in captured.err.splitlines()]
    assert lines == [
        {"event": "library debug", "n": 1, "level": "debug"},
        {"event": "library info", "n": 2, "level": "info"},
    ]


_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+Z?|\b\d\d:\d\d:\d\d\b")


def _render(
    logger: object, capsys: pytest.CaptureFixture[str], debug_log: Path,
) -> tuple[str, str]:
    """Emit one INFO and one WARNING event and return what was written.

    Args:
        logger: The structlog logger to emit through.
        capsys: Captures stderr.
        debug_log: The debug-log file, emptied first.

    Returns:
        (stderr text, debug-log text), with timestamps masked.
    """
    debug_log.write_text("", encoding="utf-8")
    logger.info("cli event", status=503, attempt=1)  # type: ignore[attr-defined]
    logger.warning("cli warning", detail='say "hi"')  # type: ignore[attr-defined]
    for handler in __import__("logging").getLogger().handlers:
        handler.flush()
    err = capsys.readouterr().err
    return _TIMESTAMP.sub("<ts>", err), _TIMESTAMP.sub("<ts>", debug_log.read_text(encoding="utf-8"))


@pytest.mark.parametrize("log_format", [LogFormat.LOGFMT, LogFormat.JSON])
@pytest.mark.parametrize("debug_format", [DebugLogFormat.CONSOLE, DebugLogFormat.JSON])
@pytest.mark.parametrize("legacy_name", ["certinext.client", None])
def test_cli_output_unchanged(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    log_format: LogFormat,
    debug_format: DebugLogFormat,
    legacy_name: str | None,
) -> None:
    """Under the CLI's ``setup_logging``, the library logger renders as ``structlog.get_logger`` did.

    Covers the non-interactive stderr formats and both debug-log formats,
    and the modules that used to call ``structlog.get_logger()`` with no name
    (``_v3``, ``catalog`` and others).

    Args:
        capsys: Captures stderr.
        tmp_path: Holds the debug-log file.
        log_format: The stderr format under test.
        debug_format: The debug-log format under test.
        legacy_name: The name the old code passed, or None for nameless.
    """
    debug_log = tmp_path / "debug.log"
    setup_logging(
        0, log_format=log_format, log_mode=LogMode.VERBOSE,
        debug_log_path=debug_log, debug_log_format=debug_format,
    )
    legacy = structlog.get_logger(legacy_name) if legacy_name else structlog.get_logger()
    before = _render(legacy, capsys, debug_log)
    after = _render(get_logger("certinext.client"), capsys, debug_log)
    assert after == before
    assert "cli warning" in after[0]
    assert "cli event" in after[1]


def _client(*responses: httpx.Response, policy: RetryPolicy | None = None) -> CertiNextClient:
    """Build a client whose HTTP returns ``responses`` in order.

    Args:
        *responses: One response per request.
        policy: The retry policy, or None.

    Returns:
        The client, with token fetching mocked out.
    """
    queue = list(responses)
    client = CertiNextClient(_BASE, f"{_BASE}/oauth/token", "id", "secret", retry=policy)
    client._auth = MagicMock()
    client._auth.get_token.return_value = "token"
    client._session = httpx.Client(transport=httpx.MockTransport(lambda request: queue.pop(0)))
    return client


def test_every_response_logged_at_debug_with_vendor_id() -> None:
    """Each response, success included, logs method, path, status and the vendor ID."""
    client = _client(httpx.Response(200, json={"ok": True}, headers={"x-correlation-id": "abc"}))
    with capture_logs() as logs:
        client.get("/domains", params={"q": "secret.example.edu"})
    assert logs == [{
        "event": "CertiNext API response", "log_level": "debug",
        "method": "GET", "path": "/domains", "status": 200, "vendor_correlation_id": "abc",
    }]


def test_retry_warning_carries_vendor_id() -> None:
    """The retry warning names the failed call's vendor correlation ID."""
    client = _client(
        httpx.Response(503, json={"title": "down"}, headers={"x-correlation-id": "first"}),
        httpx.Response(200, json={"ok": True}),
        policy=RetryPolicy(sleep=lambda _: None),
    )
    with capture_logs() as logs:
        client.get("/x")
    warnings = [entry for entry in logs if entry["log_level"] == "warning"]
    assert len(warnings) == 1
    assert warnings[0]["vendor_correlation_id"] == "first"
