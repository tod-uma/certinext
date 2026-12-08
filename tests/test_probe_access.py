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

"""Failure notes in scripts/probe_access.py: vendor-ticket facts in, values and secrets out."""

import importlib.util
from pathlib import Path
from types import ModuleType

import httpx
import pytest

from certinext.exceptions import CertiNextAPIError, CertiNextAuthError, CertiNextNotFoundError


@pytest.fixture(scope="module")
def pa() -> ModuleType:
    """Load scripts/probe_access.py as a module (it is not a package)."""
    path = Path(__file__).resolve().parent.parent / "scripts" / "probe_access.py"
    spec = importlib.util.spec_from_file_location("probe_access", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _response(status: int, headers: dict[str, str] | None = None) -> httpx.Response:
    """Build a response with the given headers.

    Args:
        status: HTTP status.
        headers: Response headers.

    Returns:
        The response.
    """
    return httpx.Response(status, headers=headers or {}, request=httpx.Request("GET", "https://api.example.test/x"))


def test_api_error_keeps_status_ems_code_and_correlation_id(pa: ModuleType) -> None:
    """What a vendor ticket needs survives; the free-text detail and its path do not."""
    body = {"detail": "EMS-1004 Access denied for host.example.edu", "path": "/api/v3/orders/id-123"}
    exc = CertiNextNotFoundError(404, body, response=_response(404, {"x-correlation-id": "corr-1"}))
    note = pa._failure_note(exc)
    assert note == "CertiNextNotFoundError HTTP 404 EMS-1004 [x-correlation-id: corr-1]"
    assert "example.edu" not in note and "id-123" not in note


def test_api_error_without_code_or_header(pa: ModuleType) -> None:
    """A bare error still reports its class and status."""
    assert pa._failure_note(CertiNextAPIError(500, "boom")) == "CertiNextAPIError HTTP 500"


def test_auth_error_uses_body_free_summary(pa: ModuleType) -> None:
    """A token response can hold credentials, so only the status line is reported."""
    exc = CertiNextAuthError("token failed: secret-ish body", 401, "Unauthorized", body={"access_token": "tok"})
    note = pa._failure_note(exc)
    assert note == "CertiNextAuthError: token request: 401 Unauthorized"
    assert "tok" not in note.replace("token", "")


def test_transport_error_is_class_only(pa: ModuleType) -> None:
    """Transport messages can carry the request URL, so only the class is reported."""
    assert pa._failure_note(httpx.ConnectTimeout("timed out to https://api.example.test/x")) == "ConnectTimeout"
