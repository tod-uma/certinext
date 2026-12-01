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

"""TLS trust and proxy settings shared by the API client and the token fetch.

httpx (``trust_env=True``) builds its SSL context from ``SSL_CERT_FILE`` or,
failing that, ``SSL_CERT_DIR``. Splunk 10.2 exports
``SSL_CERT_FILE=$SPLUNK_HOME/openssl/cert.pem`` without shipping the file, so
httpx raised a bare ``FileNotFoundError`` (no filename) the moment a session
was built (#49). A missing ``SSL_CERT_DIR`` is quieter but worse: the context
builds and every request then fails ``CERTIFICATE_VERIFY_FAILED``.

:func:`resolve_verify` decides what to hand httpx as ``verify=``. An explicit
value wins; an environment path that exists is honoured (a TLS-inspecting
proxy's CA is legitimate); one that names nothing is ignored with a single
WARNING and the bundled ``certifi`` store is used instead. ADR 0034.
"""

import os
import ssl
from typing import Literal

import certifi
import httpx

from ._log import get_logger

log = get_logger(__name__)

VerifySpec = ssl.SSLContext | str | os.PathLike[str]
"""What a caller may pass as ``verify=``: an SSL context or a CA bundle path."""

ProxySpec = httpx.Proxy | httpx.URL | str
"""What a caller may pass as ``proxy=``: anything ``httpx.Client(proxy=...)`` takes."""


def _certifi_context() -> ssl.SSLContext:
    """Build a default SSL context trusting only the bundled ``certifi`` store.

    Returns:
        A new client-side :class:`ssl.SSLContext` loaded from
        :func:`certifi.where`.
    """
    return ssl.create_default_context(cafile=certifi.where())


def _context_from_path(path: str | os.PathLike[str]) -> ssl.SSLContext:
    """Build an SSL context from a caller-supplied CA bundle path.

    httpx 0.28 deprecates ``verify=<str>``, so the library builds the context
    itself. The existence check is here because :mod:`ssl` raises
    ``FileNotFoundError`` with no filename, which is what made #49 hard to
    diagnose.

    Args:
        path: Path to a PEM CA bundle.

    Returns:
        An :class:`ssl.SSLContext` trusting the certificates in *path*.

    Raises:
        FileNotFoundError: If *path* is not an existing file; the exception's
            ``filename`` names it.
    """
    fspath = os.fspath(path)
    if not os.path.isfile(fspath):
        raise FileNotFoundError(2, "CA bundle passed as verify= does not exist", fspath)
    return ssl.create_default_context(cafile=fspath)


def resolve_verify(verify: VerifySpec | None) -> ssl.SSLContext | Literal[True]:
    """Return the ``verify=`` value to give httpx.

    Precedence (ADR 0034):

    1. An explicit *verify* (context, or a CA bundle path turned into one).
    2. ``SSL_CERT_FILE`` (else ``SSL_CERT_DIR``, matching httpx's own order)
       when it names an existing file (directory): ``True``, so httpx keeps
       honouring the environment.
    3. Such a variable naming nothing: one WARNING naming the variable and
       path, then the bundled ``certifi`` store.
    4. Neither set: ``True`` (httpx's default, ``certifi``).

    Call once per client: each call that hits case 3 logs the warning.

    Args:
        verify: The caller's ``verify=`` argument, or None to decide from the
            environment.

    Returns:
        An :class:`ssl.SSLContext`, or ``True`` to let httpx decide.

    Raises:
        FileNotFoundError: If *verify* is a path that does not exist.
    """
    if isinstance(verify, ssl.SSLContext):
        return verify
    if verify is not None:
        return _context_from_path(verify)
    # httpx reads these with os.environ.get(), so an empty value counts as unset.
    cert_file = os.environ.get("SSL_CERT_FILE")
    if cert_file:
        if os.path.isfile(cert_file):
            return True
        log.warning("SSL_CERT_FILE names a missing file; using the certifi CA bundle",
                    variable="SSL_CERT_FILE", path=cert_file)
        return _certifi_context()
    cert_dir = os.environ.get("SSL_CERT_DIR")
    if cert_dir:
        if os.path.isdir(cert_dir):
            return True
        log.warning("SSL_CERT_DIR names a missing directory; using the certifi CA bundle",
                    variable="SSL_CERT_DIR", path=cert_dir)
        return _certifi_context()
    return True
