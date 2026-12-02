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
proxy's CA is legitimate) and resolved once, so the API client and every
later token request share one context; one that names nothing is ignored
with a single WARNING and the bundled ``certifi`` store is used instead; one
that exists but is the wrong type (a directory or special file in
``SSL_CERT_FILE``, anything but a directory in ``SSL_CERT_DIR``) is a
configuration error and raises. ADR 0034.
"""

import errno
import os
import ssl
import stat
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


def _stat_or_none(path: str) -> os.stat_result | None:
    """Stat *path*, following symlinks, treating "not there" as None.

    One ``stat`` call classifies the path, so a FIFO or other special file is
    seen for what it is before OpenSSL opens it (opening a FIFO with no writer
    blocks forever, and no request timeout covers client construction).

    Args:
        path: The path to classify.

    Returns:
        The stat result, or None when *path* (or a component of it) does not
        exist, including a dangling symlink.

    Raises:
        OSError: For any other stat failure (for example ``PermissionError``
            on a directory the process cannot search), with ``filename`` set.
    """
    try:
        return os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


def _require_regular_file(st: os.stat_result, path: str, what: str) -> None:
    """Raise unless *st* describes a regular file usable as a CA bundle.

    Args:
        st: The stat result for *path*.
        path: The path, for the exception's ``filename``.
        what: How to name the source in the message, e.g. ``"SSL_CERT_FILE"``.

    Raises:
        IsADirectoryError: If *path* is a directory.
        OSError: ``EINVAL`` if *path* is a FIFO, socket, device or other
            special file.
    """
    if stat.S_ISDIR(st.st_mode):
        raise IsADirectoryError(errno.EISDIR, f"{what} names a directory, not a CA bundle file", path)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"{what} names a special file (FIFO, socket or device), not a CA bundle file",
                      path)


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
        FileNotFoundError: If *path* does not exist; the exception's
            ``filename`` names it.
        IsADirectoryError: If *path* is a directory, likewise named.
        OSError: If *path* is a special file (``EINVAL``), or can't be
            stat'ed (for example ``PermissionError``), likewise named.
    """
    fspath = os.fspath(path)
    st = _stat_or_none(fspath)
    if st is None:
        raise FileNotFoundError(errno.ENOENT, "CA bundle passed as verify= does not exist", fspath)
    _require_regular_file(st, fspath, "verify=")
    return ssl.create_default_context(cafile=fspath)


def _anchor_to_cwd(path: str) -> str:
    """Make *path* absolute against the current directory, naming the same directory.

    OpenSSL consults ``capath`` lazily, so a relative ``SSL_CERT_DIR`` must
    survive a later ``chdir()``. :func:`os.path.abspath` won't do on POSIX:
    it collapses ``link/..`` lexically, while the kernel resolves ``..``
    from the symlink's target, so the two can name different directories.
    Joining keeps every component for the kernel to resolve. Windows
    resolves ``..`` lexically itself, so ``abspath`` (which also handles
    drive-relative paths such as ``C:certs``) matches what it would open.

    Args:
        path: The directory path, relative or absolute.

    Returns:
        *path* unchanged if already absolute (POSIX), else an absolute
        spelling of the same directory.
    """
    if os.name == "nt":
        return os.path.abspath(path)
    return os.path.join(os.getcwd(), path)


def _context_from_env(variable: str, path: str) -> ssl.SSLContext:
    """Build the SSL context an ``SSL_CERT_FILE``/``SSL_CERT_DIR`` value asks for.

    Mirrors httpx's own use of the variable (``cafile=`` for the file,
    ``capath=`` for the directory), but resolves it once here so a later
    token request can't pick up a changed environment. A file's certificates
    are read now; a directory's are looked up by OpenSSL as needed, so only
    its path, anchored to the current directory, is fixed here.

    Args:
        variable: ``"SSL_CERT_FILE"`` or ``"SSL_CERT_DIR"``.
        path: The variable's non-empty value.

    Returns:
        A context trusting *path*, or the bundled ``certifi`` store (after
        one WARNING naming *variable* and *path*) when *path* doesn't exist.

    Raises:
        IsADirectoryError: If ``SSL_CERT_FILE`` names an existing directory.
        NotADirectoryError: If ``SSL_CERT_DIR`` names an existing
            non-directory.
        OSError: If ``SSL_CERT_FILE`` names a special file (``EINVAL``), or
            *path* can't be stat'ed for a reason other than not existing
            (for example ``PermissionError``).
    """
    want_dir = variable == "SSL_CERT_DIR"
    st = _stat_or_none(path)
    if st is None:
        kind = "directory" if want_dir else "file"
        log.warning(f"{variable} names a missing {kind}; using the certifi CA bundle",
                    variable=variable, path=path)
        return _certifi_context()
    if want_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise NotADirectoryError(errno.ENOTDIR, f"{variable} names something that is not a directory", path)
        return ssl.create_default_context(capath=_anchor_to_cwd(path))
    _require_regular_file(st, path, variable)
    return ssl.create_default_context(cafile=path)


def resolve_verify(verify: VerifySpec | None) -> ssl.SSLContext | Literal[True]:
    """Return the ``verify=`` value to give httpx.

    Precedence (ADR 0034):

    1. An explicit *verify* (context, or a CA bundle path turned into one).
    2. ``SSL_CERT_FILE`` (else ``SSL_CERT_DIR``, matching httpx's own order)
       naming an existing file (directory): a context built from it now,
       so later token requests can't pick up a changed environment.
    3. Such a variable naming nothing: one WARNING naming the variable and
       path, then the bundled ``certifi`` store.
    4. Such a variable naming an existing path of the wrong type: raise.
    5. Neither set: ``True`` (httpx's default, ``certifi``).

    Call once per client: each call that hits case 3 logs the warning.

    Args:
        verify: The caller's ``verify=`` argument, or None to decide from the
            environment.

    Returns:
        An :class:`ssl.SSLContext`, or ``True`` to let httpx decide.

    Raises:
        FileNotFoundError: If *verify* is a path that does not exist.
        IsADirectoryError: If *verify* names a directory, or *verify* is
            None and the selected ``SSL_CERT_FILE`` names an existing one.
        NotADirectoryError: If *verify* is None and the selected
            ``SSL_CERT_DIR`` names an existing non-directory.
        OSError: If the CA bundle (*verify*, or the selected
            ``SSL_CERT_FILE``) is a special file (``EINVAL``), or the path
            can't be stat'ed for a reason other than not existing (the OS
            error, naming the path but not the variable).
        ssl.SSLError: If the CA file or directory can't be loaded (for
            example a bundle with no certificates).
    """
    if isinstance(verify, ssl.SSLContext):
        return verify
    if verify is not None:
        return _context_from_path(verify)
    # httpx reads these with os.environ.get(), so an empty value counts as unset.
    for variable in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        path = os.environ.get(variable)
        if path:
            return _context_from_env(variable, path)
    return True
