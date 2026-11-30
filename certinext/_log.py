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

"""Library loggers that never write to stdout unless the program asks (ADR 0031).

``structlog.get_logger()`` with structlog unconfigured uses structlog's
built-in ``PrintLoggerFactory``, which prints every event, debug included, to
**stdout**. That corrupts any program whose stdout is a protocol stream: a
Splunk modular input's XML ``<stream>``, a stdio MCP server's JSON-RPC, or
piped JSON/CSV (#46).

:func:`get_logger` keeps structlog's processors and bound-logger API, but picks
the underlying logger when each event is emitted:

- **structlog configured** (the certinext CLI, or an embedder that called
  :func:`structlog.configure`): the configured ``logger_factory``, exactly as
  ``structlog.get_logger(name)`` would use. Output is unchanged.
- **structlog not configured:** :func:`logging.getLogger` for the module.
  With stdlib logging unconfigured too, its last-resort handler writes
  WARNING and above to **stderr** and drops the rest, as a library should.
"""

import logging
from typing import Any

import structlog


class _LibraryLogger:
    """Underlying logger that resolves its destination on every call.

    Passed to :func:`structlog.wrap_logger` as the wrapped logger. The bound
    logger runs the configured (or default) processors and then calls a
    method such as ``warning`` on this object, which forwards it to the
    logger chosen by :meth:`_target`. Deciding per call, not at import,
    matters because library modules are imported before the program
    configures logging.

    Args:
        name: The stdlib logger name, normally the calling module's
            ``__name__``.
    """

    def __init__(self, name: str) -> None:
        """Store the logger name.

        Args:
            name: The stdlib logger name to use.
        """
        self._name = name

    def _target(self) -> Any:
        """Return the logger this event should go to.

        Returns:
            The configured structlog ``logger_factory``'s logger for this name
            when structlog is configured; otherwise the stdlib logger.
        """
        if structlog.is_configured():
            return structlog.get_config()["logger_factory"](self._name)
        return logging.getLogger(self._name)

    def __getattr__(self, method: str) -> Any:
        """Forward a logging method (``debug``, ``warning``, ...) to the current target.

        Args:
            method: The attribute the bound logger asked for.

        Returns:
            That attribute of the current target logger.
        """
        return getattr(self._target(), method)

    def __repr__(self) -> str:
        """Return a short description naming the logger.

        Returns:
            ``<_LibraryLogger name>``.
        """
        return f"<_LibraryLogger {self._name}>"


def get_logger(name: str) -> Any:
    """Return a structlog logger for library code that never defaults to stdout.

    Use instead of ``structlog.get_logger()`` in every library module::

        log = get_logger(__name__)

    Args:
        name: The module's ``__name__``.

    Returns:
        A lazy structlog bound-logger proxy, as ``structlog.get_logger``
        returns, whose underlying logger is a :class:`_LibraryLogger`.
    """
    return structlog.wrap_logger(_LibraryLogger(name))
