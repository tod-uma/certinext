---
status: accepted
date: 2026-11-30
---

# Library loggers use the program's structlog setup, or stdlib logging when there is none

## Context and problem statement

Library modules logged through `structlog.get_logger()`. When the importing
program never calls `structlog.configure`, structlog falls back to its
built-in `PrintLoggerFactory`, which prints every event, debug included, to
**stdout** (#46).

The certinext CLI never saw this: `setup_logging()` in `cli_support`
configures structlog with `structlog.stdlib.LoggerFactory()`, which routes
everything through stdlib `logging` to stderr and the debug log
([ADR 0007](0007-logfmt-default-for-non-interactive-logging.md),
[ADR 0011](0011-always-on-json-debug-log-sidecar.md)). Embedders did see it,
and the library is published for embedding. Any program whose stdout is a
protocol stream gets corrupted:

- a **Splunk modular input** (UMS_certinext), whose stdout is the XML event
  `<stream>`: a `RetryPolicy` retry warning or an OAuth token retry lands in
  the middle of it;
- a **stdio MCP server** ([IDEA-002](../wishlist/IDEA-002-mcp-server.md)),
  whose stdout is JSON-RPC;
- any script piping JSON or CSV to another tool.

Found by the UMS_certinext R3 external review and confirmed against the
v1.5.0rc1 source. Where should library log output go when the program has
not said?

## Decision drivers

- An unconfigured library must never write to stdout.
- CLI output (stderr logfmt/JSON, the debug log in either format) must not
  change.
- An embedder that configures structlog **without** stdlib logging must keep
  getting library events at every level. UMS_certinext does exactly this: it
  configures structlog to write to stderr itself.

## Considered options

- Keep `structlog.get_logger()` (status quo)
- Always bind library loggers to stdlib: `structlog.wrap_logger(logging.getLogger(__name__))`,
  the fix #46 proposed
- Honour the program's structlog configuration when there is one, else use
  stdlib logging

## Decision outcome

Chosen: **honour the program's structlog configuration, else stdlib**.

Every library module outside `certinext/cli/` gets its logger from the
private helper `certinext._log.get_logger(__name__)`. The helper returns
`structlog.wrap_logger()` around a small stand-in logger that chooses its
destination each time an event is emitted:

- if `structlog.is_configured()`, the configured `logger_factory` for that
  name, exactly what `structlog.get_logger(name)` would have used;
- otherwise `logging.getLogger(name)`. With stdlib logging also
  unconfigured, its last-resort handler writes WARNING and above to stderr
  and drops the rest.

The choice is made per event, not at import, because library modules are
imported before the program configures logging. Processors and the bound-
logger API still come from structlog's configuration, so call sites are
unchanged.

### Consequences

- Good: an unconfigured embedder's stdout stays clean. Warnings appear on
  stderr as one plain line; debug and info are dropped, as is conventional
  for a library.
- Good: the CLI renders exactly as before, including the modules that used
  to call `get_logger()` with no name (`_v3`, `catalog` and others), which
  now pass `__name__`.
- Good: an embedder's own structlog setup keeps every level, whatever
  logger factory it chose.
- Bad: about 30 lines of private code depending on structlog's public
  `is_configured()` and `get_config()`, plus one extra lookup per log call.
- Neutral: an embedder that configures structlog but leaves its default
  print factory still gets stdout. That is now its own explicit choice.
- Neutral: `certinext/cli/` keeps `structlog.get_logger()`; the CLI always
  configures logging before it logs.

### Confirmation

`tests/test_library_logging.py`:

- runs a real retried read in a fresh interpreter with nothing configured
  and asserts stdout is empty and the warning is on stderr (this test fails
  against v1.5.0rc1);
- asserts an embedder's print-factory configuration receives DEBUG and INFO;
- renders the same events through the old and new loggers under
  `setup_logging()` and asserts identical output for logfmt and JSON
  stderr, and for both debug-log formats, named and nameless.

A new library module uses `certinext._log.get_logger(__name__)`; review
flags a bare `structlog.get_logger()` outside `certinext/cli/`.

## Pros and cons of the options

### Keep `structlog.get_logger()`

- Good, because nothing changes.
- Bad, because unconfigured embedders get every event on stdout, which is
  the bug.

### Always stdlib

- Good, because it is one line per module and needs no helper.
- Good, because the CLI is unaffected: it already routes to those stdlib
  loggers.
- Bad, because an embedder that configured structlog with its own factory
  (UMS_certinext) silently loses library INFO and DEBUG until it also
  configures a stdlib handler. Nothing errors; the lines just stop.

### Honour the configuration, else stdlib

- Good, because it fixes the unconfigured case without changing either
  configured case.
- Bad, because it is a small piece of custom code rather than a structlog
  idiom.

## More information

- Issue #46; review record: apps-meta `docs/reviews/ums-certinext-r3.md`.
- [structlog: configuration](https://www.structlog.org/en/stable/configuration.html):
  `is_configured()`, `get_config()`, `wrap_logger()`, and the default
  `PrintLoggerFactory`.
- [structlog: standard library logging](https://www.structlog.org/en/stable/standard-library.html)
- [Python logging: configuring logging for a library](https://docs.python.org/3/howto/logging.html#configuring-logging-for-a-library)
- [Python logging: `lastResort`](https://docs.python.org/3/library/logging.html#logging.lastResort)

---
> **AI-assistant disclaimer:** Drafted by Claude Code (Claude Opus 5.5,
> `claude-opus-5-5`) from a conversation with Tod Detre. May contain
> inaccuracies or hallucinated details; verify specifics against current
> sources before relying on them.
