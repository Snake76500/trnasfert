"""
Airflow 3 only: apply CustomFilter to the outputs that do not go through stdlib handler filters
(self.log / structlog, tracebacks, print()).
"""

from __future__ import annotations

import logging
import sys
import threading
from typing import Any

import structlog

_custom_filter: logging.Filter | None = None
_guard = threading.local()
_MAX_DEPTH = 10
# Technical keys added by Airflow/structlog: no need to scan them
_SKIPPED_KEYS = frozenset({"timestamp", "level", "logger", "logger_name", "filename", "lineno", "func_name"})


def _redact_text(text: str) -> str:
    """Run CustomFilter on an arbitrary string, through a throwaway LogRecord."""
    record = logging.makeLogRecord(
        {"name": __name__, "levelno": logging.INFO, "levelname": "INFO", "msg": text, "args": ()}
    )
    if not _custom_filter.filter(record):
        return "***"
    return record.getMessage()


def _redact_value(value: Any, depth: int = 0) -> Any:
    """Recursively redact structlog values (kwargs, structured tracebacks, objects)."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _redact_text(value)
    if depth >= _MAX_DEPTH:
        return "<log-filter: max depth reached>"
    if isinstance(value, dict):
        return {key: _redact_value(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_redact_value(item, depth + 1) for item in value]

    # Any other object will be serialized later: check its representation now
    text = repr(value)
    redacted = _redact_text(text)
    return value if redacted == text else redacted


def _safe_redact(value: Any) -> Any:
    """Never leak on error, never recurse if CustomFilter itself logs or prints."""
    if getattr(_guard, "active", False):
        return "<log-filter: nested output suppressed>"
    _guard.active = True
    try:
        return _redact_value(value)
    except Exception as exc:
        return f"<log-filter: redaction failed ({type(exc).__name__})>"
    finally:
        _guard.active = False


def _structlog_redactor(logger: Any, method_name: str, event_dict: dict) -> dict:
    """structlog processor applying CustomFilter to every user-provided value."""
    for key in list(event_dict):
        if key not in _SKIPPED_KEYS and not key.startswith("_"):
            event_dict[key] = _safe_redact(event_dict[key])
    return event_dict


class _RedactingStream:
    """Line-buffered proxy for sys.stdout / sys.stderr."""

    def __init__(self, stream):
        self._stream = stream
        self._buffer = ""
        self._lock = threading.RLock()

    def write(self, data: str) -> int:
        with self._lock:
            # print("a", secret) calls write() several times: wait for the end of the line
            complete, newline, self._buffer = (self._buffer + data).rpartition("\n")
            if newline:
                self._stream.write(_safe_redact(complete) + "\n")
        return len(data)

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def flush(self) -> None:
        with self._lock:
            pending, self._buffer = self._buffer, ""
            if pending:
                self._stream.write(_safe_redact(pending))
            self._stream.flush()

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


def _insert_before_renderer(processors: list) -> None:
    """The last processor renders the event to a string: we must run right before it."""
    if _structlog_redactor not in processors:
        processors.insert(len(processors) - 1, _structlog_redactor)


def install_airflow3_log_filter(custom_filter: logging.Filter, handlers: set[logging.Handler]) -> None:
    """Safe to call several times."""
    global _custom_filter
    _custom_filter = custom_filter

    # self.log and structlog loggers. Mutate the list IN PLACE: cached loggers keep a reference to it
    _insert_before_renderer(structlog.get_config()["processors"])

    # stdlib records are rendered by structlog too: this also covers their tracebacks
    for handler in handlers:
        formatter = handler.formatter
        if isinstance(formatter, structlog.stdlib.ProcessorFormatter):
            processors = list(formatter.processors)
            _insert_before_renderer(processors)
            formatter.processors = processors

    # print() and direct writes to stdout/stderr
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if not isinstance(stream, _RedactingStream):
            setattr(sys, name, _RedactingStream(stream))
