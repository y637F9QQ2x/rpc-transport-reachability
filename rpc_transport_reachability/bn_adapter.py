"""Binary Ninja glue: logging, the report window, and loading the supplied analysis data.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.

RPC Transport Reachability is a ``bn_analysis`` plugin: it consumes structured
analysis data produced by any exporter that writes the documented input schema
(the recovered ``RpcServerUseProtseq*`` call sites with their protocol-sequence
and endpoint string arguments, and the registered-interface inventory with its
``RPC_IF_*`` flags); it does not parse the binary's bytes itself. This adapter
therefore only reads that JSON (from a file the user picks or from a
view-metadata key an exporter writes), hands it to the pure core, and shows or
writes the result; the core makes every decision.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import binaryninja

from .core.errors import ParseError

__all__ = [
    "LOGGER_NAME",
    "METADATA_KEY",
    "analysis_from_metadata",
    "load_analysis_file",
    "log",
    "metadata_problem",
    "show_message",
    "show_report",
    "ui_enabled",
    "write_json",
]

LOGGER_NAME = "RPC Transport Reachability"
#: View-metadata key an exporter may write the analysis data under.
METADATA_KEY = "rpc_transport_reachability.analysis"
#: Hard cap on the size of an analysis JSON file the plugin will read (16 MiB).
MAX_FILE_BYTES = 16 * 1024 * 1024


def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the plugin's logger name."""
    writer = {
        "debug": binaryninja.log_debug,
        "info": binaryninja.log_info,
        "warn": binaryninja.log_warn,
        "error": binaryninja.log_error,
    }.get(level, binaryninja.log_info)
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    """Whether a Binary Ninja UI is present (False headless or when the probe fails)."""
    check = getattr(binaryninja, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    """Show a message box in the UI (a no-op headless, where the text was already logged)."""
    if not ui_enabled():
        return
    if error:
        icon = binaryninja.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = binaryninja.MessageBoxIcon.WarningIcon
    else:
        icon = binaryninja.MessageBoxIcon.InformationIcon
    binaryninja.show_message_box(title, text, binaryninja.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Show a Markdown report (falls back to the log when no view/UI is available)."""
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if ui_enabled() and callable(shower):
        shower(title, markdown, plaintext)
    else:
        log("info", plaintext)


def _coerce_json(raw: str, where: str) -> Any:
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ParseError(f"{where} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ParseError(f"{where} must be a JSON object describing one RPC server module")
    return data


def load_analysis_file(path: str) -> Any:
    """Read and JSON-decode an exported analysis description from ``path``.

    Raises :class:`~rpc_transport_reachability.core.errors.ParseError` when the
    file is missing, too large, not valid JSON, or not a JSON object.
    """
    target = Path(path)
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise ParseError(f"could not read {path}: {exc}") from exc
    if size > MAX_FILE_BYTES:
        raise ParseError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
    try:
        raw = target.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ParseError(f"could not read {path}: {exc}") from exc
    return _coerce_json(raw, path)


def analysis_from_metadata(bv: Any, key: str = METADATA_KEY) -> Optional[Any]:
    """The analysis data a view stores under ``key`` (None when absent or unreadable)."""
    getter = getattr(bv, "query_metadata", None) if bv is not None else None
    if not callable(getter):
        return None
    try:
        value = getter(key)
    except Exception:  # KeyError when absent, or any backend failure: treat as absent
        return None
    if isinstance(value, str):
        try:
            return _coerce_json(value, f"metadata {key}")
        except ParseError:
            return None
    return value if isinstance(value, dict) else None


def metadata_problem(bv: Any, key: str = METADATA_KEY) -> Optional[str]:
    """Why the data under ``key`` cannot be analyzed, or ``None`` when it is absent or usable.

    :func:`analysis_from_metadata` folds every failure to ``None``; this tells an
    absent key (``None``) apart from a malformed value (invalid JSON, a value
    that is not a JSON object) or a metadata backend failure, so the caller can
    show the real error instead of "no analysis data".
    """
    getter = getattr(bv, "query_metadata", None) if bv is not None else None
    if not callable(getter):
        return None
    try:
        value = getter(key)
    except KeyError:
        return None
    except Exception as exc:  # a backend failure is not "absent"
        return f"could not read metadata {key}: {exc}"
    if isinstance(value, str):
        try:
            _coerce_json(value, f"metadata {key}")
        except ParseError as exc:
            return str(exc)
        return None
    if isinstance(value, dict):
        return None
    return f"metadata {key} holds a {type(value).__name__}, not a JSON object describing one RPC server module"


def write_json(path: str, text: str) -> None:
    """Write ``text`` to ``path`` as UTF-8 (the caller renders the JSON)."""
    Path(path).write_text(text, encoding="utf-8")
