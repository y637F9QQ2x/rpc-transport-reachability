"""Plugin registration (settings and commands) and the command implementations.

``register`` is idempotent; the package entry point calls it once when Binary
Ninja loads the plugin. Every command asks for its filenames on the calling
thread, then reads its input (the analysis file the user picked, or this view's
metadata) and runs the pure core in a cancellable
:class:`~binaryninja.BackgroundTaskThread`, since a size-capped file can still
take long to read and decode: the grid and
its JSON rendering are bounded (both the cell count and the serialized size are
capped by :class:`~rpc_transport_reachability.core.model.Limits`), but at the
caps that work is large enough that it must not block the UI thread, so it is
polled for cancellation and reports from the background.
"""

from __future__ import annotations

import functools
import json
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Optional, Tuple

import binaryninja

from . import bn_adapter as adapter
from .core import build_matrix
from .core.errors import ParseError
from .core.report import markdown_report, plaintext_report, report_to_dict

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "AnalysisCancelled", "Options", "register"]

TITLE = "RPC Transport Reachability"
MENU = "RPC Transport Reachability\\"
SETTINGS_GROUP = "rpc_transport_reachability"

_REGISTERED = False

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("rpc_transport_reachability.showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report window after an analysis command.",
    }),
    ("rpc_transport_reachability.includeCleanCells", {
        "title": "Include non-exposed cells",
        "type": "boolean",
        "default": False,
        "description": ("List every transport-by-interface cell in the report, including local-only and "
                        "runtime-enforced local cells, not only the network-exposed and flagged ones."),
    }),
)
_DEFAULTS = {key: properties["default"] for key, properties in SETTINGS}


@dataclass(frozen=True)
class Options:
    show_report: bool = True
    include_clean: bool = False

    @classmethod
    def from_settings(cls) -> "Options":
        def read(key: str) -> bool:
            try:
                settings = binaryninja.Settings()
                if not settings.contains(key):
                    return bool(_DEFAULTS[key])
                return bool(settings.get_bool(key))
            except Exception:  # settings backend trouble: fall back to the default
                return bool(_DEFAULTS[key])

        return cls(
            show_report=read("rpc_transport_reachability.showReport"),
            include_clean=read("rpc_transport_reachability.includeCleanCells"),
        )


def _register_settings() -> None:
    settings = binaryninja.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            adapter.log("warn", f"could not register setting {key}")


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except ParseError as exc:
            adapter.log("error", f"{action.__name__}: {exc}")
            adapter.show_message(TITLE, str(exc), error=True)
            return None
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            adapter.show_message(TITLE, "The command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _title_for(bv: Any) -> str:
    name = ""
    try:
        name = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    except Exception:
        name = ""
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1]
    return f"{TITLE}: {leaf}" if leaf else TITLE


class AnalysisCancelled(Exception):
    """Raised inside a running task when the user cancels it; handled in ``run``."""


class _MatrixTask(binaryninja.BackgroundTaskThread):
    """Build and render the exposure matrix off the UI thread, cancellably.

    The core work (the grid build and its JSON rendering) is bounded by
    :class:`~rpc_transport_reachability.core.model.Limits` but can be large at
    the caps, so it runs here rather than inline. ``result`` holds the command's
    return value once ``run`` finishes (the dict, or the written path for an
    export); it stays ``None`` when the task is cancelled or fails.
    """

    def __init__(self, bv: Any, analysis: Any, options: Options, *, destination: Optional[str] = None,
                 source: Optional[str] = None, from_metadata: bool = False) -> None:
        super().__init__(f"{TITLE}: building the transport matrix", True)
        self.bv = bv
        self.analysis = analysis
        self.options = options
        self.destination = destination
        #: An analysis file to read inside ``run``, or ``from_metadata`` to read
        #: this view's metadata there; either replaces ``analysis``.
        self.source = source
        self.from_metadata = from_metadata
        self.result: Any = None

    def _raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise AnalysisCancelled()

    def _load(self) -> Any:
        """The analysis to analyze, read here (off the UI thread) when a source was given."""
        if self.source is not None:
            self.progress = f"{TITLE}: reading the analysis file"
            analysis = adapter.load_analysis_file(self.source)
            self._raise_if_cancelled()
            return analysis
        if self.from_metadata:
            self.progress = f"{TITLE}: reading the view metadata"
            analysis = adapter.analysis_from_metadata(self.bv)
            self._raise_if_cancelled()
            if analysis is None:
                adapter.show_message(TITLE, f"This view stores no analysis data under {adapter.METADATA_KEY}.",
                                     warning=True)
                adapter.log("warn", f"no analysis data under {adapter.METADATA_KEY}")
            return analysis
        return self.analysis

    def run(self) -> None:
        try:
            analysis = self._load()
            if analysis is None and self.from_metadata:
                return  # already reported by _load
            self.progress = f"{TITLE}: building the transport matrix"
            report = build_matrix(analysis, should_cancel=self._raise_if_cancelled)
            _log_truncation(report)
            data = report_to_dict(report, should_cancel=self._raise_if_cancelled)
            if self.destination is None:
                self._present(report)
                self.result = data
            else:
                self.progress = f"{TITLE}: writing the transport matrix"
                text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
                adapter.write_json(self.destination, text)
                flagged = len(report.flagged_cells)
                adapter.log("info", f"wrote the transport matrix ({flagged} flagged exposures) to {self.destination}")
                adapter.show_message(TITLE, f"Wrote {flagged} flagged exposure(s) to {self.destination}."
                                     + _truncation_note(report))
                self.result = self.destination
        except AnalysisCancelled:
            adapter.log("warn", f"{type(self).__name__}: cancelled")
        except ParseError as exc:
            adapter.log("error", f"{type(self).__name__}: {exc}")
            adapter.show_message(TITLE, str(exc), error=True)
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            adapter.show_message(TITLE, "The command failed; the details are in the log.", error=True)

    def _present(self, report: Any) -> None:
        title = _title_for(self.bv)
        summary = (f"{len(report.flagged_cells)} flagged exposure(s) across {len(report.protseqs)} transport(s) "
                   f"and {len(report.interfaces)} interface(s) of {report.module or 'the module'}")
        adapter.log("info", summary)
        if self.options.show_report:
            adapter.show_report(self.bv, title,
                                markdown_report(report, title, include_clean=self.options.include_clean),
                                plaintext_report(report, title, include_clean=self.options.include_clean))
        else:
            adapter.show_message(TITLE, summary + "." + _truncation_note(report))


def _log_truncation(report: Any) -> None:
    """Log every cap and truncation warning at warn level, so no dropped data goes unnoticed."""
    for warning in report.warnings:
        adapter.log("warn", warning)
    if report.truncated and not report.warnings:
        adapter.log("warn", "input truncated" + _seen_counts(report))


def _seen_counts(report: Any) -> str:
    return (f"; at least {report.protseqs_seen} protocol sequence(s) and {report.interfaces_seen} "
            f"interface(s) were present")


def _truncation_note(report: Any) -> str:
    """A message-box suffix naming truncation and warnings ('' when there are none)."""
    note = ""
    if report.truncated:
        note += " Input truncated" + _seen_counts(report) + "."
    if report.warnings:
        note += f" At least {len(report.warnings)} warning(s); see the log."
    return note


def _launch(task: _MatrixTask) -> Any:
    """Start ``task`` and return its result.

    Under Binary Ninja ``start`` returns at once and the task reports from the
    background (so ``result`` is ``None`` here, which the UI commands ignore);
    the test fake runs it synchronously, so ``result`` is already populated.
    """
    task.start()
    return task.result


def cmd_analyze_file(bv: Any) -> Optional[dict]:
    """Pick an exported analysis JSON file and report its transport exposure matrix."""
    path = binaryninja.get_open_filename_input("Exported RPC server analysis (JSON)", "*.json")
    if not path:
        return None
    return _launch(_MatrixTask(bv, None, Options.from_settings(), source=_decode_path(path)))


def cmd_analyze_metadata(bv: Any) -> Optional[dict]:
    """Report the transport exposure matrix of the analysis data stored in this view's metadata."""
    return _launch(_MatrixTask(bv, None, Options.from_settings(), from_metadata=True))


def cmd_export_json(bv: Any) -> Optional[str]:
    """Pick an analysis JSON file and write the full exposure matrix as JSON."""
    source = binaryninja.get_open_filename_input("Exported RPC server analysis (JSON)", "*.json")
    if not source:
        return None
    destination = binaryninja.get_save_filename_input("Write the transport matrix to", "*.json",
                                                      "transport-matrix.json")
    if not destination:
        return None
    return _launch(_MatrixTask(bv, None, Options.from_settings(), destination=_decode_path(destination),
                               source=_decode_path(source)))


def _decode_path(value: Any) -> str:
    """Binary Ninja returns a filename as str or bytes; normalize to str."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


#: ``(context, menu path, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("view", MENU + "Build Transport-To-Interface Matrix...",
     "Load an exported RPC server analysis (JSON) and report its transport exposure matrix",
     cmd_analyze_file, _valid_view),
    ("view", MENU + "Build Transport Matrix from View Metadata",
     "Report the transport exposure matrix for analysis data stored in this view's metadata",
     cmd_analyze_metadata, _valid_view),
    ("view", MENU + "Export Transport Matrix...",
     "Write the full transport exposure matrix for an exported analysis as JSON",
     cmd_export_json, _valid_view),
)


def _register_commands() -> None:
    for _context, name, description, action, is_valid in COMMANDS:
        binaryninja.PluginCommand.register(name, description, _safe(action), is_valid)


def register() -> bool:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    _register_commands()
    return True
