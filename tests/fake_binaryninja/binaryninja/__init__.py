"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names RPC Transport Reachability touches exist here.  Signatures, property
names and enum values follow the Binary Ninja 6.0 Python API
(``tests/test_api_conformance.py`` compares them with a local installation when
one is available).  State the tests inspect (registered commands, log lines,
messages, reports, scripted prompt answers) is recorded on module-level lists;
call :func:`reset` between tests.
"""

from __future__ import annotations

import enum
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

__version__ = "6.0.0-fake"
FAKE = True

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


# ---------------------------------------------------------------------------
# environment
# ---------------------------------------------------------------------------

UI_ENABLED = False


def core_ui_enabled() -> bool:
    return UI_ENABLED


# ---------------------------------------------------------------------------
# enums (values copied from binaryninja/enums.py)
# ---------------------------------------------------------------------------


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional",
    "hidden", "requiresRestart", "uiSelectionAction", "quickSettingsGroup",
}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []
    fail_reads = False

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if key in Settings.schema:
            return False
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        group = key.split(".", 1)[0]
        if "." not in key or group not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" in props and props["default"] is not None:
            expected = _SETTING_TYPES[props["type"]]
            default = props["default"]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        if Settings.fail_reads:
            raise RuntimeError("settings backend failure")
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key))

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        if key not in Settings.schema or Settings.schema[key]["type"] != "boolean" or not isinstance(value, bool):
            return False
        Settings.values[key] = value
        return True

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        if key not in Settings.schema or Settings.schema[key]["type"] != "string" or not isinstance(value, str):
            return False
        Settings.values[key] = value
        return True

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []
        cls.fail_reads = False


# ---------------------------------------------------------------------------
# plugin commands
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


# ---------------------------------------------------------------------------
# background tasks
# ---------------------------------------------------------------------------


class BackgroundTask:
    """Records progress and cancellation the way the tests inspect them."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# ---------------------------------------------------------------------------
# interaction (scripted answers)
# ---------------------------------------------------------------------------

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, Any]] = []
MESSAGES: List[Tuple[str, str, Any, Any]] = []


def queue_response(kind: str, value: Any) -> None:
    """Queue the answer of the next prompt of ``kind`` ('open', 'save', 'message_box')."""
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, default: Any = None) -> Any:
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else default


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    PROMPTS.append(("open", (prompt, ext)))
    return _answer("open")


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    PROMPTS.append(("save", (prompt, ext, default_name)))
    return _answer("save")


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    MESSAGES.append((title, text, buttons, icon))
    return _answer("message_box", MessageBoxButtonResult.OKButton)


# ---------------------------------------------------------------------------
# binary views
# ---------------------------------------------------------------------------


class FileMetadata:
    def __init__(self, filename: str = "sample.bin") -> None:
        self.filename = filename


class BinaryView:
    """Minimal view: a filename, metadata and a report sink."""

    def __init__(self, filename: str = "sample.bin") -> None:
        self._file = FileMetadata(filename)
        self.metadata: Dict[str, Any] = {}
        self.metadata_error: Optional[Exception] = None
        self.store_error: Optional[Exception] = None
        self.reports: List[Tuple[str, str, str]] = []

    @property
    def file(self) -> FileMetadata:
        return self._file

    def store_metadata(self, key: str, md: Any, isAuto: Optional[bool] = None) -> None:
        if self.store_error is not None:
            raise self.store_error
        self.metadata[key] = md

    def query_metadata(self, key: str) -> Any:
        if self.metadata_error is not None:
            raise self.metadata_error
        if key not in self.metadata:
            raise KeyError(key)
        return self.metadata[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def reset() -> None:
    """Forget everything recorded so far (registrations, logs, prompts, messages)."""
    global UI_ENABLED
    LOG.clear()
    RESPONSES.clear()
    PROMPTS.clear()
    MESSAGES.clear()
    Settings._reset()
    PluginCommand._reset()
    UI_ENABLED = False
