"""Check the Binary Ninja API surface the plugin uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core, so
its Python sources are parsed with ``ast``.  The module is skipped when no
installation is found; set ``BN_INSTALL_DIR`` to point at one.
"""

from __future__ import annotations

import ast
import inspect
import os

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    env = os.environ.get("BN_INSTALL_DIR")
    if env:
        yield env
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        path = os.path.join(base, "python", "binaryninja")
        if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "interaction.py")):
            return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_INSTALL_DIR)", allow_module_level=True)

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in tree(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name not in ("self", "cls")]


# (module, class or None, member, expected leading parameters, or None for attributes)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key", "resource"]),
    ("settings.py", "Settings", "get_string", ["key", "resource"]),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("plugin.py", "BackgroundTask", "progress", None),
    ("plugin.py", "BackgroundTask", "cancelled", None),
    ("settings.py", "Settings", "set_bool", ["key", "value", "resource", "scope"]),
    ("settings.py", "Settings", "set_string", ["key", "value", "resource", "scope"]),
    ("binaryview.py", "BinaryView", "query_metadata", ["key"]),
    ("binaryview.py", "BinaryView", "store_metadata", ["key", "md"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("binaryview.py", "BinaryView", "file", []),
    ("filemetadata.py", "FileMetadata", "filename", None),
    ("interaction.py", None, "get_open_filename_input", ["prompt", "ext"]),
    ("interaction.py", None, "get_save_filename_input", ["prompt", "ext", "default_name"]),
    ("interaction.py", None, "show_message_box", ["title", "text", "buttons", "icon"]),
    ("__init__.py", None, "core_ui_enabled", []),
    ("log.py", None, "log_debug", ["text", "logger"]),
    ("log.py", None, "log_info", ["text", "logger"]),
    ("log.py", None, "log_warn", ["text", "logger"]),
    ("log.py", None, "log_error", ["text", "logger"]),
]


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES, ids=lambda value: str(value))
def test_real_api_signature(module, class_name, name, expected):
    node = member(module, class_name, name)
    if expected is None:
        return
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), name
    assert parameters(node)[: len(expected)] == expected


@pytest.mark.parametrize("module, class_name, name, expected", [s for s in SIGNATURES if s[3]],
                         ids=lambda value: str(value))
def test_fake_matches_real_signature(module, class_name, name, expected):
    owner = getattr(fake, class_name) if class_name else fake
    target = getattr(owner, name)
    target = getattr(target, "fget", target)
    names = [p for p in inspect.signature(target).parameters if p not in ("self", "cls")]
    assert names[: len(expected)] == expected


def _enum_values(module, class_name):
    values = {}
    for node in find_class(module, class_name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value.value
    return values


@pytest.mark.parametrize("name", ["MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "SettingsScope"])
def test_fake_enum_values_match(name):
    real = _enum_values("enums.py", name)
    for member_ in getattr(fake, name):
        assert real.get(member_.name) == member_.value, (name, member_.name)


#: The enum members the glue modules use, which must exist in the real enums.
USED_ENUM_MEMBERS = [
    ("MessageBoxButtonSet", "OKButtonSet"),
    ("MessageBoxIcon", "InformationIcon"),
    ("MessageBoxIcon", "WarningIcon"),
    ("MessageBoxIcon", "ErrorIcon"),
]


@pytest.mark.parametrize("enum_name, member_name", USED_ENUM_MEMBERS, ids=lambda value: str(value))
def test_used_enum_members_exist_in_the_real_api(enum_name, member_name):
    assert member_name in _enum_values("enums.py", enum_name)
    assert hasattr(getattr(fake, enum_name), member_name)


def test_used_enum_members_cover_the_glue():
    used = set()
    for name in ("bn_adapter.py", "plugin.py"):
        with open(os.path.join(ROOT, "rpc_transport_reachability", name), encoding="utf-8") as handle:
            for node in ast.walk(ast.parse(handle.read())):
                if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute)
                        and isinstance(node.value.value, ast.Name) and node.value.value.id == "binaryninja"
                        and node.value.attr in {"MessageBoxButtonSet", "MessageBoxIcon"}):
                    used.add((node.value.attr, node.attr))
    assert used and used <= set(USED_ENUM_MEMBERS), sorted(used - set(USED_ENUM_MEMBERS))


def _star_exports():
    init = tree("__init__.py")
    names = {node.name for node in init.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    for node in init.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if any(alias.name == "*" for alias in node.names):
                module_tree = tree(f"{node.module}.py")
                declared = None
                for item in module_tree.body:
                    if isinstance(item, ast.Assign) and any(getattr(t, "id", None) == "__all__" for t in item.targets):
                        declared = {elt.value for elt in item.value.elts}
                for item in module_tree.body:
                    found = set()
                    if isinstance(item, (ast.FunctionDef, ast.ClassDef)):
                        found = {item.name}
                    elif isinstance(item, ast.ImportFrom):
                        found = {alias.asname or alias.name for alias in item.names}
                    elif isinstance(item, ast.Assign):
                        found = {t.id for t in item.targets if isinstance(t, ast.Name)}
                    names |= {n for n in found if not n.startswith("_") and (declared is None or n in declared)}
            else:
                names |= {alias.asname or alias.name for alias in node.names}
    return names


def test_plugin_uses_only_names_the_real_package_exports():
    referenced = set()
    for name in ("bn_adapter.py", "plugin.py"):
        with open(os.path.join(ROOT, "rpc_transport_reachability", name), encoding="utf-8") as handle:
            module_tree = ast.parse(handle.read())
        for node in ast.walk(module_tree):
            if isinstance(node, ast.ImportFrom) and node.module == "binaryninja":
                referenced |= {alias.name for alias in node.names}
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "binaryninja":
                referenced.add(node.attr)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
                    and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "binaryninja"
                    and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)):
                referenced.add(node.args[1].value)
    assert referenced, "the glue modules reference binaryninja"
    assert referenced <= _star_exports(), sorted(referenced - _star_exports())
