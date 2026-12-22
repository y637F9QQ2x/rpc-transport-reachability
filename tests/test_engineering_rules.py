"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import io
import os
import re
import sys
import tokenize
import unicodedata

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = "rpc_transport_reachability"
PACKAGE = os.path.join(ROOT, PACKAGE_DIR)
CORE = os.path.join(PACKAGE, "core")
BN_FILES = {os.path.join(PACKAGE, name) for name in ("bn_adapter.py", "plugin.py")}
CORE_MODULES = ("errors", "coerce", "model", "protseq", "interfaces", "matrix", "report")


def _python_files(base: str) -> list:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name not in ("__pycache__", ".pytest_cache"))
        found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return found


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(CORE)
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((0, alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_the_required_layout_exists():
    names = {_rel(path) for path in PACKAGE_FILES}
    required = {
        "__init__.py",
        f"{PACKAGE_DIR}/__init__.py",
        f"{PACKAGE_DIR}/bn_adapter.py",
        f"{PACKAGE_DIR}/plugin.py",
        f"{PACKAGE_DIR}/core/__init__.py",
    } | {f"{PACKAGE_DIR}/core/{module}.py" for module in CORE_MODULES}
    assert required <= names
    tests = {_rel(path) for path in TEST_FILES}
    assert {
        "tests/conftest.py",
        "tests/fake_binaryninja/binaryninja/__init__.py",
        "tests/test_adapter.py",
        "tests/test_plugin.py",
        "tests/test_manifest.py",
        "tests/test_registration.py",
        "tests/test_core_fuzz.py",
        "tests/test_api_conformance.py",
    } <= tests
    for module in CORE_MODULES:
        assert f"tests/test_core_{module}.py" in tests, module


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports the non-stdlib module {module}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_never_mentions_binaryninja_imports(path):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    assert "import binaryninja" not in source and "from binaryninja" not in source


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != PACKAGE_DIR, f"{_rel(path)} imports its own package absolutely"
        if top == "binaryninja":
            assert path in BN_FILES, f"{_rel(path)} must not import binaryninja"
        else:
            assert top != "binaryninjaui", f"{_rel(path)} must not import binaryninjaui"
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_has_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1
    assert first.module == f"{PACKAGE_DIR}.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    (except_handler,) = handler.handlers
    assert isinstance(except_handler.type, ast.Name) and except_handler.type.id == "ImportError"


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc", "requests",
    "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio",
}
DANGEROUS_OS = {"system", "popen", "startfile", "fork", "forkpty", "remove", "unlink"}


def _dangerous_os(name: str) -> bool:
    return name in DANGEROUS_OS or name.startswith(("spawn", "exec", "posix_spawn"))


def _forbidden_os_uses(tree: ast.AST) -> list:
    aliases = {"os"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update(alias.asname for alias in node.names if alias.name == "os" and alias.asname)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and not node.level and node.module == "os":
            found.extend(f"line {node.lineno}: from os import {alias.name}"
                         for alias in node.names if alias.name == "*" or _dangerous_os(alias.name))
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in aliases:
                if _dangerous_os(func.attr):
                    found.append(f"line {node.lineno}: {func.value.id}.{func.attr}()")
    return found


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_network_or_telemetry(path):
    tree = _tree(path)
    for level, module, _ in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "importlib":
                    assert func.attr != "import_module", f"{_rel(path)}:{node.lineno}"
    assert not _forbidden_os_uses(tree), f"{_rel(path)}: {_forbidden_os_uses(tree)}"


def test_the_os_check_catches_every_form():
    for source in (
        "from os import execvp",
        "from os import path, system as run",
        "from os import *",
        "import os as o\no.system('x')",
        "import os\nos.posix_spawnp('x', ['x'], {})",
        "import os\nos.spawnlpe(0, 'x', 'x', {})",
        "import os\nos.execvpe('x', ['x'], {})",
        "import os\nos.forkpty()",
        "import os\nos.unlink('x')",
        "import os\nos.remove('x')",
    ):
        assert _forbidden_os_uses(ast.parse(source)), source
    harmless = "import os\nos.path.join('a', 'b')\nos.getcwd()\nfrom os import path, sep"
    assert _forbidden_os_uses(ast.parse(harmless)) == []


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_no_file_io(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("write_text", "write_bytes", "read_text", "read_bytes", "mkdir"), _rel(path)


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound once to immutable values (or functions/classes)."""
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"]:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            f"{_rel(path)}:{node.lineno} binds a mutable container at module level")
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict"}, f"{_rel(path)}:{node.lineno}"
    for node in ast.walk(tree):
        assert not isinstance(node, (ast.Global, ast.Nonlocal)), f"{_rel(path)}:{node.lineno} uses global state"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_raises_only_its_own_errors_or_argument_errors(path):
    allowed = {"ParseError", "LimitError", "TransportError", "TypeError", "ValueError"}
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Raise) and node.exc is not None:
            target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            name = target.id if isinstance(target, ast.Name) else getattr(target, "attr", "")
            assert name in allowed, f"{_rel(path)}:{node.lineno} raises {name}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_the_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path, feature_version=(3, 10))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Match)], "keep to if/elif"


NEWER_NAMES = {
    ("typing", "Self"), ("typing", "override"), ("typing", "Never"), ("typing", "LiteralString"),
    ("typing", "assert_never"), ("typing", "reveal_type"), ("typing", "TypeVarTuple"), ("typing", "Unpack"),
    ("typing", "TypeAliasType"), ("datetime", "UTC"), ("itertools", "batched"), ("enum", "StrEnum"),
    ("contextlib", "chdir"), ("hashlib", "file_digest"), ("asyncio", "TaskGroup"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_modules_with_code_postpone_annotations(path):
    tree = _tree(path)
    if not any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return
    assert any(isinstance(node, ast.ImportFrom) and node.module == "__future__" and
               any(a.name == "annotations" for a in node.names) for node in tree.body), _rel(path)


def test_text_files_are_utf8_lf_without_bom():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or name in ("LICENSE", ".gitignore",
                                                                                    ".gitattributes"):
                with open(os.path.join(directory, name), "rb") as handle:
                    raw = handle.read()
                assert not raw.startswith(b"\xef\xbb\xbf"), name
                assert b"\r" not in raw, f"{name} has CR line endings"
                raw.decode("utf-8")


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_invisible_or_bidi_characters_in_sources(path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    assert not [(i, hex(ord(c))) for i, c in enumerate(text) if unicodedata.category(c) == "Cf"]


def test_no_em_or_en_dashes_in_shipped_text():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or name in ("LICENSE", ".gitignore",
                                                                                    ".gitattributes"):
                with open(os.path.join(directory, name), encoding="utf-8") as handle:
                    text = handle.read()
                assert "\u2014" not in text and "\u2013" not in text, name


PERF_VARIABLE = "RPC_TRANSPORT_REACHABILITY_PERF"
CLOCKS = {
    "perf_counter", "perf_counter_ns", "monotonic", "monotonic_ns", "process_time", "process_time_ns", "thread_time",
    "thread_time_ns", "time", "time_ns",
}


def _ungated_timing_asserts(tree: ast.AST) -> list:
    imported = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "time"
        for alias in node.names
        if alias.name in CLOCKS
    }
    # The names the time module itself is bound to: "time", plus every
    # "import time as t" alias, so t.perf_counter() is caught too.
    modules = {"time"} | {
        alias.asname
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
        if alias.name == "time" and alias.asname
    }

    def reads_clock(expr: ast.AST, derived: set) -> bool:
        for node in ast.walk(expr):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in modules:
                    if func.attr in CLOCKS:
                        return True
                if isinstance(func, ast.Name) and func.id in imported:
                    return True
            if isinstance(node, ast.Name) and node.id in derived:
                return True
        return False

    derived: set = set()
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                if reads_clock(node.value, derived):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for name in (n for target in targets for n in ast.walk(target) if isinstance(n, ast.Name)):
                        if name.id not in derived:
                            derived.add(name.id)
                            changed = True

    def clock_comparison(expr: ast.AST) -> bool:
        return any(isinstance(node, ast.Compare) and reads_clock(node, derived) for node in ast.walk(expr))

    def fails(statements: list) -> bool:
        for node in (n for statement in statements for n in ast.walk(statement)):
            if isinstance(node, ast.Raise):
                return True
            if isinstance(node, ast.Call):
                func = node.func
                if (isinstance(func, ast.Attribute) and func.attr == "fail") or \
                        (isinstance(func, ast.Name) and func.id == "fail"):
                    return True
        return False

    found = []

    def visit(node: ast.AST, gated: bool) -> None:
        if isinstance(node, ast.If):
            gate = any(isinstance(n, ast.Constant) and n.value == PERF_VARIABLE for n in ast.walk(node.test))
            if not gated and not gate and clock_comparison(node.test) and fails(node.body):
                found.append(node.lineno)
            for child in node.body:
                visit(child, gated or gate)
            for child in node.orelse:
                visit(child, gated)
            return
        if isinstance(node, ast.Assert) and not gated and clock_comparison(node):
            found.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, gated)

    visit(tree, False)
    return found


@pytest.mark.parametrize("path", TEST_FILES, ids=_rel)
def test_no_wall_clock_budget_runs_by_default(path):
    assert not _ungated_timing_asserts(_tree(path)), f"{_rel(path)}: lines {_ungated_timing_asserts(_tree(path))}"


def test_the_timing_check_catches_every_form():
    flagged = "import time\nstarted = time.perf_counter()\nassert time.perf_counter() - started < 30"
    assert _ungated_timing_asserts(ast.parse(flagged))
    gated = ("import os, time\nstarted = time.perf_counter()\nif os.environ.get('RPC_TRANSPORT_REACHABILITY_PERF'):\n"
             "    assert time.perf_counter() - started < 30")
    assert _ungated_timing_asserts(ast.parse(gated)) == []


def test_the_timing_check_catches_a_module_alias():
    aliased = "import time as t\nstarted = t.perf_counter()\nassert t.perf_counter() - started < 30"
    assert _ungated_timing_asserts(ast.parse(aliased))
    direct = "import time as clock\nassert clock.monotonic() < 5"
    assert _ungated_timing_asserts(ast.parse(direct))
    gated = ("import os\nimport time as t\nstarted = t.perf_counter()\n"
             "if os.environ.get('RPC_TRANSPORT_REACHABILITY_PERF'):\n    assert t.perf_counter() - started < 30")
    assert _ungated_timing_asserts(ast.parse(gated)) == []
    unrelated = "import other as t\nassert t.perf_counter() < 5"
    assert _ungated_timing_asserts(ast.parse(unrelated)) == []


MACHINE_PATHS = tuple(a + b for a, b in ((b"/ho", b"me/"), (b"/Us", b"ers/"), (b":\\Us", b"ers"),
                                         (b":/Us", b"ers"), (b"AppD", b"ata"), (b":/To", b"ols"),
                                         (b":\\To", b"ols")))


def test_shipped_files_name_no_machine_paths():
    shipped = PACKAGE_FILES + TEST_FILES + [os.path.join(ROOT, name) for name in (
        "README.md", "plugin.json", "pyproject.toml", "LICENSE", ".gitignore", ".gitattributes",
        os.path.join(".github", "workflows", "ci.yml"), os.path.join(".github", "workflows", "release.yml"))]
    for path in shipped:
        with open(path, "rb") as handle:
            raw = handle.read()
        for needle in MACHINE_PATHS:
            assert needle not in raw, (_rel(path), needle)


ATTRIBUTION_PHRASES = ("co-authored" + "-by", "generated " + "with cl" + "aude", "anthro" + "pic", "cl" + "aude" + ".ai")


def test_no_ai_attribution_anywhere():
    paths = PACKAGE_FILES + TEST_FILES + [os.path.join(ROOT, name) for name in ("README.md", "plugin.json",
                                                                                "pyproject.toml")]
    paths += [os.path.join(ROOT, ".github", "PROVENANCE.md"),
              os.path.join(ROOT, "tests", "fake_binaryninja", "PROVENANCE.md")]
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            lowered = handle.read().lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{_rel(path)} mentions {phrase!r}"


def test_no_author_byline_in_the_readme():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    assert "Kazuma Matsumoto" not in readme and "Matsumoto" not in readme
    assert readme.rstrip("\n").endswith("MIT, see [LICENSE](LICENSE).")


def test_the_readme_credits_the_prior_art():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        readme = handle.read()
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for project in ("github.com/googleprojectzero/sandbox-attacksurface-analysis-tools",
                    "github.com/silverf0x/RpcView",
                    "github.com/trailofbits/RpcInvestigator",
                    "github.com/akamai/akamai-security-research"):
        assert project in prior_art, project
    for credit in ("James Forshaw", "Trail of Bits", "Akamai", "NtObjectManager", "RpcView",
                   "GPL-3.0", "Apache-2.0"):
        assert credit in prior_art, credit
    assert "No code from these projects is used" in prior_art
    assert "not affiliated with or endorsed by" in prior_art
    assert re.search(r"\b(the )?(first|only|best) (plugin|tool|extension)\b", readme, re.IGNORECASE) is None


THIRD_PARTY_NOTICES = {
    ".github/PROVENANCE.md": "Copyright (c) <year> <copyright holders>",
    "tests/fake_binaryninja/PROVENANCE.md": "Copyright (c) 2015-2026 Vector 35 Inc",
}


@pytest.mark.parametrize("path, copyright_line", sorted(THIRD_PARTY_NOTICES.items()))
def test_third_party_notices_are_kept_and_named_in_the_readme(path, copyright_line):
    with open(os.path.join(ROOT, *path.split("/")), encoding="utf-8") as handle:
        notice = handle.read()
    assert copyright_line in notice and "Permission is hereby granted, free of charge" in notice
    assert "not affiliated with or endorsed by Vector 35" in notice
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        license_section = handle.read().split("\n## License\n", 1)[1]
    assert f"`{path}`" in license_section and license_section.rstrip("\n").endswith("MIT, see [LICENSE](LICENSE).")


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))


def _fstring_ok(path: str) -> None:
    if not hasattr(tokenize, "FSTRING_START"):
        return
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.FSTRING_START:
            quote = token.string.lstrip("rRfFbBuU")[:1]
            assert not (quotes and quotes[-1] == quote), (path, token.start)
            quotes.append(quote)
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            assert token.string.lstrip("rRfFbBuU")[:1] != quotes[-1], (path, token.start)
            assert "\\" not in token.string, (path, token.start)


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_fstrings_are_python_310_compatible(path):
    _fstring_ok(path)
