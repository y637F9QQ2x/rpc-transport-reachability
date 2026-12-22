"""plugin.json and the repository files must satisfy the Binary Ninja extension rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from rpc_transport_reachability import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]
INSTALL = "Install via the Extension Manager (Plugins > Manage Extensions)."
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.loads(handle.read(), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= ALLOWED_TYPES
    assert manifest["platforms"] == PLATFORMS
    assert sorted(manifest["installinstructions"]) == PLATFORMS
    assert all(text == INSTALL for text in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "RPC Transport Reachability" and 1 <= len(name) <= 64 and name.strip() == name
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    description = manifest["description"]
    assert description == "Static transport-to-interface RPC exposure matrix"
    assert 0 < len(description) <= 80 and "\n" not in description


def test_longdescription(manifest):
    long = manifest["longdescription"]
    assert "\n## Features\n" in long and "\n## Usage\n" in long
    assert "Plugins > RPC Transport Reachability" in long and "Settings > RPC Transport Reachability" in long
    assert 100 <= len(long) < 4000
    for target in re.findall(r"\]\(([^)]+)\)", long):
        assert target.startswith("https://"), target


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.1" == __version__


def test_license(manifest):
    on_disk = _read("LICENSE")
    assert "\r" not in on_disk and on_disk == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_manifest_formatting(manifest):
    expected = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    with open(os.path.join(ROOT, "plugin.json"), "rb") as handle:
        assert handle.read() == expected


def test_repository_files_exist():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    assert _read(".gitattributes").split() == ["*", "text=auto", "eol=lf"]
    gitignore = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= gitignore
    pyproject = _read("pyproject.toml")
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    for line in ("fail_under = 90", "branch = true", 'include = ["rpc_transport_reachability/core/*"]'):
        assert line in pyproject, line


def test_ci_runs_the_full_matrix_with_coverage():
    ci = _read(".github/workflows/ci.yml")
    for needle in ("ubuntu-latest", "windows-latest", '"3.10"', '"3.13"', "coverage run", "coverage report"):
        assert needle in ci, needle
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci, version
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert "macos" not in ci.lower()
    release = _read(".github/workflows/release.yml")
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


def test_readme_documents_commands_and_settings():
    readme = _read("README.md")
    from rpc_transport_reachability import plugin

    for _context, name, *_rest in plugin.COMMANDS:
        assert f"Plugins > {name}".replace("\\", " > ") in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`{key}`" in readme and properties["title"] in readme, key
    variables = set()
    for name in sorted(os.listdir(os.path.join(ROOT, "tests"))):
        if name.endswith(".py"):
            with open(os.path.join(ROOT, "tests", name), encoding="utf-8") as handle:
                variables |= set(re.findall(r"""os\.environ(?:\.get\(|\[)\s*["']([A-Z][A-Z0-9_]*)["']""",
                                            handle.read()))
    variables.discard("LOCALAPPDATA")
    for variable in sorted(variables):
        assert f"`{variable}`" in readme, variable
