"""Test bootstrap.

The fake ``binaryninja`` package must win over any real one: its directory goes
to the front of ``sys.path`` at conftest import time, before anything imports
the plugin, and any real ``binaryninja`` modules already imported are dropped.
The repository root (which holds the plugin package) and this directory (for
helper modules) follow.
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FAKE_BN = os.path.join(HERE, "fake_binaryninja")

for _name in [module for module in sys.modules if module == "binaryninja" or module.startswith("binaryninja.")]:
    del sys.modules[_name]
for _path in (HERE, ROOT, FAKE_BN):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

import binaryninja  # noqa: E402  (must resolve to the fake package)
import pytest  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "the real binaryninja module was imported"
assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == FAKE_BN, (
    "tests must run against tests/fake_binaryninja, not a real Binary Ninja installation"
)


@pytest.fixture(autouse=True)
def _fresh_state():
    """Reset the fake API and the plugin's one-shot registration flag around every test."""
    from rpc_transport_reachability import plugin

    binaryninja.reset()
    plugin._REGISTERED = False
    yield
    binaryninja.reset()
    plugin._REGISTERED = False


@pytest.fixture
def bn():
    return binaryninja
