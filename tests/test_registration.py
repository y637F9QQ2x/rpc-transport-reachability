"""The plugin registers its settings and commands once, and the entry point has the guarded shape."""

from __future__ import annotations

import importlib.util
import os
import sys

import binaryninja

from rpc_transport_reachability import plugin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_register_is_idempotent():
    assert plugin.register() is True
    first = list(binaryninja.PluginCommand.registered)
    assert len(first) == len(plugin.COMMANDS)
    assert plugin.register() is False
    assert binaryninja.PluginCommand.registered == first


def test_commands_have_menu_paths_and_valid_callbacks():
    plugin.register()
    names = {command.name for command in binaryninja.PluginCommand.registered}
    for _context, name, *_rest in plugin.COMMANDS:
        assert name in names
    for command in binaryninja.PluginCommand.registered:
        assert command.name.startswith("RPC Transport Reachability\\")
        assert callable(command.action) and callable(command.is_valid)


def test_settings_are_registered():
    plugin.register()
    for key, _properties in plugin.SETTINGS:
        assert key in binaryninja.Settings.schema


def test_settings_failure_does_not_lose_commands(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("no settings backend")

    monkeypatch.setattr(binaryninja.Settings, "register_group", boom)
    assert plugin.register() is True
    assert len(binaryninja.PluginCommand.registered) == len(plugin.COMMANDS)


def _load_entry(name: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "__init__.py"),
                                                  submodule_search_locations=[ROOT])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


def test_entry_point_registers_through_relative_imports():
    plugin._REGISTERED = False
    binaryninja.reset()
    _load_entry("rtr_entry_probe")
    assert len(binaryninja.PluginCommand.registered) == len(plugin.COMMANDS)
