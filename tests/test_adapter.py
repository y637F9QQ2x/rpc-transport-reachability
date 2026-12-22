"""Tests for the Binary Ninja glue (driven through the fake API)."""

from __future__ import annotations

import json

import binaryninja
import pytest

from rpc_transport_reachability import bn_adapter as adapter
from rpc_transport_reachability.core.errors import ParseError


def test_log_levels():
    for level in ("debug", "info", "warn", "error", "unknown"):
        adapter.log(level, f"m-{level}")
    levels = [entry[0] for entry in binaryninja.LOG]
    assert levels == ["debug", "info", "warn", "error", "info"]  # unknown falls back to info
    assert all(entry[2] == adapter.LOGGER_NAME for entry in binaryninja.LOG)


def test_ui_enabled():
    assert adapter.ui_enabled() is False
    binaryninja.UI_ENABLED = True
    assert adapter.ui_enabled() is True


def test_ui_enabled_survives_probe_failure(monkeypatch):
    monkeypatch.setattr(binaryninja, "core_ui_enabled", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.ui_enabled() is False


def test_show_message_headless_is_silent():
    adapter.show_message("T", "hello")
    assert binaryninja.MESSAGES == []


@pytest.mark.parametrize("kwargs, icon", [
    ({}, binaryninja.MessageBoxIcon.InformationIcon),
    ({"warning": True}, binaryninja.MessageBoxIcon.WarningIcon),
    ({"error": True}, binaryninja.MessageBoxIcon.ErrorIcon),
])
def test_show_message_in_ui(kwargs, icon):
    binaryninja.UI_ENABLED = True
    adapter.show_message("T", "hello", **kwargs)
    assert binaryninja.MESSAGES[-1][3] == icon


def test_show_report_logs_when_headless():
    adapter.show_report(binaryninja.BinaryView(), "T", "# md", "plain")
    assert any("plain" in entry[1] for entry in binaryninja.LOG)


def test_show_report_in_ui():
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    adapter.show_report(bv, "T", "# md", "plain")
    assert bv.reports == [("T", "# md", "plain")]


def test_load_analysis_file(tmp_path):
    path = tmp_path / "analysis.json"
    path.write_text(json.dumps({"interfaces": []}), encoding="utf-8")
    assert adapter.load_analysis_file(str(path)) == {"interfaces": []}


def test_load_analysis_file_missing():
    with pytest.raises(ParseError):
        adapter.load_analysis_file("does-not-exist-12345.json")


def test_load_analysis_file_too_large(tmp_path, monkeypatch):
    path = tmp_path / "big.json"
    path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(adapter, "MAX_FILE_BYTES", 1)
    with pytest.raises(ParseError):
        adapter.load_analysis_file(str(path))


def test_load_analysis_file_bad_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_analysis_file(str(path))


def test_load_analysis_file_not_an_object(tmp_path):
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_analysis_file(str(path))


def test_analysis_from_metadata_dict():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, {"interfaces": []})
    assert adapter.analysis_from_metadata(bv) == {"interfaces": []}


def test_analysis_from_metadata_json_string():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, json.dumps({"interfaces": []}))
    assert adapter.analysis_from_metadata(bv) == {"interfaces": []}


def test_analysis_from_metadata_bad_string_is_none():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, "{not json")
    assert adapter.analysis_from_metadata(bv) is None


def test_analysis_from_metadata_absent_or_broken():
    assert adapter.analysis_from_metadata(binaryninja.BinaryView()) is None
    assert adapter.analysis_from_metadata(object()) is None
    bv = binaryninja.BinaryView()
    bv.metadata_error = RuntimeError("backend down")
    assert adapter.analysis_from_metadata(bv) is None


def test_analysis_from_metadata_non_string_non_dict():
    bv = binaryninja.BinaryView()
    bv.store_metadata(adapter.METADATA_KEY, 42)
    assert adapter.analysis_from_metadata(bv) is None


def test_write_json(tmp_path):
    out = tmp_path / "out.json"
    adapter.write_json(str(out), '{"a": 1}\n')
    assert out.read_text(encoding="utf-8") == '{"a": 1}\n'


def test_metadata_problem_tells_absent_from_malformed():
    absent = binaryninja.BinaryView()
    assert adapter.metadata_problem(absent) is None
    assert adapter.metadata_problem(object()) is None
    assert adapter.metadata_problem(None) is None
    good = binaryninja.BinaryView()
    good.store_metadata(adapter.METADATA_KEY, {"interfaces": []})
    assert adapter.metadata_problem(good) is None
    good_text = binaryninja.BinaryView()
    good_text.store_metadata(adapter.METADATA_KEY, json.dumps({"interfaces": []}))
    assert adapter.metadata_problem(good_text) is None
    bad = binaryninja.BinaryView()
    bad.store_metadata(adapter.METADATA_KEY, "{not json")
    assert "is not valid JSON" in adapter.metadata_problem(bad)
    listed = binaryninja.BinaryView()
    listed.store_metadata(adapter.METADATA_KEY, "[1, 2]")
    assert "must be a JSON object" in adapter.metadata_problem(listed)
    number = binaryninja.BinaryView()
    number.store_metadata(adapter.METADATA_KEY, 42)
    assert "holds a int, not a JSON object" in adapter.metadata_problem(number)
    broken = binaryninja.BinaryView()
    broken.metadata_error = RuntimeError("backend down")
    assert "could not read metadata" in adapter.metadata_problem(broken)
    # analysis_from_metadata keeps folding all of these to None.
    for view in (bad, listed, number, broken):
        assert adapter.analysis_from_metadata(view) is None
