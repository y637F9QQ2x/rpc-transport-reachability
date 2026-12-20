"""Tests for the plugin commands and option reading (driven through the fake API)."""

from __future__ import annotations

import json

import binaryninja

from rpc_transport_reachability import plugin

ANALYSIS = {
    "module": "efslsaext.dll",
    "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
    "interfaces": [
        {"uuid": "c681d488", "name": "MS-EFSR"},
        {"uuid": "11111111", "name": "LocalThing", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]},
    ],
}


def _write(tmp_path, data):
    path = tmp_path / "analysis.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_analyze_file_shows_report(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    result = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert result["flag_counts"]["raw-tcp-no-endpoint-acl"] == 1
    assert any("flagged exposure" in text for _lvl, text, _log in binaryninja.LOG)


def test_analyze_file_cancelled_returns_none():
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None


def test_analyze_file_bad_json_is_handled(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    binaryninja.queue_response("open", str(path))
    wrapped = plugin._safe(plugin.cmd_analyze_file)
    assert wrapped(binaryninja.BinaryView()) is None
    assert any(level == "error" for level, _text, _log in binaryninja.LOG)


def test_analyze_metadata(tmp_path):
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, ANALYSIS)
    result = plugin.cmd_analyze_metadata(bv)
    assert result["flagged_cells"]


def test_analyze_metadata_missing():
    assert plugin.cmd_analyze_metadata(binaryninja.BinaryView()) is None
    assert any(level == "warn" for level, _text, _log in binaryninja.LOG)


def test_export_json_writes_file(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    out = tmp_path / "matrix.json"
    binaryninja.queue_response("save", str(out))
    returned = plugin.cmd_export_json(binaryninja.BinaryView())
    assert returned == str(out)
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["module"] == "efslsaext.dll" and written["flagged_cells"]


def test_export_json_cancel_source():
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_export_json_cancel_destination(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    assert plugin.cmd_export_json(binaryninja.BinaryView()) is None


def test_report_shows_markdown_in_ui(tmp_path):
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView("target.dll")
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    plugin.cmd_analyze_file(bv)
    assert bv.reports and "MS-EFSR" in bv.reports[0][1]
    assert bv.reports[0][0] == "RPC Transport Reachability: target.dll"


def test_report_without_show_setting_uses_message(tmp_path):
    plugin.register()
    binaryninja.Settings().set_bool("rpc_transport_reachability.showReport", False)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert binaryninja.MESSAGES  # a summary message box, not a report window


def test_options_from_settings_defaults():
    options = plugin.Options.from_settings()
    assert options == plugin.Options(show_report=True, include_clean=False)


def test_options_from_settings_reads_values():
    plugin.register()
    settings = binaryninja.Settings()
    settings.set_bool("rpc_transport_reachability.includeCleanCells", True)
    options = plugin.Options.from_settings()
    assert options.include_clean


def test_options_from_settings_survives_backend_failure():
    binaryninja.Settings.fail_reads = True
    plugin.register()
    assert plugin.Options.from_settings() == plugin.Options()


def test_matrix_task_runs_on_a_background_thread():
    bv = binaryninja.BinaryView()
    task = plugin._MatrixTask(bv, ANALYSIS, plugin.Options())
    assert isinstance(task, binaryninja.BackgroundTaskThread) and task.can_cancel is True
    task.start()
    assert task.finished
    assert task.result["cells_analyzed"] == 2
    assert task.result["flag_counts"]["raw-tcp-no-endpoint-acl"] == 1


def test_matrix_task_cancellation_is_handled():
    bv = binaryninja.BinaryView()
    task = plugin._MatrixTask(bv, ANALYSIS, plugin.Options())
    task.cancel()
    task.start()
    assert task.result is None
    assert task.finished
    assert any(level == "warn" and "cancel" in text.lower() for level, text, _log in binaryninja.LOG)


def test_matrix_task_export_cancellation_writes_nothing(tmp_path):
    out = tmp_path / "cancelled.json"
    bv = binaryninja.BinaryView()
    task = plugin._MatrixTask(bv, ANALYSIS, plugin.Options(), destination=str(out))
    task.cancel()
    task.start()
    assert task.result is None and not out.exists()


def test_title_for_handles_missing_file():
    class Broken:
        @property
        def file(self):
            raise RuntimeError("no file")

    assert plugin._title_for(Broken()) == "RPC Transport Reachability"
    assert plugin._title_for(binaryninja.BinaryView("a/b/c.bin")) == "RPC Transport Reachability: c.bin"
