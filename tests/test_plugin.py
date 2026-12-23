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


TRUNCATING = {
    "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": str(i)}
                          for i in range(600)],  # past the 512 transport cap
    "interfaces": [{"uuid": "u", "flags": ["RPC_IF_BOGUS"]}],
}


def _warns():
    return [text for level, text, _log in binaryninja.LOG if level == "warn"]


def test_truncation_and_warnings_are_logged_at_warn(tmp_path):
    # Regression: cap and truncation warnings stayed in the report and never
    # reached the log at warn level, so the export path dropped data unseen.
    binaryninja.queue_response("open", _write(tmp_path, TRUNCATING))
    out = tmp_path / "matrix.json"
    binaryninja.queue_response("save", str(out))
    plugin.cmd_export_json(binaryninja.BinaryView())
    warns = _warns()
    assert any("at least 600 UseProtseq" in text for text in warns)
    assert any("unrecognized RPC_IF flag" in text for text in warns)
    assert json.loads(out.read_text(encoding="utf-8"))["truncated"]


def test_truncation_is_named_in_the_summary_message(tmp_path):
    plugin.register()
    binaryninja.Settings().set_bool("rpc_transport_reachability.showReport", False)
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, TRUNCATING))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    text = " ".join(str(message) for message in binaryninja.MESSAGES)
    assert "at least 600 protocol sequence(s)" in text and "warning(s)" in text


def test_clean_run_logs_no_truncation_warning(tmp_path):
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert _warns() == []


def test_analysis_file_is_read_inside_the_background_task(tmp_path, monkeypatch):
    # Regression: the file read and json.loads ran on the calling (UI) thread
    # before the task started. The command must only hand the path over.
    reads = []
    real = plugin.adapter.load_analysis_file
    monkeypatch.setattr(plugin.adapter, "load_analysis_file", lambda path: reads.append(path) or real(path))
    launched = []
    monkeypatch.setattr(plugin, "_launch", lambda task: launched.append(task))
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert reads == [] and launched and launched[0].source
    task = launched[0]
    task.start()
    assert len(reads) == 1 and task.result["cells_analyzed"] == 2
    assert any("reading the analysis file" in text for text in task.progress_history)


def test_export_reads_the_source_inside_the_background_task(tmp_path, monkeypatch):
    reads = []
    real = plugin.adapter.load_analysis_file
    monkeypatch.setattr(plugin.adapter, "load_analysis_file", lambda path: reads.append(path) or real(path))
    launched = []
    monkeypatch.setattr(plugin, "_launch", lambda task: launched.append(task))
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    binaryninja.queue_response("save", str(tmp_path / "out.json"))
    plugin.cmd_export_json(binaryninja.BinaryView())
    assert reads == [] and launched
    launched[0].start()
    assert len(reads) == 1 and (tmp_path / "out.json").exists()


def test_metadata_is_read_inside_the_background_task(monkeypatch):
    reads = []
    real = plugin.adapter.analysis_from_metadata
    monkeypatch.setattr(plugin.adapter, "analysis_from_metadata", lambda bv: reads.append(bv) or real(bv))
    launched = []
    monkeypatch.setattr(plugin, "_launch", lambda task: launched.append(task))
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, ANALYSIS)
    plugin.cmd_analyze_metadata(bv)
    assert reads == [] and launched
    launched[0].start()
    assert len(reads) == 1 and launched[0].result["flagged_cells"]


def test_unreadable_file_inside_the_task_is_reported(tmp_path):
    binaryninja.queue_response("open", str(tmp_path / "missing.json"))
    assert plugin.cmd_analyze_file(binaryninja.BinaryView()) is None
    assert any(level == "error" and "could not read" in text for level, text, _log in binaryninja.LOG)


def test_malformed_metadata_is_reported_as_an_error():
    # Regression: invalid JSON under the key was reported as "no analysis data".
    binaryninja.UI_ENABLED = True
    bv = binaryninja.BinaryView()
    bv.store_metadata(plugin.adapter.METADATA_KEY, "{not json")
    assert plugin.cmd_analyze_metadata(bv) is None
    assert any(level == "error" and "is not valid JSON" in text for level, text, _log in binaryninja.LOG)
    (message,) = binaryninja.MESSAGES
    assert "is not valid JSON" in message[1] and message[3] == binaryninja.MessageBoxIcon.ErrorIcon
    assert not any("stores no analysis data" in text for _level, text, _log in binaryninja.LOG)


def test_null_session_profile_setting_is_registered_and_read(tmp_path):
    plugin.register()
    schema = binaryninja.Settings.schema["rpc_transport_reachability.nullSessionProfile"]
    assert schema["default"] == "legacy" and schema["enum"] == ["legacy", "domain-controller", "none"]
    assert len(schema["enumDescriptions"]) == 3 and binaryninja.Settings.rejected == []
    assert plugin.Options.from_settings().null_session_profile == "legacy"
    binaryninja.Settings().set_string("rpc_transport_reachability.nullSessionProfile", "none")
    assert plugin.Options.from_settings().null_session_profile == "none"
    pipe = {"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\samr"}],
            "interfaces": [{"uuid": "u"}]}
    binaryninja.queue_response("open", _write(tmp_path, pipe))
    result = plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert result["null_session_profile"] == "none" and result["flag_counts"]["null-session-pipe"] == 0


def test_null_session_profile_setting_falls_back_to_the_default():
    plugin.register()
    binaryninja.Settings.values["rpc_transport_reachability.nullSessionProfile"] = "bogus"
    assert plugin.Options.from_settings().null_session_profile == "legacy"
    binaryninja.Settings.fail_reads = True
    assert plugin.Options.from_settings().null_session_profile == "legacy"


def test_null_session_profile_default_without_registration():
    assert plugin.Options.from_settings().null_session_profile == "legacy"


def test_progress_names_the_transport_and_the_cell():
    bv = binaryninja.BinaryView()
    analysis = dict(ANALYSIS, use_protseq_calls=ANALYSIS["use_protseq_calls"] * 2)
    task = plugin._MatrixTask(bv, analysis, plugin.Options())
    task.start()
    history = task.progress_history
    assert "RPC Transport Reachability: crossing transport 1 of 2" in history
    assert "RPC Transport Reachability: crossing transport 2 of 2" in history
    assert "RPC Transport Reachability: rendering cell 0 of 4" in history


def test_report_window_rows_are_capped_with_a_warning(tmp_path, monkeypatch):
    monkeypatch.setattr(plugin, "UI_MAX_ROWS", 2)
    binaryninja.UI_ENABLED = True
    many = {"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e"}],
            "interfaces": [{"uuid": f"u{i}"} for i in range(5)]}
    bv = binaryninja.BinaryView()
    binaryninja.queue_response("open", _write(tmp_path, many))
    result = plugin.cmd_analyze_file(bv)
    assert result["cells_analyzed"] == 5 and len(result["cells"]) == 5  # the dict is never capped
    (_title, markdown, plaintext), = bv.reports
    assert "at least 3 more cell(s) not shown" in markdown and "at least 3 more cell(s) not shown" in plaintext
    assert any("at least 3 more cell(s) not shown" in text for text in _warns())


def test_report_window_without_a_cut_logs_no_row_warning(tmp_path):
    binaryninja.UI_ENABLED = True
    binaryninja.queue_response("open", _write(tmp_path, ANALYSIS))
    plugin.cmd_analyze_file(binaryninja.BinaryView())
    assert not any("not shown" in text for text in _warns())


def test_report_window_warning_names_each_panes_own_hidden_count(tmp_path, monkeypatch):
    # Regression: the log counted ungrouped cells, which disagreed with the
    # Markdown pane's grouped (xN) rows.
    monkeypatch.setattr(plugin, "UI_MAX_ROWS", 2)
    binaryninja.UI_ENABLED = True
    many = {"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e"}] * 3,
            "interfaces": [{"uuid": f"u{i}"} for i in range(4)]}
    bv = binaryninja.BinaryView()
    binaryninja.queue_response("open", _write(tmp_path, many))
    plugin.cmd_analyze_file(bv)
    (_title, markdown, plaintext), = bv.reports
    assert "at least 6 more cell(s) not shown" in markdown and "at least 10 more cell(s) not shown" in plaintext
    assert any("at least 6 more cell(s) not shown in the Markdown view and at least 10 in the plain-text view"
               in text for text in _warns())
