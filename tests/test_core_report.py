"""Tests for the JSON and Markdown rendering, and the orchestrator entry point."""

from __future__ import annotations

import json

import pytest

from rpc_transport_reachability.core.errors import ParseError
from rpc_transport_reachability.core.matrix import build_matrix
from rpc_transport_reachability.core.model import DEFAULT_LIMITS, Limits
from rpc_transport_reachability.core.report import (
    PIVOT_MAX_TRANSPORTS,
    build_transport_matrix,
    markdown_report,
    plaintext_report,
    report_to_dict,
    reported_cell_count,
)

ANALYSIS = {
    "module": "efslsaext.dll",
    "use_protseq_calls": [
        {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"},
        {"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc", "endpoint": "lsa"},
    ],
    "interfaces": [
        {"uuid": "c681d488", "name": "MS-EFSR"},
        {"uuid": "11111111", "name": "LocalThing", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]},
    ],
}


def test_build_transport_matrix_returns_json_serializable_dict():
    result = build_transport_matrix(ANALYSIS)
    text = json.dumps(result)  # must not raise
    data = json.loads(text)
    assert data["module"] == "efslsaext.dll"
    assert data["protseqs_analyzed"] == 2 and data["interfaces_analyzed"] == 2
    assert data["cells_analyzed"] == 4
    assert data["flag_counts"]["raw-tcp-no-endpoint-acl"] == 1
    assert data["flag_counts"]["local-only-contradiction"] == 1
    assert "multiplexed-transport" not in data["summary_flags"]  # only one network-exposed interface
    assert data["network_exposed_interfaces"] == [0]
    assert len(data["flagged_cells"]) >= 1
    first_flagged = data["flagged_cells"][0]
    assert first_flagged["transport"] == "ncacn_ip_tcp" and first_flagged["interface"] == "MS-EFSR"


def test_build_transport_matrix_rejects_non_dict():
    with pytest.raises(ParseError):
        build_transport_matrix("not a dict")


def test_report_to_dict_structure():
    report = build_matrix(ANALYSIS)
    data = report_to_dict(report)
    assert set(data["flag_counts"]) == {
        "raw-tcp-no-endpoint-acl", "null-session-pipe", "unauthenticated-network",
        "local-only-contradiction", "multiplexed-transport", "binds-all-protseqs",
    }
    assert set(data["exposure_counts"]) == {"local-only", "local-enforced", "network-exposed", "unknown"}
    protseq = data["protseqs"][0]
    assert protseq["family"] == "ncacn_ip_tcp" and protseq["network_capable"]
    iface = data["interfaces"][1]
    assert iface["allow_local_only"] and iface["label"] == "LocalThing"


def test_markdown_report_lists_flagged_cells():
    report = build_matrix(ANALYSIS)
    md = markdown_report(report, "Title")
    assert md.startswith("# Title")
    assert "MS-EFSR" in md and "ncacn_ip_tcp" in md
    assert "| Transport |" in md
    assert "local-only contradiction" in md


def test_markdown_report_can_include_clean_cells():
    report = build_matrix(ANALYSIS)
    md = markdown_report(report, "Title", include_clean=True)
    assert "ncalrpc" in md  # a local-only cell only shows when clean cells are included


def test_markdown_report_handles_no_exposure():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc"}],
        "interfaces": [{"uuid": "u", "name": "A"}],
    })
    md = markdown_report(report, "Nothing")
    assert "No network-exposed interfaces found." in md


def test_markdown_report_shows_summary_flags_and_warnings():
    opnums = {"use_protseq_calls": [{"api": "RpcServerUseAllProtseqs"}],
              "interfaces": [{"uuid": f"u{i}"} for i in range(3)]}
    report = build_matrix(opnums, limits=Limits(max_interfaces=1))
    md = markdown_report(report, "T")
    assert "binds all protocol sequences" in md
    assert "at least 3 interfaces" in md and "Warning:" in md
    assert "3 interface(s) were present" in md


def test_markdown_escapes_pipe_and_newline():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": "u", "name": "we|ird\nname"}],
    })
    md = markdown_report(report, "T")
    assert "we\\|ird name" in md


def test_plaintext_report():
    report = build_matrix(ANALYSIS)
    text = plaintext_report(report, "Title")
    assert "ncacn_ip_tcp -> MS-EFSR" in text
    assert "network-exposed" in text


def test_plaintext_report_empty_and_warnings():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc"}],
        "interfaces": [{"uuid": "u"}],
    })
    assert "No network-exposed interfaces found." in plaintext_report(report, "T")
    trunc = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
                          "interfaces": [{"uuid": f"u{i}"} for i in range(3)]}, limits=Limits(max_interfaces=1))
    assert "warning:" in plaintext_report(trunc, "T", include_clean=True)


BIG_INT = 10 ** 5000  # past CPython's 4300-digit int-to-str limit
BIG_HEX = "0x" + "f" * 5000  # json.loads accepts this as a string, unlike a huge decimal literal


@pytest.mark.parametrize("data", [
    {"module": BIG_INT, "use_protseq_calls": [], "interfaces": []},
    {"use_protseq_calls": [{"api": BIG_INT, "protseq": "ncacn_ip_tcp"}], "interfaces": []},
    {"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": BIG_INT}], "interfaces": []},
    {"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": BIG_INT}],
     "interfaces": []},
    {"use_protseq_calls": [], "interfaces": [{"uuid": BIG_INT}]},
    {"use_protseq_calls": [], "interfaces": [{"uuid": "u", "name": BIG_INT}]},
    {"use_protseq_calls": [], "interfaces": [{"uuid": "u", "flags": BIG_HEX}]},
])
def test_oversize_scalar_fields_raise_parse_error_not_valueerror(data):
    with pytest.raises(ParseError):
        build_transport_matrix(data)


@pytest.mark.parametrize("data", [
    {"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "reachability": BIG_INT}],
     "interfaces": []},
    {"use_protseq_calls": [], "interfaces": [{"uuid": "u", "flags": [BIG_INT]}]},
])
def test_huge_int_in_total_folder_fields_serializes(data):
    # Fields consumed by a total folder (reachability override, a flag token in a
    # list) fold a huge int to the default rather than raising.
    result = build_transport_matrix(data)
    json.dumps(result)  # must not raise the 4300-digit ValueError


def test_output_byte_budget_bounds_the_serialized_report():
    # Regression: only the cell COUNT was capped, not the serialized SIZE, so a
    # grid of long-named cells serialized to gigabytes. With long endpoints and
    # names the grid must be clamped to keep the rendered dict within the byte
    # budget, and the truncation must be recorded, never silent.
    big = "A" * 4096
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": big}] * 8,
        "interfaces": [{"uuid": f"u{i}", "name": big} for i in range(500)],
    }
    limits = Limits(max_output_bytes=1_000_000)  # 1 MB; other caps stay at their defaults
    result = build_transport_matrix(analysis, limits=limits)
    assert result["truncated"]
    assert any("at least" in warning for warning in result["warnings"])
    assert len(json.dumps(result)) <= limits.max_output_bytes


def test_output_byte_budget_clamps_hard_at_default_limits():
    # At the shipped defaults, a worst-case grid (many long-named interfaces over
    # many transports) is clamped far below the raw cell cap so the report stays
    # under the suite's output ceiling; counts are checked, not a giant string.
    big = "Z" * 4096
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": big}] * 512,
        "interfaces": [{"uuid": f"u{i}", "name": big} for i in range(390)],
    }
    report = build_matrix(analysis)
    assert report.truncated
    assert report.cells  # a report is still produced
    # The estimated serialized size of the kept grid stays under the default cap.
    assert len(report.cells) * (2 * (3 * 4096)) < DEFAULT_LIMITS.max_output_bytes


def test_short_names_keep_the_full_count_cap():
    # The byte budget must not over-clamp the common short-name case: a grid of
    # short-named cells is bounded only by max_cells, not the byte budget.
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}] * 4,
        "interfaces": [{"uuid": f"u{i}"} for i in range(50)],
    }
    report = build_matrix(analysis, limits=Limits(max_cells=1000))
    assert not report.truncated and len(report.cells) == 200


def test_tiny_output_budget_keeps_at_least_one_interface():
    # Even a budget smaller than the fixed report overhead must still yield a
    # report (one interface), truncated and recorded, rather than nothing.
    big = "A" * 4096
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": big}] * 8,
        "interfaces": [{"uuid": f"u{i}", "name": big} for i in range(5)],
    }
    report = build_matrix(analysis, limits=Limits(max_output_bytes=100))
    assert report.truncated and len(report.interfaces) == 1


def _serialized_sizes(result):
    return len(json.dumps(result)), len(json.dumps(result, ensure_ascii=False).encode("utf-8"))


def test_output_byte_budget_counts_escaped_bytes_not_characters():
    # Regression: the budget charged len(text) per field and a fixed 32 bytes per
    # flag token, so control characters (6 bytes each as \u0001), astral
    # characters (12 bytes under ensure_ascii, 4 in UTF-8) and long flag tokens
    # pushed the real output to several times max_output_bytes.
    limits = Limits(max_output_bytes=4 * 1024 * 1024)
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\x01" * 4096}],
        "interfaces": [{"uuid": f"u{i}", "name": "\U0001F600" * 4000,
                        "flags": [letter * 4000 for letter in "abcd"]} for i in range(400)],
    }
    result = build_transport_matrix(analysis, limits=limits)
    assert result["truncated"] and result["interfaces_analyzed"] >= 1
    ascii_size, utf8_size = _serialized_sizes(result)
    assert ascii_size <= limits.max_output_bytes
    assert utf8_size <= limits.max_output_bytes


@pytest.mark.parametrize("budget", [60_000, 250_000, 1_000_000])
def test_output_byte_budget_holds_for_quotes_backslashes_and_protseq_rows(budget):
    # Every variable field (module, api, protseq, endpoint, uuid, name, flags) is
    # full of characters JSON escapes, so the fixed per-row constants and the
    # escaped field costs are both exercised; the protseq list is clamped too.
    nasty = '"\\' * 40
    analysis = {
        "module": nasty,
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp" + nasty, "protseq": "ncacn_np",
                               "endpoint": nasty, "null_session": True}] * 64,
        "interfaces": [{"uuid": nasty, "name": nasty, "flags": [nasty + str(j) for j in range(8)]}
                       for _ in range(200)] + [{"uuid": "g", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]}],
    }
    result = build_transport_matrix(analysis, limits=Limits(max_output_bytes=budget))
    assert result["truncated"]
    assert any("at least" in warning for warning in result["warnings"])
    ascii_size, utf8_size = _serialized_sizes(result)
    assert ascii_size <= budget and utf8_size <= budget


def test_output_byte_budget_holds_for_many_short_flagged_cells():
    # Short names: the fixed per-cell and per-row constants dominate; every cell
    # carries the most flags and reasons a cell can (null-session pipe, not
    # secure-only, local-only contradiction).
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"}] * 40,
        "interfaces": [{"uuid": f"u{i}"} for i in range(400)] + [{"uuid": "g", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]}],
    }
    budget = 300_000
    result = build_transport_matrix(analysis, limits=Limits(max_output_bytes=budget))
    assert result["truncated"]
    assert len(json.dumps(result)) <= budget


def test_tiny_output_budget_is_recorded_as_exceeded():
    # A budget smaller than one transport and one interface cannot be met; the
    # report still keeps one of each, and says so instead of claiming the cap held.
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e"}] * 3,
        "interfaces": [{"uuid": "only"}],
    }
    report = build_matrix(analysis, limits=Limits(max_output_bytes=100))
    assert len(report.protseqs) == 1 and len(report.interfaces) == 1 and report.truncated
    assert any("smaller than one transport and one interface" in warning for warning in report.warnings)
    assert any("at least 3 protocol sequence" in warning for warning in report.warnings)


def test_markdown_escapes_the_module_name():
    # Regression: the module name was written verbatim, so a newline or a
    # leading Markdown marker injected headings or table rows before the table.
    report = build_matrix({
        "module": "# Fake heading\n| a | b |\n| --- | --- |",
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": "u", "name": "A"}],
    })
    md = markdown_report(report, "T")
    lines = md.splitlines()
    assert lines[2] == "\\# Fake heading \\| a \\| b \\| \\| --- \\| --- \\|"
    assert not any(line.startswith("# Fake") for line in lines)
    assert sum(1 for line in lines if line.startswith("| --- ")) == 1  # only the real table
    plain = build_matrix({"module": "efslsaext.dll", "use_protseq_calls": [], "interfaces": []})
    assert "efslsaext.dll" in markdown_report(plain, "T").splitlines()


def test_additive_keys_are_present_and_serializable():
    data = build_transport_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc",
                               "address": 0x401000, "security_descriptor": True}],
        "interfaces": [{"uuid": "u", "security_callback": True, "address": "0x402000"}],
        "auth_info_registered": True,
    })
    json.dumps(data)
    assert data["null_session_profile"] == "legacy" and data["auth_info_registered"] is True
    protseq = data["protseqs"][0]
    assert protseq["call_index"] == 0 and protseq["address"] == "0x401000" and protseq["security_descriptor"]
    assert protseq["null_session_basis"] == "legacy" and protseq["from_interface_table"] is False
    iface = data["interfaces"][0]
    assert iface["security_callback"] and not iface["security_descriptor"] and iface["address"] == "0x402000"
    cell = data["cells"][0]
    assert cell["mitigations"] == ["endpoint-security-descriptor", "security-callback"]
    # The existing keys keep their names and meaning.
    for key in ("protseq_index", "interface_index", "transport", "endpoint", "interface", "exposure", "flags",
                "reasons"):
        assert key in cell


def test_build_transport_matrix_takes_a_null_session_profile():
    analysis = {"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np",
                                       "endpoint": "\\pipe\\winreg"}], "interfaces": [{"uuid": "u"}]}
    assert build_transport_matrix(analysis)["flag_counts"]["null-session-pipe"] == 1
    none = build_transport_matrix(analysis, null_session_profile="none")
    assert none["flag_counts"]["null-session-pipe"] == 0 and none["null_session_profile"] == "none"


def test_report_to_dict_reports_progress():
    report = build_matrix(ANALYSIS)
    seen = []
    report_to_dict(report, progress=lambda done, total: seen.append((done, total)))
    assert seen == [(0, 4), (4, 4)]  # the last call reports completion


MANY = {
    "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": str(i)}
                          for i in range(3)],
    "interfaces": [{"uuid": f"u{i}"} for i in range(10)],
}


def test_markdown_row_cap_states_the_cut():
    report = build_matrix(MANY)
    md = markdown_report(report, "T", max_rows=5)
    table = [line for line in md.splitlines() if line.startswith("| ncacn_ip_tcp")]
    assert len(table) == 5
    assert "Note: at least 25 more cell(s) not shown; use Export Transport Matrix for the full matrix." in md
    full = markdown_report(report, "T")
    assert len([line for line in full.splitlines() if line.startswith("| ncacn_ip_tcp")]) == 30
    assert "not shown" not in full


def test_plaintext_row_cap_states_the_cut():
    report = build_matrix(MANY)
    text = plaintext_report(report, "T", max_rows=4)
    assert len([line for line in text.splitlines() if " -> " in line]) == 4
    assert "at least 26 more cell(s) not shown" in text
    assert "not shown" not in plaintext_report(report, "T")


def test_reported_cell_count():
    report = build_matrix(ANALYSIS)
    assert reported_cell_count(report) == 1 and reported_cell_count(report, include_clean=True) == 4


def test_pivot_table_is_compact_and_left_aligned():
    report = build_matrix(ANALYSIS)
    md = markdown_report(report, "T")
    lines = md.splitlines()
    assert "## Interface by transport" in lines
    assert "| Interface | T0 | T1 |" in lines and "| :--- | :--- | :--- |" in lines
    assert "| MS-EFSR | exposed (3) | local |" in lines
    assert "| LocalThing | enforced | local |" in lines
    assert "- T0: ncacn_ip_tcp 135" in lines and "- T1: ncalrpc lsa" in lines
    assert sum(1 for line in lines if line.startswith("| --- ")) == 1


def test_pivot_respects_the_row_cap_and_the_column_limit():
    report = build_matrix(MANY)
    md = markdown_report(report, "T", max_rows=4)
    assert "at least 6 more interface row(s) not shown in the pivot" in md
    wide = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp",
                                                "endpoint": str(i)} for i in range(PIVOT_MAX_TRANSPORTS + 1)],
                         "interfaces": [{"uuid": "u"}]})
    wide_md = markdown_report(wide, "T")
    assert "Pivot omitted" in wide_md and "## Interface by transport" not in wide_md


def test_multiplexed_summary_names_its_transports():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\x"},
                              {"api": "RpcServerUseProtseqW", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": "a"}, {"uuid": "b"}],
    })
    md = markdown_report(report, "T")
    assert "- one transport multiplexes several interfaces (ncacn_np \\pipe\\x, ncacn_ip_tcp (dynamic))" in md
    many = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp",
                                                "endpoint": str(i)} for i in range(10)],
                         "interfaces": [{"uuid": "a"}, {"uuid": "b"}]})
    assert ", and at least 2 more)" in markdown_report(many, "T")


def test_markdown_groups_repeated_rows_and_shows_addresses():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e",
                               "address": 0x10},
                              {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e"}],
        "interfaces": [{"uuid": "u", "name": "A"}],
    })
    md = markdown_report(report, "T")
    assert "| Transport | Endpoint | Interface | Exposure | Flags | Address |" in md
    rows = [line for line in md.splitlines() if line.startswith("| ncacn_ip_tcp")]
    assert len(rows) == 1 and rows[0].startswith("| ncacn_ip_tcp (x2) | e | A |") and rows[0].endswith(" 0x10 |")
    assert any("repeat an earlier" in w for w in report.warnings)
    assert report_to_dict(report)["cells_analyzed"] == 2  # JSON counts are unchanged


def test_markdown_states_the_profile_and_auth_info():
    report = build_matrix({"null_session_profile": "none", "auth_info_registered": True,
                           "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
                           "interfaces": [{"uuid": "u"}]})
    md = markdown_report(report, "T")
    assert "Null-session profile: none." in md and "RpcServerRegisterAuthInfo" in md
    assert "Null-session profile" not in markdown_report(build_matrix(ANALYSIS), "T")


@pytest.mark.parametrize("budget", [80_000, 400_000])
def test_output_byte_budget_holds_with_every_reason_and_mitigation(budget):
    # Every new reason (profile basis, endpoint descriptor, callbacks, interface
    # descriptor, bind-all note) and the additive keys and addresses must stay
    # within the serialized-size budget.
    nasty = '"\\' * 30
    analysis = {
        "null_session_profile": "legacy",
        "auth_info_registered": True,
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\" + nasty,
                               "null_session": True, "security_descriptor": True, "address": nasty}] * 20
        + [{"api": "RpcServerUseAllProtseqsIf", "address": nasty}] * 20,
        "interfaces": [{"uuid": nasty, "name": nasty, "security_callback": True, "security_descriptor": True,
                        "address": nasty, "flags": ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"]} for _ in range(300)]
        + [{"uuid": "g", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]}],
    }
    result = build_transport_matrix(analysis, limits=Limits(max_output_bytes=budget))
    assert result["truncated"]
    ascii_size, utf8_size = _serialized_sizes(result)
    assert ascii_size <= budget and utf8_size <= budget


def test_grouped_markdown_rows_name_every_distinct_address():
    # Regression: an (xN) group showed only its first call's address.
    calls = [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e", "address": a}
             for a in (0x10, 0x20, 0x10, None, 0x30, 0x40, 0x50)]
    report = build_matrix({"use_protseq_calls": calls, "interfaces": [{"uuid": "u", "name": "A"}]})
    rows = [line for line in markdown_report(report, "T").splitlines() if line.startswith("| ncacn_ip_tcp")]
    assert len(rows) == 1 and rows[0].startswith("| ncacn_ip_tcp (x7) |")
    assert rows[0].endswith(" 0x10, 0x20, 0x30, 0x40, and at least 1 more |")
    mixed = build_matrix({"use_protseq_calls": [dict(calls[0]), dict(calls[0], endpoint="f", address=None)],
                          "interfaces": [{"uuid": "u", "name": "A"}]})
    rows = [line for line in markdown_report(mixed, "T").splitlines() if line.startswith("| ncacn_ip_tcp")]
    assert rows[0].endswith(" 0x10 |") and rows[1].endswith(" - |")


def test_unrecovered_protseq_rows_are_not_grouped():
    report = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": ""}] * 2,
                           "interfaces": [{"uuid": "u"}]})
    md = markdown_report(report, "T", include_clean=True)
    assert "(x2)" not in md
    assert len([line for line in md.splitlines() if line.startswith("| other")]) == 2


def test_hidden_cell_count_matches_each_pane():
    # Regression: the Markdown pane groups rows, so its hidden count differs
    # from the plain-text pane's; each pane must state its own.
    from rpc_transport_reachability.core.report import hidden_cell_count

    calls = [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e"}] * 3
    report = build_matrix({"use_protseq_calls": calls, "interfaces": [{"uuid": f"u{i}"} for i in range(4)]})
    assert hidden_cell_count(report, max_rows=None) == 0
    assert hidden_cell_count(report, max_rows=2) == 10
    assert hidden_cell_count(report, max_rows=2, grouped=True) == 6
    assert "at least 6 more cell(s) not shown" in markdown_report(report, "T", max_rows=2)
    assert "at least 10 more cell(s) not shown" in plaintext_report(report, "T", max_rows=2)


def test_report_to_dict_reports_completion_on_an_empty_grid():
    seen = []
    report_to_dict(build_matrix({}), progress=lambda done, total: seen.append((done, total)))
    assert seen == [(0, 0)]
