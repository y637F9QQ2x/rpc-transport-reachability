"""Tests for the JSON and Markdown rendering, and the orchestrator entry point."""

from __future__ import annotations

import json

import pytest

from rpc_transport_reachability.core.errors import ParseError
from rpc_transport_reachability.core.matrix import build_matrix
from rpc_transport_reachability.core.model import DEFAULT_LIMITS, Limits
from rpc_transport_reachability.core.report import (
    build_transport_matrix,
    markdown_report,
    plaintext_report,
    report_to_dict,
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
