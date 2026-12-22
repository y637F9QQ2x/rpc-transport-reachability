"""Tests for the transport-to-interface matrix builder and its logic flags."""

from __future__ import annotations

import pytest

from rpc_transport_reachability.core.errors import ParseError
from rpc_transport_reachability.core.matrix import build_matrix
from rpc_transport_reachability.core.model import Exposure, Flag, Limits


def _cell(report, protseq_index, interface_index):
    for cell in report.cells:
        if cell.protseq_index == protseq_index and cell.interface_index == interface_index:
            return cell
    raise AssertionError("cell not found")


def test_requires_mapping():
    with pytest.raises(ParseError):
        build_matrix("not a dict")


def test_empty_analysis():
    report = build_matrix({})
    assert report.cells == () and report.protseqs == () and report.interfaces == ()


def test_local_only_transport_is_local_only():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc", "endpoint": "lsa"}],
        "interfaces": [{"uuid": "u", "name": "A"}],
    })
    cell = _cell(report, 0, 0)
    assert cell.exposure is Exposure.LOCAL_ONLY and not cell.is_flagged


def test_unknown_transport_is_unknown():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "mysteryseq"}],
        "interfaces": [{"uuid": "u", "name": "A"}],
    })
    cell = _cell(report, 0, 0)
    assert cell.exposure is Exposure.UNKNOWN and not cell.is_flagged


def test_raw_tcp_flag_and_unauthenticated():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
        "interfaces": [{"uuid": "u", "name": "A"}],
    })
    cell = _cell(report, 0, 0)
    assert cell.exposure is Exposure.NETWORK_EXPOSED
    assert Flag.RAW_TCP_NO_ENDPOINT_ACL in cell.flags
    assert Flag.UNAUTHENTICATED_NETWORK in cell.flags


def test_local_enforced_when_interface_is_local_only():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
        "interfaces": [{"uuid": "u", "name": "A", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]}],
    })
    cell = _cell(report, 0, 0)
    assert cell.exposure is Exposure.LOCAL_ENFORCED and not cell.is_flagged


def test_secure_only_suppresses_unauthenticated_flag():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
        "interfaces": [{"uuid": "u", "name": "A", "flags": ["RPC_IF_ALLOW_SECURE_ONLY"]}],
    })
    cell = _cell(report, 0, 0)
    assert Flag.UNAUTHENTICATED_NETWORK not in cell.flags
    assert Flag.RAW_TCP_NO_ENDPOINT_ACL in cell.flags  # TCP still has no endpoint ACL


def test_null_session_pipe_flag():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"}],
        "interfaces": [{"uuid": "u", "name": "A"}],
    })
    cell = _cell(report, 0, 0)
    assert Flag.NULL_SESSION_PIPE in cell.flags


def test_null_session_suppressed_by_secure_only():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"}],
        "interfaces": [{"uuid": "u", "name": "A", "flags": ["RPC_IF_ALLOW_SECURE_ONLY"]}],
    })
    cell = _cell(report, 0, 0)
    assert Flag.NULL_SESSION_PIPE not in cell.flags


def test_local_only_contradiction_is_the_join():
    # One interface marked local-only, a second not; a network transport is bound.
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
        "interfaces": [
            {"uuid": "u0", "name": "LocalApi", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]},
            {"uuid": "u1", "name": "ExposedApi"},
        ],
    })
    exposed = _cell(report, 0, 1)
    protected = _cell(report, 0, 0)
    assert Flag.LOCAL_ONLY_CONTRADICTION in exposed.flags
    assert Flag.LOCAL_ONLY_CONTRADICTION not in protected.flags
    assert protected.exposure is Exposure.LOCAL_ENFORCED


def test_no_contradiction_without_a_local_only_sibling():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
        "interfaces": [{"uuid": "u1", "name": "ExposedApi"}],
    })
    assert Flag.LOCAL_ONLY_CONTRADICTION not in _cell(report, 0, 0).flags


def test_multiplexed_transport_summary_flag():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
        "interfaces": [{"uuid": "u0", "name": "A"}, {"uuid": "u1", "name": "B"}],
    })
    assert Flag.MULTIPLEXED_TRANSPORT in report.summary_flags


def test_no_multiplex_flag_for_single_interface():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"}],
        "interfaces": [{"uuid": "u0", "name": "A"}],
    })
    assert Flag.MULTIPLEXED_TRANSPORT not in report.summary_flags


def test_binds_all_protseqs_summary_flag():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseAllProtseqs"}],
        "interfaces": [{"uuid": "u0", "name": "A"}],
    })
    assert Flag.BINDS_ALL_PROTSEQS in report.summary_flags
    cell = _cell(report, 0, 0)
    assert cell.exposure is Exposure.NETWORK_EXPOSED and Flag.RAW_TCP_NO_ENDPOINT_ACL in cell.flags


def test_module_name_is_read():
    report = build_matrix({"module": "efslsaext.dll", "use_protseq_calls": [], "interfaces": []})
    assert report.module == "efslsaext.dll"


def test_cell_budget_clamps_interfaces():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": f"u{i}"} for i in range(10)],
    }, limits=Limits(max_cells=4))
    assert len(report.interfaces) == 4 and report.truncated
    assert any("at least" in w for w in report.warnings)


def test_cell_budget_not_triggered_when_small():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": "u0"}, {"uuid": "u1"}],
    }, limits=Limits(max_cells=100))
    assert len(report.interfaces) == 2 and not report.truncated


def test_local_only_intent_survives_a_cell_budget_clamp():
    # Regression: local-only intent was read from the already-clamped interface
    # list, so dropping the sole local-only interface past the cut silently
    # erased the contradiction flag from the exposed interfaces that remained.
    analysis = {
        "use_protseq_calls": [
            {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "a"},
            {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "b"},
        ],
        "interfaces": [
            {"uuid": "e0", "name": "Exposed0"},
            {"uuid": "e1", "name": "Exposed1"},
            {"uuid": "guard", "name": "LocalGuard", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]},
        ],
    }
    clamped = build_matrix(analysis, limits=Limits(max_cells=4))  # 4 // 2 protseqs = 2 interfaces kept
    assert clamped.truncated and len(clamped.interfaces) == 2
    contradictions = sum(1 for cell in clamped.cells if Flag.LOCAL_ONLY_CONTRADICTION in cell.flags)
    assert contradictions == 4  # both kept, exposed interfaces, over both transports
    # The same inventory with no clamp flags the same contradiction.
    full = build_matrix(analysis)
    assert any(Flag.LOCAL_ONLY_CONTRADICTION in cell.flags for cell in full.cells)


def test_multiplex_scan_is_linear_on_an_all_local_only_grid():
    # The multiplexed-transport scan used to be O(protseqs * cells) with no early
    # break when nothing was network-exposed. This exercises that worst case
    # (every interface local-only, so zero exposed cells) and asserts the result
    # functionally: it completes, flags nothing, and clamps within budget.
    analysis = {
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "e"}] * 64,
        "interfaces": [{"uuid": f"u{i}", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]} for i in range(200)],
    }
    report = build_matrix(analysis, limits=Limits(max_cells=4096))
    assert Flag.MULTIPLEXED_TRANSPORT not in report.summary_flags
    assert all(cell.exposure is not Exposure.NETWORK_EXPOSED for cell in report.cells)
    assert len(report.cells) <= 4096


def test_cell_cap_is_enforced_when_protseqs_outnumber_it():
    # Regression: with more transports than max_cells, at least one interface was
    # kept per transport and the transport list was never clamped, so the grid
    # exceeded max_cells with truncated still False.
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": str(i)}
                              for i in range(8)],
        "interfaces": [{"uuid": "u0"}],
    }, limits=Limits(max_cells=2))
    assert len(report.cells) <= 2 and len(report.protseqs) == 2
    assert report.truncated and report.protseqs_seen == 8
    assert any("at least 8 protocol sequence" in w for w in report.warnings)


def test_binds_all_summary_survives_a_protseq_clamp():
    # The bind-all summary reads every parsed transport, so a clamp that drops
    # the RpcServerUseAllProtseqs call from the grid keeps the flag.
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"},
                              {"api": "RpcServerUseAllProtseqs"}],
        "interfaces": [{"uuid": "u0"}],
    }, limits=Limits(max_cells=1))
    assert len(report.protseqs) == 1 and report.truncated
    assert Flag.BINDS_ALL_PROTSEQS in report.summary_flags
