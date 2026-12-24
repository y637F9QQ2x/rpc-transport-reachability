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


NP_LSARPC = {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"}


def test_use_all_protseqs_if_with_a_pipe_only_table_is_not_raw_tcp():
    # Regression: RpcServerUseAllProtseqsIf binds only the interface's IDL
    # endpoints, but was modeled as bind-all and flagged raw TCP.
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseAllProtseqsIf", "interface": "u"}],
        "interfaces": [{"uuid": "u", "name": "A", "endpoints": [{"protseq": "ncacn_np", "endpoint": "\\pipe\\x"}]}],
    })
    (cell,) = report.cells
    assert cell.exposure is Exposure.NETWORK_EXPOSED
    assert Flag.RAW_TCP_NO_ENDPOINT_ACL not in cell.flags and Flag.UNAUTHENTICATED_NETWORK in cell.flags
    assert Flag.BINDS_ALL_PROTSEQS not in report.summary_flags
    assert report.protseqs[0].family.value == "ncacn_np"


def test_use_all_protseqs_if_without_a_table_says_so():
    report = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseAllProtseqsIf"}],
                           "interfaces": [{"uuid": "u"}]})
    (cell,) = report.cells
    assert Flag.RAW_TCP_NO_ENDPOINT_ACL in cell.flags and Flag.BINDS_ALL_PROTSEQS in report.summary_flags
    assert "IDL-declared protseq set not supplied; modeled as bind-all" in cell.reasons
    plain = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseAllProtseqs"}], "interfaces": [{"uuid": "u"}]})
    assert not any("IDL-declared" in reason for reason in plain.cells[0].reasons)


def test_secure_only_on_a_null_session_pipe_is_explained_not_hidden():
    # RPC_IF_ALLOW_SECURE_ONLY lets clients through on the NULL session
    # (Microsoft Learn), so the cell must not imply it blocks anonymous reach.
    report = build_matrix({"use_protseq_calls": [NP_LSARPC],
                           "interfaces": [{"uuid": "u", "flags": ["RPC_IF_ALLOW_SECURE_ONLY"]}]})
    (cell,) = report.cells
    assert Flag.NULL_SESSION_PIPE not in cell.flags
    (reason,) = [r for r in cell.reasons if "anonymously reachable" in r]
    assert "does not block anonymous reach" in reason and "null-session profile: legacy" in reason


def test_null_session_reason_names_its_basis():
    flagged = build_matrix({"use_protseq_calls": [NP_LSARPC], "interfaces": [{"uuid": "u"}]}).cells[0]
    assert any("(null-session profile: legacy) and the interface is not secure-only" in r for r in flagged.reasons)
    declared = build_matrix({"use_protseq_calls": [dict(NP_LSARPC, endpoint="\\pipe\\mine", null_session=True)],
                             "interfaces": [{"uuid": "u"}]}).cells[0]
    assert Flag.NULL_SESSION_PIPE in declared.flags
    assert any("(declared by the input)" in r for r in declared.reasons)


def test_null_session_profile_resolution():
    analysis = {"use_protseq_calls": [dict(NP_LSARPC, endpoint="\\pipe\\spoolss")], "interfaces": [{"uuid": "u"}]}
    legacy = build_matrix(analysis)
    assert legacy.null_session_profile == "legacy" and Flag.NULL_SESSION_PIPE in legacy.cells[0].flags
    none = build_matrix(analysis, null_session_profile="none")
    assert none.null_session_profile == "none" and Flag.NULL_SESSION_PIPE not in none.cells[0].flags
    dc = build_matrix(analysis, null_session_profile="domain-controller")
    assert Flag.NULL_SESSION_PIPE not in dc.cells[0].flags
    # The input's own field wins over the requested profile.
    own = build_matrix(dict(analysis, null_session_profile="legacy"), null_session_profile="none")
    assert own.null_session_profile == "legacy" and Flag.NULL_SESSION_PIPE in own.cells[0].flags
    assert own.warnings == ()


def test_unknown_null_session_profiles_are_warned_and_ignored():
    analysis = {"use_protseq_calls": [NP_LSARPC], "interfaces": [{"uuid": "u"}], "null_session_profile": "strict"}
    report = build_matrix(analysis, null_session_profile="none")
    assert report.null_session_profile == "none"
    assert any("the input's null_session_profile 'strict'" in w for w in report.warnings)
    both = build_matrix(analysis, null_session_profile="x" * 500)
    assert both.null_session_profile == "legacy" and len(both.warnings) == 2
    assert all(len(w) < 200 for w in both.warnings)


def test_security_callback_is_a_mitigation_not_a_suppression():
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": "a", "security_callback": "Callback"},
                       {"uuid": "b", "security_callback": True, "flags": ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"]},
                       {"uuid": "c", "security_descriptor": "D:(A;;GA;;;BA)"},
                       {"uuid": "d"}],
    })
    filtered, open_callback, with_sd, bare = report.cells
    for cell in (filtered, open_callback, with_sd, bare):
        assert Flag.UNAUTHENTICATED_NETWORK in cell.flags
    assert filtered.mitigations == ("security-callback",)
    assert any("filters unauthenticated calls before it" in r for r in filtered.reasons)
    assert open_callback.mitigations == ("security-callback",)
    assert any("lets unauthenticated calls reach it" in r for r in open_callback.reasons)
    assert with_sd.mitigations == ("interface-security-descriptor",)
    assert bare.mitigations == ()


def test_endpoint_security_descriptor_qualifies_but_keeps_the_null_session_flag():
    report = build_matrix({"use_protseq_calls": [dict(NP_LSARPC, security_descriptor=True),
                                                 {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp",
                                                  "security_descriptor": True}],
                           "interfaces": [{"uuid": "u"}]})
    pipe, tcp = report.cells
    assert Flag.NULL_SESSION_PIPE in pipe.flags and pipe.mitigations == ("endpoint-security-descriptor",)
    assert any("endpoint security descriptor is present" in r for r in pipe.reasons)
    assert tcp.mitigations == ()  # the descriptor applies to ncacn_np and ncalrpc only


def test_unknown_cells_tell_empty_from_unrecognized():
    report = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": ""},
                                                 {"api": "RpcServerUseProtseqEp", "protseq": "mystery"},
                                                 {"api": "RpcServerUseAllProtseqs", "reachability": "unknown"}],
                           "interfaces": [{"uuid": "u"}]})
    empty, unrecognized, declared = report.cells
    assert all(cell.exposure is Exposure.UNKNOWN for cell in report.cells)
    assert empty.reasons == ("protocol sequence not recovered (empty argument): reachability undecided",)
    assert unrecognized.reasons == ("unrecognized protocol sequence: reachability not determined",)
    assert declared.reasons == unrecognized.reasons
    assert any("reachability undecided" in w for w in report.warnings)


def test_auth_info_registered_is_recorded():
    assert build_matrix({"auth_info_registered": True}).auth_info_registered
    assert not build_matrix({}).auth_info_registered


def test_progress_is_reported_per_transport():
    seen = []
    build_matrix({"use_protseq_calls": [NP_LSARPC] * 3, "interfaces": [{"uuid": "u"}]},
                 progress=lambda done, total: seen.append((done, total)))
    assert seen == [(1, 3), (2, 3), (3, 3)]


def test_matrix_docstring_names_no_unpublished_workflow():
    from rpc_transport_reachability.core import matrix, protseq

    phrase = "research " + "workflow"
    assert phrase not in matrix.__doc__ and phrase not in protseq.__doc__


def test_security_callback_cell_is_self_consistent():
    # Regression: a callback without ALLOW_CALLBACKS_WITH_NO_AUTH made the cell
    # say both "does not require authentication" and "the runtime filters
    # unauthenticated calls before it".
    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": "a", "security_callback": True},
                       {"uuid": "b", "security_callback": True, "flags": ["RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH"]},
                       {"uuid": "c"}],
    })
    filtered, open_callback, bare = report.cells
    assert Flag.UNAUTHENTICATED_NETWORK in filtered.flags
    assert not any("does not require authentication" in r for r in filtered.reasons)
    assert any("reject RPC_C_AUTHN_LEVEL_NONE calls, but an anonymous NULL-session bind can still reach it" in r
               for r in filtered.reasons)
    assert any("anonymous NULL-session binds still reach the callback" in r for r in filtered.reasons)
    for cell in (open_callback, bare):
        assert "interface does not require authentication (no RPC_IF_ALLOW_SECURE_ONLY)" in cell.reasons
        assert not any("filters unauthenticated calls" in r for r in cell.reasons)


def test_unresolved_interface_reference_reason_is_not_not_supplied():
    report = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseAllProtseqsIf", "interface": "{OTHER}"}],
                           "interfaces": [{"uuid": "u", "endpoints": ["ncalrpc:x"]}]})
    (cell,) = report.cells
    assert ("interface reference not resolved to a supplied IDL endpoint table; modeled as bind-all"
            in cell.reasons)
    assert not any("not supplied" in r for r in cell.reasons)
    assert any("name no interface with a supplied IDL endpoint table" in w for w in report.warnings)
    braced = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseAllProtseqsIf", "interface": "{U}"}],
                           "interfaces": [{"uuid": "u", "endpoints": ["ncalrpc:x"]}]})
    assert braced.cells[0].exposure is Exposure.LOCAL_ONLY and braced.warnings == ()


def test_idl_table_entry_without_protseq_gets_its_own_reason():
    report = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseAllProtseqsIf", "interface": "u"}],
                           "interfaces": [{"uuid": "u", "endpoints": [{"endpoint": "x"}]}]})
    (cell,) = report.cells
    assert cell.reasons == ("IDL endpoint table entry has no protocol sequence: reachability undecided",)
