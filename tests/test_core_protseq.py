"""Tests for the UseProtseq* call-site interpretation."""

from __future__ import annotations

import pytest

from rpc_transport_reachability.core.errors import ParseError
from rpc_transport_reachability.core.model import Limits, ProtseqFamily, Reachability
from rpc_transport_reachability.core.protseq import (
    classify_protseq,
    normalize_pipe_name,
    parse_protseq_call,
    parse_protseqs,
    reachability_for,
)


@pytest.mark.parametrize("raw, family", [
    ("ncalrpc", ProtseqFamily.NCALRPC),
    ("ncacn_np", ProtseqFamily.NCACN_NP),
    ("ncacn_ip_tcp", ProtseqFamily.NCACN_IP_TCP),
    ("NCACN_IP_TCP", ProtseqFamily.NCACN_IP_TCP),
    ("ncadg_ip_udp", ProtseqFamily.NCADG_IP_UDP),
    ("ncacn_http", ProtseqFamily.NCACN_HTTP),
    ("ncacn_nb_tcp", ProtseqFamily.NCACN_NB),
    ("ncacn_spx", ProtseqFamily.NCACN_SPX),
    ("ncacn_at_dsp", ProtseqFamily.NCACN_AT),
    ("ncacn_vns_spp", ProtseqFamily.NCACN_VNS),
    ("ncadg_ipx", ProtseqFamily.NCADG_IPX),
    ("nonsense", ProtseqFamily.OTHER),
    ("", ProtseqFamily.OTHER),
    (None, ProtseqFamily.OTHER),
])
def test_classify_protseq(raw, family):
    assert classify_protseq(raw) is family


def test_classify_protseq_folds_hostile_input():
    assert classify_protseq(10 ** 5000) is ProtseqFamily.OTHER
    assert classify_protseq(["ncalrpc"]) is ProtseqFamily.OTHER


def test_classify_protseq_tolerates_trailing_variant():
    assert classify_protseq("ncacn_np_extra") is ProtseqFamily.NCACN_NP


def test_reachability_for():
    assert reachability_for(ProtseqFamily.NCALRPC) is Reachability.LOCAL
    assert reachability_for(ProtseqFamily.NCACN_IP_TCP) is Reachability.NETWORK
    assert reachability_for(ProtseqFamily.ALL) is Reachability.NETWORK
    assert reachability_for(ProtseqFamily.OTHER) is Reachability.UNKNOWN


@pytest.mark.parametrize("endpoint, base", [
    ("\\pipe\\lsarpc", "lsarpc"),
    ("\\PIPE\\LSARPC", "lsarpc"),
    ("\\\\.\\pipe\\srvsvc", "srvsvc"),
    ("lsarpc", "lsarpc"),
    ("/pipe/netlogon", "netlogon"),
    ("", ""),
    (None, ""),
])
def test_normalize_pipe_name(endpoint, base):
    assert normalize_pipe_name(endpoint) == base


def test_parse_named_endpoint_tcp():
    ps = parse_protseq_call({"api": "RpcServerUseProtseqEpW", "protseq": "ncacn_ip_tcp", "endpoint": "135"}, 0, 4096)
    assert ps.family is ProtseqFamily.NCACN_IP_TCP
    assert ps.reachability is Reachability.NETWORK
    assert ps.has_endpoint and ps.endpoint == "135"
    assert ps.network_capable and not ps.binds_all and not ps.interface_scoped


def test_parse_dynamic_endpoint():
    ps = parse_protseq_call({"api": "RpcServerUseProtseqW", "protseq": "ncacn_ip_tcp"}, 0, 4096)
    assert not ps.has_endpoint  # no Ep variant, no endpoint supplied


def test_parse_null_session_pipe_detected():
    ps = parse_protseq_call({"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"},
                            0, 4096)
    assert ps.family is ProtseqFamily.NCACN_NP and ps.null_session


def test_parse_non_null_session_pipe():
    ps = parse_protseq_call({"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\privatething"},
                            0, 4096)
    assert not ps.null_session


def test_parse_null_session_override():
    ps = parse_protseq_call({"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np",
                             "endpoint": "\\pipe\\privatething", "null_session": True}, 0, 4096)
    assert ps.null_session


def test_parse_use_all_protseqs():
    ps = parse_protseq_call({"api": "RpcServerUseAllProtseqs"}, 0, 4096)
    assert ps.binds_all and ps.family is ProtseqFamily.ALL and ps.reachability is Reachability.NETWORK


def test_parse_interface_scoped_variants():
    assert parse_protseq_call({"api": "RpcServerUseProtseqIf", "protseq": "ncalrpc"}, 0, 4096).interface_scoped
    assert parse_protseq_call({"api": "RpcServerUseProtseqIfEx", "protseq": "ncalrpc"}, 0, 4096).interface_scoped
    assert parse_protseq_call({"api": "RpcServerUseAllProtseqsIf"}, 0, 4096).interface_scoped
    assert not parse_protseq_call({"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc"}, 0, 4096).interface_scoped


def test_parse_reachability_override():
    ps = parse_protseq_call({"api": "RpcServerUseProtseqEp", "protseq": "customthing", "reachability": "local"},
                            0, 4096)
    assert ps.reachability is Reachability.LOCAL


def test_parse_protseqs_list_and_truncation():
    calls = [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"} for _ in range(5)]
    protseqs, warnings, truncated, seen = parse_protseqs(calls, Limits(max_protseqs=2))
    assert len(protseqs) == 2 and truncated and seen == 5
    assert any("at least 5" in w for w in warnings)


def test_parse_protseqs_none_is_empty():
    protseqs, warnings, truncated, seen = parse_protseqs(None, Limits())
    assert protseqs == () and not truncated and seen == 0 and warnings == ()


def test_parse_protseqs_rejects_non_list():
    with pytest.raises(ParseError):
        parse_protseqs("ncacn_ip_tcp", Limits())


def test_parse_protseqs_rejects_non_mapping_entry():
    with pytest.raises(ParseError):
        parse_protseqs([["not", "a", "map"]], Limits())


@pytest.mark.parametrize("api", [
    "_RpcServerUseProtseqIfW@16",
    "__imp__RpcServerUseProtseqIfExW@20",
    "__imp_RpcServerUseProtseqIfA",
    "_RpcServerUseAllProtseqsIf@12",
])
def test_decorated_interface_scoped_imports(api):
    # Regression: an x86 stdcall '@N' suffix or an '__imp_' thunk prefix hid the
    # If variant, so an interface-scoped bind was treated as process-wide.
    assert parse_protseq_call({"api": api, "protseq": "ncalrpc"}, 0, 4096).interface_scoped


def test_decorated_named_endpoint_and_bind_all_still_detected():
    ep = parse_protseq_call({"api": "_RpcServerUseProtseqEpW@16", "protseq": "ncacn_ip_tcp"}, 0, 4096)
    assert ep.has_endpoint and not ep.interface_scoped
    everything = parse_protseq_call({"api": "__imp__RpcServerUseAllProtseqs@12"}, 0, 4096)
    assert everything.binds_all and not everything.interface_scoped


def _rows(calls, interfaces=(), limits=None, profile="legacy"):
    from rpc_transport_reachability.core.interfaces import parse_interfaces
    from rpc_transport_reachability.core.protseq import interface_tables

    parsed, _w, _t, _s = parse_interfaces(list(interfaces), limits or Limits())
    return parse_protseqs(calls, limits or Limits(), null_session_profile=profile, tables=interface_tables(parsed))


@pytest.mark.parametrize("raw, profile", [
    ("legacy", "legacy"), ("LEGACY", "legacy"), ("domain-controller", "domain-controller"),
    ("Domain Controller", "domain-controller"), ("domain_controller", "domain-controller"),
    ("dc", "domain-controller"), ("none", "none"), (" None ", "none"), ("bogus", ""), ("", ""), (None, ""),
    (["none"], ""),
])
def test_normalize_null_session_profile(raw, profile):
    from rpc_transport_reachability.core.protseq import normalize_null_session_profile

    assert normalize_null_session_profile(raw) == profile


def test_normalize_null_session_profile_folds_a_huge_integer():
    from rpc_transport_reachability.core.protseq import normalize_null_session_profile

    assert normalize_null_session_profile(10 ** 5000) == ""


def test_null_session_profiles_change_only_the_assumption():
    spool = {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\spoolss"}
    lsarpc = {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"}
    legacy = parse_protseq_call(spool, 0, 4096)
    assert legacy.null_session and legacy.null_session_basis == "legacy"
    dc_spool = parse_protseq_call(spool, 0, 4096, "domain-controller")
    dc_lsa = parse_protseq_call(lsarpc, 0, 4096, "domain-controller")
    assert not dc_spool.null_session and dc_spool.null_session_basis == ""
    assert dc_lsa.null_session and dc_lsa.null_session_basis == "domain-controller"
    assert not parse_protseq_call(lsarpc, 0, 4096, "none").null_session
    declared = parse_protseq_call(dict(spool, null_session=True), 0, 4096, "none")
    assert declared.null_session and declared.null_session_basis == "declared"
    denied = parse_protseq_call(dict(lsarpc, null_session=False), 0, 4096)
    assert not denied.null_session and denied.null_session_basis == ""


def test_call_site_extras_are_parsed():
    ps = parse_protseq_call({"api": "RpcServerUseProtseqEpW", "protseq": "ncacn_np", "endpoint": "\\pipe\\x",
                             "address": 4096, "security_descriptor": "D:(A;;GA;;;SY)"}, 3, 4096)
    assert ps.address == "0x1000" and ps.security_descriptor
    assert ps.source_call == 3 and ps.call_index == -1 and not ps.from_interface_table


def test_use_all_protseqs_if_expands_over_the_interface_table():
    rows, warnings, truncated, seen = _rows(
        [{"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc", "endpoint": "first"},
         {"api": "RpcServerUseAllProtseqsIfW", "interface": "C681D488-0000", "address": "0x10"},
         {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "49700"}],
        [{"uuid": "c681d488-0000", "name": "MS-EFSR",
          "endpoints": [{"protseq": "ncacn_np", "endpoint": "\\pipe\\efsrpc"}, "ncalrpc:[efslrpc]"]}])
    assert not truncated and seen == 3 and warnings == ()
    assert [row.index for row in rows] == [0, 1, 2, 3]
    assert [row.source_call for row in rows] == [0, 1, 1, 2]
    expanded = rows[1:3]
    assert [row.family for row in expanded] == [ProtseqFamily.NCACN_NP, ProtseqFamily.NCALRPC]
    assert all(row.from_interface_table and not row.binds_all and row.interface_scoped for row in expanded)
    assert all(row.address == "0x10" for row in expanded)
    assert expanded[0].endpoint == "\\pipe\\efsrpc" and not expanded[0].null_session
    assert rows[3].family is ProtseqFamily.NCACN_IP_TCP and rows[3].call_index == 2


def test_use_all_protseqs_if_resolves_by_name_and_without_a_table_stays_bind_all():
    by_name, _w, _t, _s = _rows([{"api": "RpcServerUseAllProtseqsIf", "interface": "ms-efsr"}],
                                [{"uuid": "u", "name": "MS-EFSR", "endpoints": ["ncacn_np:\\pipe\\lsarpc"]}])
    assert by_name[0].family is ProtseqFamily.NCACN_NP and by_name[0].null_session
    unknown_ref, _w, _t, _s = _rows([{"api": "RpcServerUseAllProtseqsIf", "interface": "other"}],
                                    [{"uuid": "u", "endpoints": ["ncalrpc:x"]}])
    assert unknown_ref[0].binds_all and unknown_ref[0].family is ProtseqFamily.ALL
    no_ref, _w, _t, _s = _rows([{"api": "RpcServerUseAllProtseqsIf"}], [{"uuid": "u", "endpoints": ["ncalrpc:x"]}])
    assert no_ref[0].binds_all
    empty_table, _w, _t, _s = _rows([{"api": "RpcServerUseAllProtseqsIf", "interface": "u"}],
                                    [{"uuid": "u", "endpoints": []}])
    assert empty_table[0].binds_all
    # A process-wide bind-all never takes an interface table.
    plain, _w, _t, _s = _rows([{"api": "RpcServerUseAllProtseqs", "interface": "u"}],
                              [{"uuid": "u", "endpoints": ["ncalrpc:x"]}])
    assert plain[0].binds_all and not plain[0].from_interface_table


def test_first_interface_claiming_a_key_keeps_its_table():
    rows, _w, _t, _s = _rows([{"api": "RpcServerUseAllProtseqsIf", "interface": "dup"}],
                             [{"uuid": "dup", "endpoints": ["ncalrpc:a"]},
                              {"uuid": "dup", "endpoints": ["ncacn_ip_tcp:1"]}])
    assert [row.family for row in rows] == [ProtseqFamily.NCALRPC]


def test_use_protseq_if_takes_the_endpoint_the_table_declares():
    iface = {"uuid": "u", "endpoints": ["ncacn_ip_tcp:[49700]", "ncacn_np:[\\pipe\\samr]"]}
    filled, _w, _t, _s = _rows([{"api": "RpcServerUseProtseqIfW", "protseq": "ncacn_np", "interface": "u"}], [iface])
    assert filled[0].endpoint == "\\pipe\\samr" and filled[0].from_interface_table and filled[0].null_session
    assert filled[0].has_endpoint and filled[0].null_session_basis == "legacy"
    given, _w, _t, _s = _rows([{"api": "RpcServerUseProtseqIfW", "protseq": "ncacn_np", "endpoint": "\\pipe\\own",
                                "interface": "u"}], [iface])
    assert given[0].endpoint == "\\pipe\\own" and not given[0].from_interface_table
    missing, _w, _t, _s = _rows([{"api": "RpcServerUseProtseqIfW", "protseq": "ncalrpc", "interface": "u"}], [iface])
    assert missing[0].endpoint == "" and not missing[0].from_interface_table
    unknown, _w, _t, _s = _rows([{"api": "RpcServerUseProtseqIfW", "protseq": "weird", "interface": "u"}],
                                [{"uuid": "u", "endpoints": ["weird:x"]}])
    assert unknown[0].endpoint == ""


def test_table_expansion_shares_the_transport_cap():
    rows, warnings, truncated, seen = _rows(
        [{"api": "RpcServerUseAllProtseqsIf", "interface": "u"}, {"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc"}],
        [{"uuid": "u", "endpoints": [f"ncalrpc:e{i}" for i in range(5)]}], limits=Limits(max_protseqs=3))
    assert len(rows) == 3 and truncated and seen == 2
    assert any("at least 6 transport rows; only the first 3" in warning for warning in warnings)


def test_undecided_reachability_is_warned_once():
    calls = [{"api": "RpcServerUseProtseqEp", "protseq": ""}, {"api": "RpcServerUseProtseqEp", "protseq": "mystery"},
             {"api": "RpcServerUseProtseqEp", "protseq": "other2"}, {"api": "RpcServerUseProtseqEp",
                                                                      "protseq": "ncacn_ip_tcp"}]
    _rows_, warnings, _t, _s = parse_protseqs(calls, Limits())
    (warning,) = [w for w in warnings if "reachability undecided" in w]
    assert "at least 3 transport row(s)" in warning and "(1 empty, 2 unrecognized)" in warning
    assert "first: use_protseq_calls[0]" in warning
    decided, warnings2, _t, _s = parse_protseqs(
        [{"api": "RpcServerUseProtseqEp", "protseq": "custom", "reachability": "network"}], Limits())
    assert decided[0].reachability is Reachability.NETWORK and warnings2 == ()


def test_ignored_reachability_override_is_warned():
    calls = [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "reachability": "remote"},
             {"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc", "reachability": "LOCAL"}]
    rows, warnings, _t, _s = parse_protseqs(calls, Limits())
    assert rows[0].reachability is Reachability.NETWORK and rows[1].reachability is Reachability.LOCAL
    (warning,) = [w for w in warnings if "reachability override" in w]
    assert "at least 1 call site(s)" in warning and "first: use_protseq_calls[0]" in warning


def test_repeated_bindings_are_warned_once():
    calls = [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\x"},
             {"api": "RpcServerUseProtseqEpW", "protseq": "NCACN_NP", "endpoint": "\\PIPE\\X"},
             {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\y"},
             {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\x"}]
    rows, warnings, _t, _s = parse_protseqs(calls, Limits())
    assert len(rows) == 4  # rows and counts are kept; only a warning is added
    (warning,) = [w for w in warnings if "repeat an earlier" in w]
    assert "at least 2 transport row(s)" in warning
    assert "use_protseq_calls[1] repeats use_protseq_calls[0]" in warning


def test_quality_warnings_are_bounded():
    calls = [{"api": "RpcServerUseProtseqEp", "protseq": "x" * 4000, "endpoint": "e" * 4000,
              "reachability": "z" * 4000}] * 512
    _rows_, warnings, _t, _s = parse_protseqs(calls, Limits())
    assert len(warnings) == 3 and all(len(warning) < 300 for warning in warnings)


def test_oversized_call_address_is_ignored_with_a_warning():
    # Regression: an over-long integer address used to fail the whole module.
    protseqs, warnings, _truncated, _seen = parse_protseqs(
        [{"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc", "address": 10 ** 5000},
         {"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc", "endpoint": "b", "address": 16}], Limits())
    assert [row.address for row in protseqs] == ["", "0x10"]
    assert warnings == ("at least 1 call site address value(s) were too long to render; ignored "
                        "(first: use_protseq_calls[0])",)


def test_interface_reference_is_matched_without_braces_or_case():
    from rpc_transport_reachability.core.interfaces import parse_interfaces
    from rpc_transport_reachability.core.protseq import interface_tables, normalize_uuid_key

    assert normalize_uuid_key(" {ABCD-01} ") == "abcd-01"
    interfaces, _w, _t, _s = parse_interfaces(
        [{"uuid": "abcd-01", "endpoints": ["ncacn_np:[\\pipe\\x]"]}], Limits())
    protseqs, warnings, _truncated, _seen = parse_protseqs(
        [{"api": "RpcServerUseAllProtseqsIf", "interface": "{ABCD-01}"}], Limits(),
        tables=interface_tables(interfaces))
    (row,) = protseqs
    assert row.from_interface_table and row.endpoint == "\\pipe\\x" and not row.binds_all
    assert warnings == ()


def test_unresolved_interface_reference_is_warned_and_marked():
    # Regression: a reference that matched no supplied table fell back to
    # bind-all silently, and the cell said the table was not supplied.
    from rpc_transport_reachability.core.interfaces import parse_interfaces
    from rpc_transport_reachability.core.protseq import interface_tables

    interfaces, _w, _t, _s = parse_interfaces([{"uuid": "abcd", "endpoints": ["ncalrpc:x"]}], Limits())
    tables = interface_tables(interfaces)
    calls = [{"api": "RpcServerUseAllProtseqsIf", "interface": "other"},
             {"api": "RpcServerUseAllProtseqsIf"},
             {"api": "RpcServerUseProtseqIf", "protseq": "ncacn_np", "interface": "nope"},
             {"api": "RpcServerUseProtseqIf", "protseq": "ncacn_np", "endpoint": "\\pipe\\own", "interface": "x"}]
    protseqs, warnings, _truncated, _seen = parse_protseqs(calls, Limits(), tables=tables)
    assert [row.table_status for row in protseqs] == ["unresolved", "unresolved", "unresolved", ""]
    assert ("at least 3 RpcServerUse*If call site(s) name no interface with a supplied IDL endpoint "
            "table (reference missing or not matched); modeled without the table "
            "(first: use_protseq_calls[0])") in warnings
    alone, none_warned, _t2, _s2 = parse_protseqs(calls[:1], Limits(), tables={})
    assert alone[0].table_status == "not_supplied" and none_warned == ()


def test_unrecovered_protseqs_are_not_reported_as_repeats():
    # Regression: every call with an empty protseq was said to repeat the first.
    _rows, warnings, _truncated, _seen = parse_protseqs(
        [{"api": "RpcServerUseProtseqEp", "protseq": ""}, {"api": "RpcServerUseProtseqEp", "protseq": ""},
         {"api": "RpcServerUseProtseqEp", "protseq": "", "reachability": "network"}], Limits())
    assert not any("repeat an earlier" in w for w in warnings)
    _rows, warnings, _truncated, _seen = parse_protseqs(
        [{"api": "RpcServerUseAllProtseqs"}, {"api": "RpcServerUseAllProtseqs"}], Limits())
    assert any("at least 1 transport row(s) repeat an earlier" in w for w in warnings)
