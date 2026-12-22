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
