"""Tests for the data model."""

from __future__ import annotations

from rpc_transport_reachability.core.model import (
    DEFAULT_LIMITS,
    Cell,
    Exposure,
    Flag,
    Interface,
    Limits,
    MatrixReport,
    Protseq,
    ProtseqFamily,
    Reachability,
)


def test_enum_values_are_stable_strings():
    assert ProtseqFamily.NCACN_IP_TCP.value == "ncacn_ip_tcp"
    assert ProtseqFamily.NCALRPC.value == "ncalrpc"
    assert Reachability.NETWORK.value == "network"
    assert Exposure.NETWORK_EXPOSED.value == "network-exposed"
    assert Flag.RAW_TCP_NO_ENDPOINT_ACL.value == "raw-tcp-no-endpoint-acl"
    assert Flag.LOCAL_ONLY_CONTRADICTION.value == "local-only-contradiction"


def test_default_limits():
    assert DEFAULT_LIMITS == Limits()
    assert DEFAULT_LIMITS.max_protseqs == 512
    assert DEFAULT_LIMITS.max_cells == 200000


def test_protseq_network_capable():
    tcp = Protseq(index=0, api="RpcServerUseProtseqEp", family=ProtseqFamily.NCACN_IP_TCP, raw="ncacn_ip_tcp",
                  endpoint="", has_endpoint=False, reachability=Reachability.NETWORK)
    assert tcp.network_capable
    local = Protseq(index=1, api="RpcServerUseProtseq", family=ProtseqFamily.NCALRPC, raw="ncalrpc",
                    endpoint="port", has_endpoint=True, reachability=Reachability.LOCAL)
    assert not local.network_capable


def test_interface_label_falls_back():
    assert Interface(0, "uuid-1", "MS-EFSR", (), False, False).label == "MS-EFSR"
    assert Interface(1, "uuid-2", "", (), False, False).label == "uuid-2"
    assert Interface(2, "", "", (), False, False).label == "interface 2"


def test_cell_is_flagged_and_frozen():
    plain = Cell(0, 0, Exposure.LOCAL_ONLY)
    flagged = Cell(0, 1, Exposure.NETWORK_EXPOSED, (Flag.RAW_TCP_NO_ENDPOINT_ACL,))
    assert not plain.is_flagged and flagged.is_flagged
    assert hash(plain) == hash(Cell(0, 0, Exposure.LOCAL_ONLY))


def test_matrix_report_helpers():
    protseqs = (
        Protseq(0, "RpcServerUseProtseqEp", ProtseqFamily.NCACN_IP_TCP, "ncacn_ip_tcp", "", False,
                Reachability.NETWORK),
        Protseq(1, "RpcServerUseProtseq", ProtseqFamily.NCALRPC, "ncalrpc", "ep", True, Reachability.LOCAL),
    )
    interfaces = (Interface(0, "u0", "A", (), False, False), Interface(1, "u1", "B", (), True, False))
    cells = (
        Cell(0, 0, Exposure.NETWORK_EXPOSED, (Flag.RAW_TCP_NO_ENDPOINT_ACL,)),
        Cell(0, 1, Exposure.LOCAL_ENFORCED),
        Cell(1, 0, Exposure.LOCAL_ONLY),
        Cell(1, 1, Exposure.LOCAL_ONLY),
    )
    report = MatrixReport(module="m", protseqs=protseqs, interfaces=interfaces, cells=cells)
    assert len(report.flagged_cells) == 1
    assert report.network_protseqs == (protseqs[0],)
    assert report.network_exposed_interfaces == (interfaces[0],)
