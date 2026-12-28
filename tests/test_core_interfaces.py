"""Tests for the interface inventory and RPC_IF_* flag interpretation."""

from __future__ import annotations

import pytest

from rpc_transport_reachability.core.errors import LimitError, ParseError
from rpc_transport_reachability.core.interfaces import (
    FLAG_BITS,
    flags_from_bitmask,
    normalize_flag,
    parse_interface,
    parse_interfaces,
)
from rpc_transport_reachability.core.model import Limits


@pytest.mark.parametrize("raw, token", [
    ("RPC_IF_ALLOW_LOCAL_ONLY", "allow_local_only"),
    ("ALLOW_LOCAL_ONLY", "allow_local_only"),
    ("rpc_if_allow_secure_only", "allow_secure_only"),
    ("IF_AUTOLISTEN", "autolisten"),
    ("RPCIF_OLE", "ole"),
    ("", ""),
    (None, ""),
])
def test_normalize_flag(raw, token):
    assert normalize_flag(raw) == token


def test_normalize_flag_folds_hostile_input():
    assert normalize_flag(10 ** 5000) == ""
    assert normalize_flag(["allow_local_only"]) == ""


def test_flags_from_bitmask():
    value = FLAG_BITS["allow_local_only"] | FLAG_BITS["allow_secure_only"]
    assert set(flags_from_bitmask(value)) == {"allow_local_only", "allow_secure_only"}
    assert flags_from_bitmask(0) == ()
    # bit order is preserved (secure 0x08 before local-only 0x20)
    assert flags_from_bitmask(value) == ("allow_secure_only", "allow_local_only")


def test_parse_interface_flag_names():
    iface = parse_interface({"uuid": "u", "name": "MS-EFSR", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]}, 0, 4096, 256)
    assert iface.allow_local_only and not iface.secure_only
    assert "allow_local_only" in iface.flags


def test_parse_interface_flag_bitmask_int():
    value = FLAG_BITS["allow_secure_only"]
    iface = parse_interface({"uuid": "u", "flags": value}, 0, 4096, 256)
    assert iface.secure_only and not iface.allow_local_only


def test_parse_interface_flag_bitmask_hex_string():
    iface = parse_interface({"uuid": "u", "flags": "0x28"}, 0, 4096, 256)  # 0x20 | 0x08
    assert iface.allow_local_only and iface.secure_only


def test_parse_interface_single_flag_string():
    iface = parse_interface({"uuid": "u", "flags": "RPC_IF_ALLOW_LOCAL_ONLY"}, 0, 4096, 256)
    assert iface.allow_local_only


def test_parse_interface_signed_hex_flags_keep_the_local_only_bit():
    # Regression: a signed hex flag word ('-0x20') used to fail the hex detection,
    # fall through to the flag-name path as the junk token '0x20', and silently
    # drop RPC_IF_ALLOW_LOCAL_ONLY, making a local-only interface look exposed.
    iface = parse_interface({"uuid": "u", "flags": "-0x20"}, 0, 4096, 256)
    assert iface.allow_local_only
    plus = parse_interface({"uuid": "u", "flags": "+0x28"}, 0, 4096, 256)
    assert plus.allow_local_only and plus.secure_only


def test_parse_interface_boolean_overrides():
    iface = parse_interface({"uuid": "u", "flags": [], "allow_local_only": True, "secure_only": True}, 0, 4096, 256)
    assert iface.allow_local_only and iface.secure_only


def test_parse_interface_bool_flags_value_is_ignored():
    iface = parse_interface({"uuid": "u", "flags": True}, 0, 4096, 256)
    assert iface.flags == () and not iface.allow_local_only


def test_parse_interface_label_defaults_to_uuid():
    iface = parse_interface({"uuid": "c681d488"}, 3, 4096, 256)
    assert iface.label == "c681d488"


def test_parse_interface_flag_cap():
    with pytest.raises(LimitError):
        parse_interface({"uuid": "u", "flags": ["autolisten"] * 5}, 0, 4096, 4)


def test_parse_interfaces_list_and_truncation():
    entries = [{"uuid": f"u{i}"} for i in range(5)]
    interfaces, warnings, truncated, seen = parse_interfaces(entries, Limits(max_interfaces=2))
    assert len(interfaces) == 2 and truncated and seen == 5
    assert any("at least 5" in w for w in warnings)


def test_parse_interfaces_none_is_empty():
    interfaces, warnings, truncated, seen = parse_interfaces(None, Limits())
    assert interfaces == () and not truncated and seen == 0 and warnings == ()


def test_parse_interfaces_rejects_non_list():
    with pytest.raises(ParseError):
        parse_interfaces({"uuid": "u"}, Limits())


def test_parse_interfaces_rejects_non_mapping_entry():
    with pytest.raises(ParseError):
        parse_interfaces(["just a string"], Limits())


def _parse_one(entry, limits=None):
    interfaces, warnings, _truncated, _seen = parse_interfaces([entry], limits or Limits())
    return interfaces[0], warnings


@pytest.mark.parametrize("flags", [
    "RPC_IF_ALLOW_LOCAL_ONLY | RPC_IF_ALLOW_SECURE_ONLY",
    "RPC_IF_ALLOW_SECURE_ONLY|RPC_IF_ALLOW_LOCAL_ONLY",
    "(RPC_IF_ALLOW_LOCAL_ONLY + RPC_IF_ALLOW_SECURE_ONLY)",
    "RPC_IF_ALLOW_LOCAL_ONLY, RPC_IF_ALLOW_SECURE_ONLY",
    "0x20 | RPC_IF_ALLOW_SECURE_ONLY",
    ["RPC_IF_ALLOW_LOCAL_ONLY | RPC_IF_ALLOW_SECURE_ONLY"],
    [0x20, 0x08],
    [0x28],
    ["0x20", "RPC_IF_ALLOW_SECURE_ONLY"],
])
def test_or_expressions_and_integer_items_are_understood(flags):
    # Regression: an OR-expression string folded to one junk token and an int
    # list item to '32', so a local-only, secure-only interface looked exposed.
    iface, warnings = _parse_one({"uuid": "u", "flags": flags})
    assert iface.allow_local_only and iface.secure_only
    assert set(iface.flags) == {"allow_local_only", "allow_secure_only"}
    assert warnings == ()


def test_or_expression_cell_is_not_network_exposed():
    from rpc_transport_reachability.core.matrix import build_matrix
    from rpc_transport_reachability.core.model import Exposure

    report = build_matrix({
        "use_protseq_calls": [{"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp"}],
        "interfaces": [{"uuid": "a", "flags": "RPC_IF_ALLOW_LOCAL_ONLY | RPC_IF_ALLOW_SECURE_ONLY"},
                       {"uuid": "b", "flags": [0x20]}],
    })
    assert [cell.exposure for cell in report.cells] == [Exposure.LOCAL_ENFORCED, Exposure.LOCAL_ENFORCED]


def test_unrecognized_flags_are_kept_and_warned():
    iface, warnings = _parse_one({"uuid": "u", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY", "RPC_IF_BOGUS", 10 ** 5000]})
    assert iface.allow_local_only and "bogus" in iface.flags
    assert len(warnings) == 1
    assert "at least 2 unrecognized RPC_IF flag" in warnings[0] and "interfaces[0] 'bogus'" in warnings[0]


def test_unrecognized_flag_warning_is_one_bounded_line():
    entries = [{"uuid": f"u{i}", "flags": ["X" * 4000 + str(j) for j in range(8)]} for i in range(50)]
    _interfaces, warnings, _truncated, _seen = parse_interfaces(entries, Limits())
    assert len(warnings) == 1 and len(warnings[0]) < 300
    assert "at least 400 unrecognized" in warnings[0]


def test_oversize_flag_list_item_raises_instead_of_vanishing():
    # Regression: a flag string past 4096 characters folded to '' and was
    # dropped silently, changing the interface's local-only state.
    with pytest.raises(ParseError):
        parse_interface({"uuid": "u", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY" + " " * 5000]}, 0, 4096, 256)


def test_flag_items_honor_the_caller_name_length():
    # A flag token is bounded by the caller's max_name_len, not the fixed default.
    with pytest.raises(ParseError):
        parse_interface({"uuid": "u", "flags": ["A" * 100]}, 0, 64, 256)
    assert normalize_flag("A" * 100, 64) == ""
    assert normalize_flag("RPC_IF_OLE", 64) == "ole"


def test_or_expression_respects_the_flag_cap():
    with pytest.raises(LimitError):
        parse_interface({"uuid": "u", "flags": " | ".join(f"F{i}" for i in range(10))}, 0, 4096, 4)


def test_presence_fields_and_address_are_parsed():
    iface = parse_interface({"uuid": "u", "security_callback": "EfsRpcSecurityCallback",
                             "security_descriptor": "D:(A;;GA;;;BA)", "address": 0x1800}, 0, 4096, 256)
    assert iface.security_callback and iface.security_descriptor and iface.address == "0x1800"
    plain = parse_interface({"uuid": "u"}, 0, 4096, 256)
    assert not plain.security_callback and not plain.security_descriptor and plain.address == ""
    assert plain.endpoints == ()
    off = parse_interface({"uuid": "u", "security_callback": False, "security_descriptor": "none"}, 0, 4096, 256)
    assert not off.security_callback and not off.security_descriptor


def test_endpoint_table_objects_and_idl_strings():
    iface = parse_interface({"uuid": "u", "endpoints": [
        {"protseq": "ncacn_np", "endpoint": "\\pipe\\efsrpc"},
        {"protocol_sequence": "ncalrpc", "ep": "efslrpc"},
        "ncacn_ip_tcp:[49700]",
        "ncacn_http: 593 ",
        "ncadg_ip_udp",
    ]}, 0, 4096, 256)
    assert iface.endpoints == (("ncacn_np", "\\pipe\\efsrpc"), ("ncalrpc", "efslrpc"), ("ncacn_ip_tcp", "49700"),
                               ("ncacn_http", "593"), ("ncadg_ip_udp", ""))


def test_endpoint_table_is_capped_and_validated():
    # The endpoint table is optional: a long table is cut, a malformed one is
    # treated as absent; neither fails the module (parse_interfaces warns).
    capped = parse_interface({"uuid": "u", "endpoints": [f"ncalrpc:x{i}" for i in range(5)]}, 0, 4096, 256, 4)
    assert capped.endpoints == tuple(("ncalrpc", f"x{i}") for i in range(4))
    assert parse_interface({"uuid": "u", "endpoints": [42]}, 0, 4096, 256).endpoints == ()
    assert parse_interface({"uuid": "u", "endpoints": "ncalrpc:x"}, 0, 4096, 256).endpoints == ()
    long_text = [{"protseq": "ncacn_np", "endpoint": "A" * 100}]
    assert parse_interface({"uuid": "u", "endpoints": long_text}, 0, 64, 256).endpoints == ()
    interfaces, warnings, truncated, _seen = parse_interfaces(
        [{"uuid": "u", "endpoints": ["ncalrpc:x"] * 3}], Limits(max_endpoints_per_interface=2))
    assert interfaces[0].endpoints == (("ncalrpc", "x"),) * 2 and truncated
    assert warnings == ("at least 1 interface(s) declare more than 2 IDL endpoints; only the first 2 of each "
                        "were used (first: interfaces[0])",)


def test_interfaces_docstring_no_longer_claims_secure_only_blocks_null_sessions():
    from rpc_transport_reachability.core import interfaces

    text = interfaces.__doc__
    assert "blocks the anonymous" not in text
    assert "NULL session" in text and "RPC_SERVER_INTERFACE.Flags" in text


def test_long_endpoint_table_is_truncated_not_fatal_at_the_default_cap():
    # Regression: 65+ entries used to raise LimitError and abort the matrix.
    assert Limits().max_endpoints_per_interface >= 256
    table = [f"ncacn_ip_tcp:{i}" for i in range(300)]
    from rpc_transport_reachability.core.matrix import build_matrix

    report = build_matrix({"use_protseq_calls": [{"api": "RpcServerUseAllProtseqsIf", "interface": "u"}],
                           "interfaces": [{"uuid": "u", "endpoints": table}]})
    assert report.truncated
    assert any("declare more than 256 IDL endpoints; only the first 256 of each were used" in w
               for w in report.warnings)
    assert len(report.protseqs) == 256


def test_malformed_optional_interface_fields_are_ignored_with_one_warning_each():
    # Regression: a non-list endpoints value or an over-long integer address
    # used to raise ParseError and fail the whole module.
    entries = [{"uuid": "a", "endpoints": "ncalrpc:x", "address": 10 ** 5000},
               {"uuid": "b", "endpoints": {"protseq": "ncalrpc"}, "address": "A" * 5000},
               {"uuid": "c", "endpoints": [42], "address": 0x401000}]
    interfaces, warnings, truncated, _seen = parse_interfaces(entries, Limits())
    assert [iface.endpoints for iface in interfaces] == [(), (), ()]
    assert [iface.address for iface in interfaces] == ["", "", "0x401000"]
    assert not truncated
    assert warnings == (
        "at least 3 interface endpoints value(s) were not a list of protseq/endpoint entries within the length "
        "limit; ignored (first: interfaces[0])",
        "at least 2 interface address value(s) were too long to render; ignored (first: interfaces[0])",
    )
    # Required structure stays strict.
    with pytest.raises(ParseError):
        parse_interfaces([{"uuid": "u" * 5000}], Limits())


def test_null_flags_are_read_as_none_but_warned():
    # An exporter that could not recover the RegisterIf flags writes flags: null.
    # The assumption that no RPC_IF flag is set must be reported, not silent.
    entries = [
        {"uuid": "a", "flags": None},
        {"uuid": "b"},
        {"uuid": "c", "flags": []},
        {"uuid": "d", "flags": None, "allow_local_only": False, "secure_only": False},
    ]
    interfaces, warnings, truncated, _seen = parse_interfaces(entries, Limits())
    assert [iface.flags for iface in interfaces] == [(), (), (), ()]
    assert not interfaces[0].allow_local_only and not interfaces[0].secure_only
    assert not truncated
    null_warnings = [w for w in warnings if "flags null" in w]
    assert len(null_warnings) == 1
    assert "at least 1 interface(s)" in null_warnings[0]
    assert "interfaces[0]" in null_warnings[0]
