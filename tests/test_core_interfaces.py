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
