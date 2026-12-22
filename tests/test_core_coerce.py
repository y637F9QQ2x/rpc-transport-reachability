"""Tests for the centralized scalar and structural coercion.

These lock in the bound against the int-to-str limit: a caller-supplied scalar
that is an arbitrarily large integer (which bypasses ``json``'s own literal
guard on the orchestrator dict path) must never crash ``str()`` with a
``ValueError``. A structural field rejects it with ``ParseError``; a total
folder folds it to the empty string.
"""

from __future__ import annotations

import pytest

from rpc_transport_reachability.core.coerce import (
    address_text,
    as_bool,
    as_present,
    as_sequence,
    bounded_text,
    fold_text,
    opt_int,
    require_mapping,
)
from rpc_transport_reachability.core.errors import ParseError

BIG_INT = 10 ** 5000  # ~16600 bits, far past CPython's 4300-digit str() limit
BIG_HEX = "0x" + "f" * 5000  # a hex string int() decodes without the base-10 guard


def test_bounded_text_scalars():
    assert bounded_text(None, 4096) == ""
    assert bounded_text(True, 4096) == ""
    assert bounded_text(False, 4096) == ""
    assert bounded_text(["x"], 4096) == ""
    assert bounded_text({"a": 1}, 4096) == ""
    assert bounded_text((1, 2), 4096) == ""
    assert bounded_text({1, 2}, 4096) == ""
    assert bounded_text(b"bytes", 4096) == ""
    assert bounded_text(bytearray(b"x"), 4096) == ""
    assert bounded_text("ncacn_ip_tcp", 4096) == "ncacn_ip_tcp"
    assert bounded_text(7, 4096) == "7"
    assert bounded_text(0, 4096) == "0"
    assert bounded_text(3.5, 4096) == "3.5"


def test_bounded_text_rejects_oversize_string():
    with pytest.raises(ParseError):
        bounded_text("A" * 20, 8)


def test_bounded_text_rejects_huge_int_without_crashing():
    with pytest.raises(ParseError):
        bounded_text(BIG_INT, 4096)
    with pytest.raises(ParseError):
        bounded_text(-BIG_INT, 4096)


def test_fold_text_is_total():
    assert fold_text(None) == ""
    assert fold_text(True) == ""
    assert fold_text(["x"]) == ""
    assert fold_text(b"x") == ""
    assert fold_text("ncalrpc") == "ncalrpc"
    assert fold_text(123) == "123"
    assert fold_text(BIG_INT) == ""  # folded, not raised
    assert fold_text("A" * 10, max_len=4) == ""
    assert fold_text("ok", max_len=4) == "ok"


def test_opt_int_accepts_and_bounds():
    assert opt_int(None) is None
    assert opt_int(True) is None
    assert opt_int(False) is None
    assert opt_int(["x"]) is None
    assert opt_int(7) == 7
    assert opt_int(-3) == -3
    assert opt_int("0x20") == 32
    assert opt_int("42") == 42
    assert opt_int("  0X1F  ") == 31
    assert opt_int("not-an-int") is None
    assert opt_int("0xZZ") is None


def test_opt_int_rejects_huge_values():
    with pytest.raises(ParseError):
        opt_int(BIG_INT)
    with pytest.raises(ParseError):
        opt_int(BIG_HEX)


def test_opt_int_respects_custom_bound():
    assert opt_int(123456, max_len=6) == 123456
    with pytest.raises(ParseError):
        opt_int(10 ** 20, max_len=6)


def test_opt_int_parses_signed_hex():
    # A signed hex flag word must decode by its bit pattern, not fall through to
    # the flag-name path where the sign turned it into a junk token and dropped
    # the bit (regression: '-0x20' lost the RPC_IF_ALLOW_LOCAL_ONLY bit).
    assert opt_int("-0x20") == -0x20
    assert opt_int("+0x20") == 0x20
    assert opt_int("  -0X1F  ") == -0x1F
    assert opt_int("-42") == -42
    assert opt_int("+42") == 42


def test_opt_int_rejects_overlong_string_before_building_an_int():
    # A literal longer than the bound can only decode past the digit bound, so it
    # is refused up front rather than materialized into a huge int and discarded.
    with pytest.raises(ParseError):
        opt_int("1" * 50, max_len=8)
    with pytest.raises(ParseError):
        opt_int("0x" + "f" * 50, max_len=8)


BIG_DIGITS_UNDER_LIMIT = 10 ** 4400  # 4401 decimal digits: past CPython's 4300-digit str() ceiling


def test_bounded_text_guards_int_str_limit_even_above_max_len():
    # With a max_len raised above CPython's int->str digit ceiling, a value whose
    # decimal length exceeds that ceiling must still raise ParseError, never the
    # bare ValueError from str() (regression: the digit upper bound admitted it).
    with pytest.raises(ParseError):
        bounded_text(BIG_DIGITS_UNDER_LIMIT, 5000)
    with pytest.raises(ParseError):
        opt_int(BIG_DIGITS_UNDER_LIMIT, max_len=5000)
    # fold_text folds the same value to "" rather than crashing.
    assert fold_text(BIG_DIGITS_UNDER_LIMIT, max_len=5000) == ""


def test_require_mapping():
    assert require_mapping({"a": 1}, "x") == {"a": 1}
    for bad in ([], "s", 7, None):
        with pytest.raises(ParseError):
            require_mapping(bad, "x")


def test_as_sequence():
    assert as_sequence(None, "x") == ()
    assert list(as_sequence([1, 2], "x")) == [1, 2]
    assert list(as_sequence((1, 2), "x")) == [1, 2]
    for bad in ("string", b"bytes", bytearray(b"x"), {"a": 1}, 7):
        with pytest.raises(ParseError):
            as_sequence(bad, "x")


def test_as_bool():
    assert as_bool(True) is True
    assert as_bool(False) is False
    assert as_bool("yes") is True and as_bool("TRUE") is True and as_bool("on") is True
    assert as_bool("no") is False and as_bool("") is False
    assert as_bool(1) is True and as_bool(0) is False
    assert as_bool(2.5) is True
    assert as_bool(None) is False
    assert as_bool(["x"]) is False


@pytest.mark.parametrize("value, present", [
    (None, False), (False, False), (True, True), (0, False), (1, True), (0.0, False), (2.5, True),
    ("", False), ("  ", False), ("0", False), ("false", False), ("No", False), ("none", False), ("NULL", False),
    ("0x0", False), ("SecurityCallback", True), ("0x18001000", True), ("D:(A;;GA;;;WD)", True),
    ([], False), ({}, False), (["x"], True), ({"k": 1}, True), (object(), False),
])
def test_as_present(value, present):
    assert as_present(value) is present


def test_as_present_never_renders_a_huge_integer():
    assert as_present(BIG_INT) is True and as_present(-BIG_INT) is True


def test_address_text():
    assert address_text(None, 64) == ""
    assert address_text(True, 64) == ""
    assert address_text(0x180012A4C, 64) == "0x180012a4c"
    assert address_text(-16, 64) == "-0x10"
    assert address_text("sub_180012a4c", 64) == "sub_180012a4c"
    assert address_text({"a": 1}, 64) == ""
    with pytest.raises(ParseError):
        address_text(BIG_INT, 4096)
    with pytest.raises(ParseError):
        address_text("A" * 100, 64)
