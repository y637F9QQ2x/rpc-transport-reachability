"""Tests for the exception types."""

from __future__ import annotations

import pytest

from rpc_transport_reachability.core.errors import LimitError, ParseError, TransportError


def test_parse_error_without_where():
    exc = ParseError("bad input")
    assert exc.where is None and exc.message == "bad input"
    assert str(exc) == "bad input"
    assert isinstance(exc, TransportError)


def test_parse_error_with_where():
    exc = ParseError("bad entry", where="interfaces[3]")
    assert exc.where == "interfaces[3]"
    assert str(exc) == "bad entry (at interfaces[3])"


def test_limit_error_is_a_parse_error():
    exc = LimitError("too many", where="use_protseq_calls[1]")
    assert isinstance(exc, ParseError)
    assert str(exc) == "too many (at use_protseq_calls[1])"


def test_errors_can_be_raised_and_caught():
    with pytest.raises(ParseError):
        raise LimitError("cap")
    with pytest.raises(TransportError):
        raise ParseError("x")
