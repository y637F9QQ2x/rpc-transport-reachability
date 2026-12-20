"""Exception types raised by the core.

The core never raises a bare ``KeyError``, ``IndexError``, ``AttributeError`` or
``struct.error`` for malformed input: every input problem is reported as a
:class:`ParseError` (a :class:`LimitError` when a hard cap is exceeded), so a
caller that feeds the analyzer arbitrary data only has to catch one type.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["LimitError", "ParseError", "TransportError"]


class TransportError(Exception):
    """Base class for every error the core raises for its own reasons."""


class ParseError(TransportError):
    """The supplied analysis data is malformed, has the wrong shape or is implausible.

    ``where`` names the position the problem was detected at (a call-site index,
    an interface index), when known, so a caller can point at the offending entry.
    """

    def __init__(self, message: str, where: Optional[str] = None) -> None:
        self.message = message
        self.where = where
        super().__init__(message if where is None else f"{message} (at {where})")


class LimitError(ParseError):
    """A hard cap on a count or a length was exceeded while parsing the input."""
