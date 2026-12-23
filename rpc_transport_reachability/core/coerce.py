"""Bounded coercion of caller-supplied JSON scalars to text and integers.

This centralizes the single hazard every analysis stage shares. Through the
orchestrator ``bn_analysis`` entry point the caller hands the core a plain
Python dict, which (unlike a value that passed through :mod:`json`, whose own
parser caps integer literals) may hold an arbitrarily large integer or an
oversized string. CPython caps ``int``-to-``str`` conversion at
``sys.get_int_max_str_digits()`` (4300 digits by default) and raises
``ValueError`` once that is exceeded, so a bare ``str(value)`` on such an int
would escape the core as a ``ValueError`` rather than the documented
:class:`.errors.ParseError`.

Every scalar the core turns into text or an integer therefore goes through one
of these helpers, so the bound lives in exactly one place:

* :func:`bounded_text` and :func:`opt_int` reject oversize input with a
  ``ParseError`` (used for structural fields that the core would otherwise echo
  or render), so oversize data is refused explicitly, never silently truncated
  and never crashed on in ``str()``.
* :func:`fold_text` folds an unrepresentable or over-length value to ``""`` so a
  caller simply matches nothing; it keeps the total folders
  (:func:`~.protseq.classify_protseq`, :func:`~.protseq.endpoint_family`,
  :func:`~.interfaces.normalize_flag`) total, as their callers and the fuzz
  suite require.
"""

from __future__ import annotations

import sys
from typing import Any, Mapping, Optional, Sequence, Tuple

from .errors import ParseError

__all__ = ["address_text", "as_bool", "as_present", "as_sequence", "bounded_text", "fold_text", "opt_int",
           "optional_address", "require_mapping"]

#: Default text bound for the total folders (matches ``Limits.max_name_len``).
DEFAULT_MAX_LEN = 4096

#: Values that carry no scalar text: a field holding one is treated as absent.
_EMPTY_TYPES = (list, dict, tuple, set, bytes, bytearray)


def _decimal_digit_upper_bound(value: int) -> int:
    """An upper bound on ``len(str(abs(value)))`` that never converts the int.

    Each decimal digit carries at least three bits (``2 ** 3 == 8 < 10``), so
    ``bit_length // 3 + 1`` can never understate the decimal-digit count. This
    lets a caller reject an oversized integer before any ``str()`` is attempted,
    which is the whole point: ``str()`` on an int past CPython's digit limit
    raises ``ValueError``.
    """
    return value.bit_length() // 3 + 1


def _str_digit_cap() -> int:
    """CPython's ``int`` -> ``str`` digit ceiling, or 0 when conversion is unlimited.

    ``str()`` on an integer with more than this many decimal digits raises
    ``ValueError``. The value defaults to 4300 and a caller may change it with
    ``sys.set_int_max_str_digits``; 0 disables the limit entirely.
    """
    getter = getattr(sys, "get_int_max_str_digits", None)
    if getter is None:  # Python without the digit limit (pre-3.11 point releases)
        return 0
    try:
        limit = int(getter())
    except (ValueError, TypeError):  # a backend that misbehaves: assume unlimited
        return 0
    return limit if limit > 0 else 0


def _int_within(value: int, max_len: int) -> bool:
    """Whether ``str(value)`` is safe and at most ``max_len`` characters long.

    ``max_len`` is only half the guarantee: even when a caller raises it above
    CPython's ``int`` -> ``str`` digit ceiling, a value whose decimal length
    could exceed that ceiling must still be refused, because ``str(value)`` would
    then raise ``ValueError`` rather than the ``ParseError`` this helper promises.
    """
    bound = _decimal_digit_upper_bound(value)
    if bound > max_len:
        return False
    cap = _str_digit_cap()
    return not (cap and bound > cap)


def bounded_text(value: Any, max_len: int, where: Optional[str] = None) -> str:
    """Coerce a JSON scalar to text, rejecting oversize input with ``ParseError``.

    ``None`` and container values fold to ``""`` (the field is treated as
    absent, matching how the core has always handled a missing field). An
    integer too large to render within ``max_len`` digits, or a string longer
    than ``max_len`` characters, raises :class:`.errors.ParseError` rather than
    being silently truncated or crashing inside ``str()``.
    """
    if value is None:
        return ""
    if isinstance(value, bool) or isinstance(value, _EMPTY_TYPES):
        return ""
    if isinstance(value, int) and not _int_within(value, max_len):
        raise ParseError(f"integer value has more than {max_len} digits", where=where)
    text = str(value)
    if len(text) > max_len:
        raise ParseError(f"value longer than {max_len} characters", where=where)
    return text


def fold_text(value: Any, max_len: int = DEFAULT_MAX_LEN) -> str:
    """Coerce a scalar to text for a total folder, never raising.

    A huge integer (one ``str()`` could not render) or an over-length value
    folds to ``""`` so the caller matches nothing. ``None`` and container values
    fold to ``""`` as well.
    """
    if value is None:
        return ""
    if isinstance(value, bool) or isinstance(value, _EMPTY_TYPES):
        return ""
    if isinstance(value, int) and not _int_within(value, max_len):
        return ""
    text = str(value)
    if len(text) > max_len:
        return ""
    return text


def opt_int(value: Any, max_len: int = DEFAULT_MAX_LEN, where: Optional[str] = None) -> Optional[int]:
    """Parse an optional integer (decimal or ``0x`` hex) with a magnitude bound.

    Returns ``None`` for a value that is not an integer or an integer string (so
    the caller can fall back to a default). An integer, or a parsed string,
    whose magnitude would need more than ``max_len`` decimal digits raises
    :class:`.errors.ParseError`: a hex string such as ``"0x" + "f" * 5000``
    decodes without CPython's base-10 digit guard, so the bound is applied here,
    before the value can reach a renderer that would crash on ``str()``.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if not _int_within(value, max_len):
            raise ParseError(f"integer value has more than {max_len} digits", where=where)
        return value
    if isinstance(value, str):
        text = value.strip()
        # Bound the raw literal before building an integer from it: a decimal or
        # hex string of more than ``max_len`` characters can only decode to a
        # value with more than ``max_len`` decimal digits (hex packs even more
        # magnitude per character), which the magnitude bound below rejects
        # anyway, so refuse it up front instead of constructing a huge integer to
        # discard. Without this a long ``0x...`` string, which ``int(text, 0)``
        # decodes with no base-10 digit guard, would be fully materialized first.
        if len(text) > max_len:
            raise ParseError(f"integer value has more than {max_len} digits", where=where)
        unsigned = text[1:] if text[:1] in "+-" else text
        try:
            parsed = int(text, 0) if unsigned.lower().startswith("0x") else int(text)
        except ValueError:
            return None
        if not _int_within(parsed, max_len):
            raise ParseError(f"integer value has more than {max_len} digits", where=where)
        return parsed
    return None


def require_mapping(value: Any, where: str) -> Mapping[str, Any]:
    """Return ``value`` as a mapping or raise :class:`.errors.ParseError`."""
    if not isinstance(value, Mapping):
        raise ParseError(f"{where} must be an object", where=where)
    return value


def as_sequence(value: Any, where: str) -> Sequence[Any]:
    """Return ``value`` as a list-like sequence (``None`` becomes empty), else raise.

    A string, bytes or mapping is rejected: the caller meant a JSON array, and
    silently iterating a string's characters would hide a shape error.
    """
    if value is None:
        return ()
    if isinstance(value, (str, bytes, bytearray)) or isinstance(value, Mapping):
        raise ParseError(f"{where} must be a list", where=where)
    if not isinstance(value, Sequence):
        raise ParseError(f"{where} must be a list", where=where)
    return value


def as_bool(value: Any) -> bool:
    """Fold a JSON scalar to a boolean the way a tolerant config reader would."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y", "on")
    if isinstance(value, (int, float)):
        return bool(value)
    return False


#: Strings that say "absent" for a presence field (``security_callback`` etc.).
_ABSENT_WORDS = ("", "0", "false", "no", "n", "off", "none", "null", "0x0")


def as_present(value: Any) -> bool:
    """Whether a presence field holds something: ``True``, a name, an address or SDDL text.

    ``None``, ``False``, ``0``, an empty container and the strings in
    ``_ABSENT_WORDS`` mean "absent"; any other scalar means "present". Never
    converts an integer to text, so a huge integer cannot raise.
    """
    if value is None or isinstance(value, bool):
        return bool(value)
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in _ABSENT_WORDS
    if isinstance(value, _EMPTY_TYPES):
        return bool(value)
    return False


def address_text(value: Any, max_len: int, where: Optional[str] = None) -> str:
    """An optional code address as display text: an integer becomes ``0x...`` hex.

    A string is kept as given (bounded like :func:`bounded_text`); an integer
    whose magnitude needs more than ``max_len`` digits raises
    :class:`.errors.ParseError`; anything else is treated as absent.
    """
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, int):
        if not _int_within(value, max_len):
            raise ParseError(f"integer value has more than {max_len} digits", where=where)
        return f"-0x{-value:x}" if value < 0 else f"0x{value:x}"
    return bounded_text(value, max_len, where)


def optional_address(value: Any, max_len: int) -> "Tuple[str, bool]":
    """:func:`address_text` for an optional display field: ``(text, ok)``, never raising.

    An address too long to render (an integer past ``max_len`` digits, or text
    past ``max_len`` characters) folds to ``""`` with ``ok`` false, so the
    caller can record one warning instead of failing the whole module over a
    display-only field.
    """
    try:
        return address_text(value, max_len), True
    except ParseError:
        return "", False
