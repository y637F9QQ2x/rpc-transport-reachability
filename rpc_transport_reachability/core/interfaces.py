"""Interpret the registered-interface inventory and its ``RPC_IF_*`` flags.

A Windows RPC server registers each interface with ``RpcServerRegisterIf2`` /
``RpcServerRegisterIfEx`` and an ``RPC_IF_*`` flag word (``rpcdce.h``). Two of
those flags decide transport exposure:

* ``RPC_IF_ALLOW_LOCAL_ONLY`` (0x20) tells the runtime to reject calls that did
  not arrive over a local transport, so the interface stays local even when the
  process also binds a network protocol sequence.
* ``RPC_IF_ALLOW_SECURE_ONLY`` (0x08) limits connections to clients that use an
  authentication level higher than ``RPC_C_AUTHN_LEVEL_NONE``. Microsoft Learn
  ("Interface Registration Flags") states that specifying it still "allows
  clients to come through on the NULL session": an anonymous NTLM bind satisfies
  it, so it does NOT by itself block the anonymous reach of a named pipe.

The caller supplies the interface UUID, an optional name, and the flags, either
as a list of flag names (``"RPC_IF_ALLOW_LOCAL_ONLY"`` or ``"ALLOW_LOCAL_ONLY"``)
or as an integer bit word. These are the ``RPC_IF_*`` *registration* flags
passed to ``RpcServerRegisterIf*``, not the ``RPC_SERVER_INTERFACE.Flags`` field
of the interface structure (for example ``0x04000000``, where bit ``0x1`` is
``RPC_INTERFACE_HAS_PIPES``), which uses different bit meanings.

Optional per-interface facts, recorded by presence and never judged: a
``security_callback`` (``RpcServerRegisterIfEx/2/3``), a ``security_descriptor``
(``RpcServerRegisterIf3``), an ``address``, and the IDL ``endpoints`` table
(``[{"protseq": ..., "endpoint": ...}]``, the ``RPC_SERVER_INTERFACE``
``RpcProtseqEndpoint`` array an ``RpcServerUse*If`` call binds). This module
folds those to canonical tokens and the values the matrix needs. It derives
nothing from bytes.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, List, Mapping, NamedTuple, Tuple

from .coerce import (
    DEFAULT_MAX_LEN,
    as_bool,
    as_present,
    as_sequence,
    bounded_text,
    fold_text,
    opt_int,
    optional_address,
    require_mapping,
)
from .errors import LimitError, ParseError
from .model import Interface, Limits

__all__ = [
    "FLAG_BITS",
    "flags_from_bitmask",
    "normalize_flag",
    "parse_interface",
    "parse_interfaces",
]

#: Canonical ``RPC_IF_*`` flag token to its bit value (``rpcdce.h``).
FLAG_BITS: Mapping[str, int] = MappingProxyType({
    "autolisten": 0x0001,
    "ole": 0x0002,
    "allow_unknown_authority": 0x0004,
    "allow_secure_only": 0x0008,
    "allow_callbacks_with_no_auth": 0x0010,
    "allow_local_only": 0x0020,
    "sec_no_cache": 0x0040,
    "sec_cache_per_proc": 0x0080,
    "async_callback": 0x0100,
})

_NON_WORD = re.compile(r"[^a-z0-9]+")
#: Separators between flag names in one OR-expression string, as a decompiler
#: renders the RegisterIf flag argument (``RPC_IF_A | RPC_IF_B``).
_FLAG_SEPARATORS = re.compile(r"[|+,]")
#: How many characters of an unrecognized flag token a warning echoes.
_WARN_TOKEN_CHARS = 64


def normalize_flag(raw: object, max_len: int = DEFAULT_MAX_LEN) -> str:
    """Fold an ``RPC_IF_*`` flag name to a canonical lowercase token.

    ``RPC_IF_ALLOW_LOCAL_ONLY`` and ``ALLOW_LOCAL_ONLY`` both fold to
    ``allow_local_only``. Total: an oversized (over ``max_len``) or non-string
    value folds to ``""``.
    """
    text = fold_text(raw, max_len).strip().lower()
    text = _NON_WORD.sub("_", text).strip("_")
    if text.startswith("rpc_if_"):
        text = text[len("rpc_if_"):]
    elif text.startswith("rpcif_"):
        text = text[len("rpcif_"):]
    elif text.startswith("if_"):
        text = text[len("if_"):]
    return text


def flags_from_bitmask(value: int) -> Tuple[str, ...]:
    """The canonical flag tokens set in an ``RPC_IF_*`` bit word, in bit order."""
    return tuple(token for token, bit in sorted(FLAG_BITS.items(), key=lambda kv: kv[1]) if value & bit)


def _string_flag_tokens(text: str, max_name_len: int, where: str) -> List[str]:
    """Tokens of one flag string: a number, a flag name, or an OR-expression of them."""
    parsed = opt_int(text, max_name_len, where)
    if parsed is not None:
        return list(flags_from_bitmask(parsed))
    tokens: List[str] = []
    for piece in _FLAG_SEPARATORS.split(text):
        number = opt_int(piece, max_name_len, where)
        if number is not None:
            tokens.extend(flags_from_bitmask(number))
            continue
        token = normalize_flag(piece, max_name_len)
        if token:
            tokens.append(token)
    return tokens


def _parse_flags(raw_flags: Any, max_flags: int, max_name_len: int,
                 where: str) -> "Tuple[Tuple[str, ...], Tuple[str, ...]]":
    """Return ``(tokens, unrecognized)`` for one interface's ``flags`` value.

    ``unrecognized`` lists the tokens (and folded-away values) that are not a
    known ``RPC_IF_*`` flag, so the caller can warn instead of losing them.
    """
    if isinstance(raw_flags, bool):
        return (), ()
    if isinstance(raw_flags, int):
        return flags_from_bitmask(raw_flags), ()
    unusable: List[str] = []
    if isinstance(raw_flags, str):
        found = _string_flag_tokens(raw_flags, max_name_len, where)
    else:
        items = as_sequence(raw_flags, where)
        if len(items) > max_flags:
            raise LimitError(f"more than {max_flags} interface flags", where=where)
        found = []
        for item in items:
            if isinstance(item, bool):
                continue
            if isinstance(item, int):
                # A bit word inside the list (flags: [0x20]). An integer too large
                # to render folds to nothing, so record it rather than drop it.
                try:
                    number = opt_int(item, max_name_len, where)
                except ParseError:
                    unusable.append("(oversized integer)")
                    continue
                found.extend(flags_from_bitmask(number if number is not None else 0))
            elif isinstance(item, str):
                found.extend(_string_flag_tokens(bounded_text(item, max_name_len, where), max_name_len, where))
            else:
                token = normalize_flag(item, max_name_len)
                if token:
                    found.append(token)
    tokens: List[str] = []
    distinct = set()
    for token in found:
        if token not in distinct:
            distinct.add(token)
            tokens.append(token)
            if len(tokens) > max_flags:
                raise LimitError(f"more than {max_flags} interface flags", where=where)
    unrecognized = [token for token in tokens if token not in FLAG_BITS] + unusable
    return tuple(tokens), tuple(unrecognized)


def parse_interface(entry: Mapping[str, Any], index: int, max_name_len: int, max_flags: int,
                    max_endpoints: int = 256) -> Interface:
    """Interpret one supplied interface inventory entry.

    ``entry`` carries ``uuid``, an optional ``name``, and ``flags`` (a list of
    flag names, or an integer bit word). The two flags the matrix needs,
    ``allow_local_only`` and ``allow_secure_only``, may also be given directly as
    booleans and override whatever the flag list says. ``security_callback``,
    ``security_descriptor``, ``address`` and ``endpoints`` are optional: a
    malformed or oversized ``address`` or ``endpoints`` value is treated as
    absent, and an ``endpoints`` table longer than ``max_endpoints`` keeps its
    first ``max_endpoints`` entries (:func:`parse_interfaces` warns about both).
    """
    return _parse_interface_entry(entry, index, max_name_len, max_flags, max_endpoints).iface


def _parse_endpoints(raw: Any, max_endpoints: int, max_name_len: int,
                     where: str) -> "Tuple[Tuple[Tuple[str, str], ...], int, bool]":
    """The IDL endpoint table as ``((protseq, endpoint), ...), seen, ok``.

    Each item is an object (``protseq``/``protocol_sequence`` and
    ``endpoint``/``ep``) or a ``"protseq:endpoint"`` string (the IDL
    ``ncacn_np:[\\pipe\\x]`` spelling, brackets optional). The table is an
    optional display and expansion fact, so it never fails the module: a value
    that is not a list, holds a malformed item or an oversized string folds to
    an empty table with ``ok`` false, and only the first ``max_endpoints`` items
    of a longer list are kept (``seen`` is the full item count).
    """
    try:
        items = as_sequence(raw, f"{where}.endpoints")
        pairs: List[Tuple[str, str]] = []
        for position, item in enumerate(items[:max_endpoints]):
            spot = f"{where}.endpoints[{position}]"
            if isinstance(item, str):
                text = bounded_text(item, max_name_len, spot)
                protseq, _sep, endpoint = text.partition(":")
                endpoint = endpoint.strip()
                if endpoint.startswith("[") and endpoint.endswith("]"):
                    endpoint = endpoint[1:-1]
                pairs.append((protseq.strip(), endpoint.strip()))
                continue
            mapping = require_mapping(item, spot)
            protseq = bounded_text(mapping.get("protseq") or mapping.get("protocol_sequence"), max_name_len, spot)
            endpoint = bounded_text(mapping.get("endpoint") or mapping.get("ep"), max_name_len, spot)
            pairs.append((protseq, endpoint))
    except ParseError:
        return (), 0, False
    return tuple(pairs), len(items), True


class _Entry(NamedTuple):
    """One parsed interface entry plus the facts :func:`parse_interfaces` warns about."""

    iface: Interface
    unrecognized: Tuple[str, ...]
    endpoints_seen: int
    endpoints_ok: bool
    address_ok: bool


def _parse_interface_entry(entry: Mapping[str, Any], index: int, max_name_len: int,
                           max_flags: int, max_endpoints: int = 256) -> _Entry:
    """:func:`parse_interface` plus the entry's unrecognized flag tokens and optional-field problems."""
    where = f"interfaces[{index}]"
    uuid = bounded_text(entry.get("uuid") or entry.get("uuid_str") or entry.get("iid"), max_name_len, where)
    name = bounded_text(entry.get("name") or entry.get("interface"), max_name_len, where)
    flags, unrecognized = _parse_flags(entry.get("flags"), max_flags, max_name_len, where)

    allow_local_only = "allow_local_only" in flags
    secure_only = "allow_secure_only" in flags
    if "allow_local_only" in entry:
        allow_local_only = as_bool(entry.get("allow_local_only"))
    if "secure_only" in entry:
        secure_only = as_bool(entry.get("secure_only"))

    address, address_ok = optional_address(entry.get("address"), max_name_len)
    endpoints, endpoints_seen, endpoints_ok = _parse_endpoints(entry.get("endpoints"), max_endpoints,
                                                               max_name_len, where)
    iface = Interface(
        index=index,
        uuid=uuid,
        name=name,
        flags=flags,
        allow_local_only=allow_local_only,
        secure_only=secure_only,
        security_callback=as_present(entry.get("security_callback")),
        security_descriptor=as_present(entry.get("security_descriptor")),
        address=address,
        endpoints=endpoints,
    )
    return _Entry(iface, unrecognized, endpoints_seen, endpoints_ok, address_ok)


def parse_interfaces(raw_interfaces: Any, limits: Limits) -> "Tuple[Tuple[Interface, ...], Tuple[str, ...], bool, int]":
    """Parse the inventory into interfaces, capped at ``limits.max_interfaces``.

    Returns ``(interfaces, warnings, truncated, seen)``. A list longer than the
    cap is truncated and recorded (``truncated`` plus an "at least" warning),
    never dropped silently.
    """
    items = as_sequence(raw_interfaces, "interfaces")
    seen = len(items)
    warnings: List[str] = []
    truncated = False
    processed = items
    if seen > limits.max_interfaces:
        truncated = True
        processed = items[: limits.max_interfaces]
        warnings.append(
            f"input lists at least {seen} interfaces; only the first "
            f"{limits.max_interfaces} were analyzed"
        )
    interfaces: List[Interface] = []
    unrecognized_count = 0
    first_unrecognized = ""
    long_tables: List[int] = []
    bad_tables: List[int] = []
    bad_addresses: List[int] = []
    null_flags: List[int] = []
    for index, entry in enumerate(processed):
        item = require_mapping(entry, f"interfaces[{index}]")
        parsed = _parse_interface_entry(item, index, limits.max_name_len, limits.max_flags_per_interface,
                                        limits.max_endpoints_per_interface)
        interfaces.append(parsed.iface)
        # An explicit ``flags: null`` is an exporter saying "not recovered", not
        # "no flags". It is still read as no flags (exposure stays as computed),
        # but the assumption is reported instead of applied silently, unless
        # both deciding flags were supplied as explicit booleans.
        if ("flags" in item and item.get("flags") is None
                and not ("allow_local_only" in item and "secure_only" in item)):
            null_flags.append(index)
        unrecognized = parsed.unrecognized
        if unrecognized and not unrecognized_count:
            first_unrecognized = f"interfaces[{index}] '{unrecognized[0][:_WARN_TOKEN_CHARS]}'"
        unrecognized_count += len(unrecognized)
        if parsed.endpoints_seen > limits.max_endpoints_per_interface:
            long_tables.append(index)
        if not parsed.endpoints_ok:
            bad_tables.append(index)
        if not parsed.address_ok:
            bad_addresses.append(index)
    if unrecognized_count:
        # One bounded warning for the whole inventory, never one per token, so a
        # hostile inventory cannot inflate the report through its warnings.
        warnings.append(
            f"at least {unrecognized_count} unrecognized RPC_IF flag value(s) were kept as given but do "
            f"not affect exposure (first: {first_unrecognized})"
        )
    if null_flags:
        warnings.append(
            f"at least {len(null_flags)} interface(s) have flags null (not recovered); read as no RPC_IF "
            f"flags, so RPC_IF_ALLOW_LOCAL_ONLY and RPC_IF_ALLOW_SECURE_ONLY are assumed unset "
            f"(first: interfaces[{null_flags[0]}])"
        )
    if long_tables:
        truncated = True
        warnings.append(
            f"at least {len(long_tables)} interface(s) declare more than {limits.max_endpoints_per_interface} "
            f"IDL endpoints; only the first {limits.max_endpoints_per_interface} of each were used "
            f"(first: interfaces[{long_tables[0]}])"
        )
    if bad_tables:
        warnings.append(
            f"at least {len(bad_tables)} interface endpoints value(s) were not a list of protseq/endpoint "
            f"entries within the length limit; ignored (first: interfaces[{bad_tables[0]}])"
        )
    if bad_addresses:
        warnings.append(
            f"at least {len(bad_addresses)} interface address value(s) were too long to render; ignored "
            f"(first: interfaces[{bad_addresses[0]}])"
        )
    return tuple(interfaces), tuple(warnings), truncated, seen
