"""Interpret the registered-interface inventory and its ``RPC_IF_*`` flags.

A Windows RPC server registers each interface with ``RpcServerRegisterIf2`` /
``RpcServerRegisterIfEx`` and an ``RPC_IF_*`` flag word (``rpcdce.h``). Two of
those flags decide transport exposure:

* ``RPC_IF_ALLOW_LOCAL_ONLY`` (0x20) tells the runtime to reject calls that did
  not arrive over a local transport, so the interface stays local even when the
  process also binds a network protocol sequence.
* ``RPC_IF_ALLOW_SECURE_ONLY`` (0x08) tells the runtime to reject unauthenticated
  calls, which blocks the anonymous (null-session) reach of a named pipe.

The caller supplies the interface UUID, an optional name, and the flags, either
as a list of flag names (``"RPC_IF_ALLOW_LOCAL_ONLY"`` or ``"ALLOW_LOCAL_ONLY"``)
or as an integer bit word. This module folds those to canonical tokens and the
two booleans the matrix needs. It derives nothing from bytes.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, List, Mapping, Tuple

from .coerce import as_bool, as_sequence, bounded_text, fold_text, opt_int, require_mapping
from .errors import LimitError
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


def normalize_flag(raw: object) -> str:
    """Fold an ``RPC_IF_*`` flag name to a canonical lowercase token.

    ``RPC_IF_ALLOW_LOCAL_ONLY`` and ``ALLOW_LOCAL_ONLY`` both fold to
    ``allow_local_only``. Total: an oversized or non-string value folds to ``""``.
    """
    text = fold_text(raw).strip().lower()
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


def _parse_flags(raw_flags: Any, max_flags: int, max_name_len: int, where: str) -> Tuple[str, ...]:
    if isinstance(raw_flags, bool):
        return ()
    if isinstance(raw_flags, int):
        return flags_from_bitmask(raw_flags)
    if isinstance(raw_flags, str):
        parsed = opt_int(raw_flags, max_name_len, where)
        if parsed is not None:
            return flags_from_bitmask(parsed)
        token = normalize_flag(raw_flags)
        return (token,) if token else ()
    items = as_sequence(raw_flags, where)
    if len(items) > max_flags:
        raise LimitError(f"more than {max_flags} interface flags", where=where)
    tokens: List[str] = []
    for item in items:
        token = normalize_flag(item)
        if token and token not in tokens:
            tokens.append(token)
    return tuple(tokens)


def parse_interface(entry: Mapping[str, Any], index: int, max_name_len: int, max_flags: int) -> Interface:
    """Interpret one supplied interface inventory entry.

    ``entry`` carries ``uuid``, an optional ``name``, and ``flags`` (a list of
    flag names, or an integer bit word). The two flags the matrix needs,
    ``allow_local_only`` and ``allow_secure_only``, may also be given directly as
    booleans and override whatever the flag list says.
    """
    where = f"interfaces[{index}]"
    uuid = bounded_text(entry.get("uuid") or entry.get("uuid_str") or entry.get("iid"), max_name_len, where)
    name = bounded_text(entry.get("name") or entry.get("interface"), max_name_len, where)
    flags = _parse_flags(entry.get("flags"), max_flags, max_name_len, where)

    allow_local_only = "allow_local_only" in flags
    secure_only = "allow_secure_only" in flags
    if "allow_local_only" in entry:
        allow_local_only = as_bool(entry.get("allow_local_only"))
    if "secure_only" in entry:
        secure_only = as_bool(entry.get("secure_only"))

    return Interface(
        index=index,
        uuid=uuid,
        name=name,
        flags=flags,
        allow_local_only=allow_local_only,
        secure_only=secure_only,
    )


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
    for index, entry in enumerate(processed):
        item = require_mapping(entry, f"interfaces[{index}]")
        interfaces.append(parse_interface(item, index, limits.max_name_len, limits.max_flags_per_interface))
    return tuple(interfaces), tuple(warnings), truncated, seen
