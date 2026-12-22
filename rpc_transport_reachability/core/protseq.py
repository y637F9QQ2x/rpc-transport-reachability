"""Interpret the ``RpcServerUseProtseq*`` call sites the caller recovered from code.

A Windows RPC server selects its transports by calling one of the
``RpcServerUseProtseq`` family (``rpcdce.h``):

* ``RpcServerUseProtseq[A|W]`` binds a protocol sequence on a *dynamic* endpoint
  (the endpoint mapper assigns it); no endpoint string is passed.
* ``RpcServerUseProtseqEp[A|W|Ex]`` binds a protocol sequence on a *named*
  endpoint supplied as an argument.
* ``RpcServerUseProtseqIf[Ex]`` binds a protocol sequence for a specific
  interface rather than process-wide.
* ``RpcServerUseAllProtseqs[Ex]`` and ``RpcServerUseAllProtseqsIf[Ex]`` bind
  *every* protocol sequence the host supports, on dynamic endpoints.

The research workflow supplies, per call site, the API name and the backward
sliced protocol-sequence and endpoint string arguments. This module folds the
protseq string to a :class:`~.model.ProtseqFamily`, classifies the API variant
(dynamic vs named endpoint, interface-scoped, bind-all), decides whether the
family is reachable off the host, and interprets the endpoint string (a named
pipe known to be anonymously reachable, a raw-TCP port, an ALPC port name). It
derives none of this from bytes: it reads the facts the caller supplies.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Any, List, Mapping, Tuple

from .coerce import as_bool, as_sequence, bounded_text, fold_text, require_mapping
from .model import Limits, Protseq, ProtseqFamily, Reachability

__all__ = [
    "DEFAULT_NULL_SESSION_PIPES",
    "LOCAL_FAMILIES",
    "NETWORK_FAMILIES",
    "classify_protseq",
    "normalize_pipe_name",
    "parse_protseq_call",
    "parse_protseqs",
    "reachability_for",
]

#: Raw protocol-sequence strings (``rpcdce.h``) to their family.
_PROTSEQ_FAMILIES: Mapping[str, ProtseqFamily] = MappingProxyType({
    "ncalrpc": ProtseqFamily.NCALRPC,
    "ncacn_np": ProtseqFamily.NCACN_NP,
    "ncacn_ip_tcp": ProtseqFamily.NCACN_IP_TCP,
    "ncadg_ip_udp": ProtseqFamily.NCADG_IP_UDP,
    "ncacn_http": ProtseqFamily.NCACN_HTTP,
    "ncacn_nb_tcp": ProtseqFamily.NCACN_NB,
    "ncacn_nb_nb": ProtseqFamily.NCACN_NB,
    "ncacn_nb_ipx": ProtseqFamily.NCACN_NB,
    "ncadg_ipx": ProtseqFamily.NCADG_IPX,
    "ncacn_spx": ProtseqFamily.NCACN_SPX,
    "ncadg_mq": ProtseqFamily.OTHER,
    "ncacn_at_dsp": ProtseqFamily.NCACN_AT,
    "ncacn_vns_spp": ProtseqFamily.NCACN_VNS,
})

#: Families reachable only from the same host.
LOCAL_FAMILIES: Tuple[ProtseqFamily, ...] = (ProtseqFamily.NCALRPC,)

#: Families a remote caller can reach.
NETWORK_FAMILIES: Tuple[ProtseqFamily, ...] = (
    ProtseqFamily.NCACN_NP,
    ProtseqFamily.NCACN_IP_TCP,
    ProtseqFamily.NCADG_IP_UDP,
    ProtseqFamily.NCACN_HTTP,
    ProtseqFamily.NCACN_NB,
    ProtseqFamily.NCADG_IPX,
    ProtseqFamily.NCACN_SPX,
    ProtseqFamily.NCACN_AT,
    ProtseqFamily.NCACN_VNS,
    ProtseqFamily.ALL,
)

#: Named pipes historically reachable over an anonymous (null) SMB session, from
#: the Windows ``NullSessionPipes`` defaults and the public "Null Sessions"
#: documentation. A caller's explicit ``null_session`` field overrides this.
DEFAULT_NULL_SESSION_PIPES = frozenset({
    "netlogon", "lsarpc", "samr", "browser", "srvsvc", "wkssvc", "spoolss",
    "epmapper", "netdfs", "atsvc", "eventlog", "ntsvcs", "scerpc", "winreg",
    "llsrpc", "comnap", "comnode",
})

_WORD = re.compile(r"[^a-z0-9_]+")
#: An x86 stdcall ``@<bytes>`` suffix, and leading underscores with an optional
#: import-thunk ``__imp_`` prefix, on a decorated import name.
_STDCALL_SUFFIX = re.compile(r"@\d+$")
_IMPORT_PREFIX = re.compile(r"^_*(?:imp_+)?", re.IGNORECASE)


def classify_protseq(raw: object) -> ProtseqFamily:
    """Fold a protocol-sequence string to its :class:`~.model.ProtseqFamily`.

    Total: an oversized or non-string value folds to
    :attr:`~.model.ProtseqFamily.OTHER`, so this never raises on hostile input.
    """
    text = fold_text(raw).strip().lower()
    if not text:
        return ProtseqFamily.OTHER
    text = _WORD.sub("_", text).strip("_")
    found = _PROTSEQ_FAMILIES.get(text)
    if found is not None:
        return found
    # Tolerate a trailing variant on an otherwise known base (e.g. ncacn_nb_*).
    for known, family in _PROTSEQ_FAMILIES.items():
        if text.startswith(known):
            return family
    return ProtseqFamily.OTHER


def reachability_for(family: ProtseqFamily) -> Reachability:
    """Whether a family is reachable off the host."""
    if family in LOCAL_FAMILIES:
        return Reachability.LOCAL
    if family in NETWORK_FAMILIES:
        return Reachability.NETWORK
    return Reachability.UNKNOWN


def normalize_pipe_name(endpoint: object) -> str:
    """Reduce a named-pipe endpoint to its lowercase base name.

    ``\\pipe\\lsarpc``, ``\\PIPE\\lsarpc`` and ``lsarpc`` all fold to ``lsarpc``.
    Total: an oversized or non-string value folds to ``""``.
    """
    text = fold_text(endpoint).strip().lower().replace("/", "\\")
    text = text.lstrip("\\")
    if text.startswith("pipe\\"):
        text = text[len("pipe\\"):]
    text = text.strip("\\")
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    return text


def _is_null_session_pipe(endpoint: str) -> bool:
    return normalize_pipe_name(endpoint) in DEFAULT_NULL_SESSION_PIPES


def _classify_api(api: str) -> "Tuple[bool, bool, bool]":
    """Return ``(binds_all, named_endpoint, interface_scoped)`` for an API name."""
    name = _IMPORT_PREFIX.sub("", _STDCALL_SUFFIX.sub("", api.strip()))
    token = re.sub(r"[^a-z0-9]+", "", name.lower())
    if token.startswith("rpcserver"):
        token = token[len("rpcserver"):]
    # Drop a trailing charset/variant suffix so Ep/Ex/If detection is stable.
    base = token
    for suffix in ("exa", "exw", "ex", "a", "w"):
        if base.endswith(suffix) and base not in ("useallprotseqs",):
            base = base[: -len(suffix)]
            break
    binds_all = "useallprotseqs" in token
    interface_scoped = base.endswith("if")
    named_endpoint = "useprotseqep" in token
    return binds_all, named_endpoint, interface_scoped


def parse_protseq_call(entry: Mapping[str, Any], index: int, max_name_len: int) -> Protseq:
    """Interpret one supplied ``RpcServerUseProtseq*`` call site.

    ``entry`` carries ``api`` (the function name), ``protseq`` and ``endpoint``
    (the backward-sliced string arguments), and optional ``null_session`` /
    ``interface_scoped`` overrides. Malformed scalars are rejected by the
    bounded coercion helpers; this function does not raise for a missing field.
    """
    where = f"use_protseq_calls[{index}]"
    api = bounded_text(entry.get("api") or entry.get("name"), max_name_len, where)
    binds_all, named_endpoint, scoped_api = _classify_api(api)

    if binds_all:
        family = ProtseqFamily.ALL
        raw = ""
    else:
        raw = bounded_text(entry.get("protseq") or entry.get("protocol_sequence"), max_name_len, where)
        family = classify_protseq(raw)

    endpoint = bounded_text(entry.get("endpoint") or entry.get("ep"), max_name_len, where)
    has_endpoint = named_endpoint or bool(endpoint)

    reach = reachability_for(family)
    if "reachability" in entry:
        declared = fold_text(entry.get("reachability")).strip().lower()
        for member in Reachability:
            if declared == member.value:
                reach = member
                break

    if "null_session" in entry:
        null_session = as_bool(entry.get("null_session"))
    else:
        null_session = family is ProtseqFamily.NCACN_NP and _is_null_session_pipe(endpoint)

    interface_scoped = scoped_api or as_bool(entry.get("interface_scoped"))

    return Protseq(
        index=index,
        api=api,
        family=family,
        raw=raw,
        endpoint=endpoint,
        has_endpoint=has_endpoint,
        reachability=reach,
        null_session=null_session,
        binds_all=binds_all,
        interface_scoped=interface_scoped,
    )


def parse_protseqs(raw_calls: Any, limits: Limits) -> "Tuple[Tuple[Protseq, ...], Tuple[str, ...], bool, int]":
    """Parse the list of call sites into protseqs, capped at ``limits.max_protseqs``.

    Returns ``(protseqs, warnings, truncated, seen)``. A list longer than the cap
    is truncated and recorded (``truncated`` and an "at least" warning), never
    dropped silently, so a report is still produced on oversized input.
    """
    calls = as_sequence(raw_calls, "use_protseq_calls")
    seen = len(calls)
    warnings: List[str] = []
    truncated = False
    processed = calls
    if seen > limits.max_protseqs:
        truncated = True
        processed = calls[: limits.max_protseqs]
        warnings.append(
            f"input lists at least {seen} UseProtseq* call sites; only the first "
            f"{limits.max_protseqs} were analyzed"
        )
    protseqs: List[Protseq] = []
    for index, entry in enumerate(processed):
        item = require_mapping(entry, f"use_protseq_calls[{index}]")
        protseqs.append(parse_protseq_call(item, index, limits.max_name_len))
    return tuple(protseqs), tuple(warnings), truncated, seen
