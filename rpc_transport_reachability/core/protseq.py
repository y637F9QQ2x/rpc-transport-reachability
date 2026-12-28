"""Interpret the ``RpcServerUseProtseq*`` call sites the caller recovered from code.

A Windows RPC server selects its transports by calling one of the
``RpcServerUseProtseq`` family (``rpcdce.h``):

* ``RpcServerUseProtseq[A|W]`` binds a protocol sequence on a *dynamic* endpoint
  (the endpoint mapper assigns it); no endpoint string is passed.
* ``RpcServerUseProtseqEp[A|W|Ex]`` binds a protocol sequence on a *named*
  endpoint supplied as an argument.
* ``RpcServerUseProtseqIf[Ex]`` binds a protocol sequence on the endpoint the
  interface specification (the IDL ``[endpoint(...)]`` table) declares for it.
* ``RpcServerUseAllProtseqs[Ex]`` binds *every* protocol sequence the host
  supports, on dynamic endpoints.
* ``RpcServerUseAllProtseqsIf[Ex]`` binds every protocol sequence and endpoint
  declared in the interface specification. When the caller supplies that table
  (an interface's ``endpoints`` and the call's ``interface`` reference) the call
  is expanded into one row per declared entry; otherwise it is modeled
  conservatively as a bind-all and its cells say so.

Any exporter supplies, per call site, the API name and the recovered
protocol-sequence and endpoint string arguments. This module folds the protseq
string to a :class:`~.model.ProtseqFamily`, classifies the API variant (dynamic
vs named endpoint, interface-scoped, bind-all), decides whether the family is
reachable off the host, and interprets the endpoint string (a named pipe
treated as anonymously reachable under the selected null-session profile, a
raw-TCP port, an ALPC port name). It derives none of this from bytes: it reads
the facts the caller supplies.
"""

from __future__ import annotations

import re
from dataclasses import replace
from types import MappingProxyType
from typing import Any, List, Mapping, Tuple

from .coerce import as_bool, as_present, as_sequence, bounded_text, fold_text, optional_address, require_mapping
from .model import Interface, Limits, Protseq, ProtseqFamily, Reachability

__all__ = [
    "DEFAULT_NULL_SESSION_PIPES",
    "DEFAULT_NULL_SESSION_PROFILE",
    "LOCAL_FAMILIES",
    "NETWORK_FAMILIES",
    "NULL_SESSION_PROFILES",
    "classify_protseq",
    "normalize_null_session_profile",
    "normalize_pipe_name",
    "normalize_uuid_key",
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

#: Named pipes historically reachable over an anonymous (null) SMB session,
#: drawn from NT-era null-session guidance. This is not a copy of any one Windows
#: release's default ``NullSessionPipes`` value (it omits, for example, trkwks).
#: A caller's explicit ``null_session`` field overrides this.
DEFAULT_NULL_SESSION_PIPES = frozenset({
    "netlogon", "lsarpc", "samr", "browser", "srvsvc", "wkssvc", "spoolss",
    "epmapper", "netdfs", "atsvc", "eventlog", "ntsvcs", "scerpc", "winreg",
    "llsrpc", "comnap", "comnode",
})

#: Selectable null-session assumptions for pipes without an explicit
#: ``null_session`` field. ``legacy`` (the default, unchanged behavior) is the
#: NT-era list above; ``domain-controller`` keeps only the pipes a domain
#: controller still exposes anonymously for compatibility; ``none`` matches a
#: stock Windows 10/11 or member server, whose ``NullSessionPipes`` is empty and
#: ``RestrictNullSessAccess`` is 1.
NULL_SESSION_PROFILES: Mapping[str, frozenset] = MappingProxyType({
    "legacy": DEFAULT_NULL_SESSION_PIPES,
    "domain-controller": frozenset({"netlogon", "lsarpc", "samr"}),
    "none": frozenset(),
})
DEFAULT_NULL_SESSION_PROFILE = "legacy"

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


def normalize_uuid_key(raw: object) -> str:
    """Fold an interface UUID or name to the key interface tables are matched by.

    Surrounding whitespace and braces are dropped and the text is lowercased, so
    ``{12345678-...}``, ``12345678-...`` and ``12345678-...`` in upper case all
    name the same interface. Total: an oversized or non-string value folds to
    ``""``.
    """
    return fold_text(raw).strip().strip("{}").strip().lower()


def normalize_null_session_profile(raw: object) -> str:
    """Fold a profile name to a key of :data:`NULL_SESSION_PROFILES` (``""`` when unknown).

    ``"Domain Controller"``, ``"domain_controller"`` and ``"dc"`` all fold to
    ``"domain-controller"``. Total: never raises.
    """
    text = _WORD.sub("-", fold_text(raw).strip().lower().replace(" ", "-")).strip("-").replace("_", "-")
    if text in ("dc", "domaincontroller"):
        text = "domain-controller"
    return text if text in NULL_SESSION_PROFILES else ""


def _is_null_session_pipe(endpoint: str, profile: str = DEFAULT_NULL_SESSION_PROFILE) -> bool:
    return normalize_pipe_name(endpoint) in NULL_SESSION_PROFILES.get(profile, DEFAULT_NULL_SESSION_PIPES)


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


def _declared_reachability(entry: Mapping[str, Any], default: Reachability) -> "Tuple[Reachability, bool]":
    """Apply the optional ``reachability`` override; returns ``(reach, ignored)``."""
    if "reachability" not in entry:
        return default, False
    declared = fold_text(entry.get("reachability")).strip().lower()
    for member in Reachability:
        if declared == member.value:
            return member, False
    return default, True


def _null_session(entry: Mapping[str, Any], family: ProtseqFamily, endpoint: str,
                  profile: str) -> "Tuple[bool, str]":
    """``(null_session, basis)`` for one row: the declared value wins over the profile."""
    if "null_session" in entry:
        value = as_bool(entry.get("null_session"))
        return value, ("declared" if value else "")
    value = family is ProtseqFamily.NCACN_NP and _is_null_session_pipe(endpoint, profile)
    return value, (profile if value else "")


def parse_protseq_call(entry: Mapping[str, Any], index: int, max_name_len: int,
                       null_session_profile: str = DEFAULT_NULL_SESSION_PROFILE) -> Protseq:
    """Interpret one supplied ``RpcServerUseProtseq*`` call site.

    ``entry`` carries ``api`` (the function name), ``protseq`` and ``endpoint``
    (the recovered string arguments), and optional ``null_session`` /
    ``interface_scoped`` / ``reachability`` overrides, an ``address`` and an
    endpoint ``security_descriptor`` (presence only). Malformed scalars are
    rejected by the bounded coercion helpers; this function does not raise for a
    missing field.
    """
    return _parse_call(entry, index, max_name_len, null_session_profile)[0]


def _parse_call(entry: Mapping[str, Any], index: int, max_name_len: int,
                profile: str) -> "Tuple[Protseq, bool, bool]":
    """:func:`parse_protseq_call` plus whether an invalid ``reachability`` override was ignored.

    The third value is false when the optional ``address`` was too long to
    render and was therefore treated as absent.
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

    reach, ignored = _declared_reachability(entry, reachability_for(family))
    null_session, basis = _null_session(entry, family, endpoint, profile)
    interface_scoped = scoped_api or as_bool(entry.get("interface_scoped"))
    address, address_ok = optional_address(entry.get("address"), max_name_len)

    protseq = Protseq(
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
        address=address,
        security_descriptor=as_present(entry.get("security_descriptor")),
        null_session_basis=basis,
    )
    return protseq, ignored, address_ok


def _table_for(entry: Mapping[str, Any], tables: "Mapping[str, Interface]", max_name_len: int,
               where: str) -> "Tuple[Tuple[Tuple[str, str], ...], str]":
    """The IDL endpoint table of the interface a call names, and why it is empty.

    Returns ``(table, status)``: ``status`` is ``""`` when a table was found,
    ``"not_supplied"`` when the input supplies no table at all, and
    ``"unresolved"`` when tables exist but the call's interface reference is
    missing or names none of them.
    """
    if not tables:
        return (), "not_supplied"
    ref = normalize_uuid_key(bounded_text(entry.get("interface") or entry.get("interface_uuid")
                                          or entry.get("uuid"), max_name_len, where))
    iface = tables.get(ref) if ref else None
    if iface is None:
        return (), "unresolved"
    return iface.endpoints, ""


def _expand(protseq: Protseq, entry: Mapping[str, Any], table: "Tuple[Tuple[str, str], ...]",
            profile: str) -> "List[Protseq]":
    """Apply an interface's IDL endpoint table to an ``RpcServerUse*If`` call.

    A bind-all ``If`` call becomes one row per declared ``(protseq, endpoint)``;
    a single-protseq ``If`` call with no endpoint argument takes the endpoint
    the table declares for its protocol sequence. Any other call is unchanged.
    """
    if not table or not protseq.interface_scoped:
        return [protseq]
    if protseq.binds_all:
        rows = []
        for raw, endpoint in table:
            family = classify_protseq(raw)
            reach, _ignored = _declared_reachability(entry, reachability_for(family))
            null_session, basis = _null_session(entry, family, endpoint, profile)
            rows.append(Protseq(
                index=protseq.index, api=protseq.api, family=family, raw=raw, endpoint=endpoint,
                has_endpoint=bool(endpoint), reachability=reach, null_session=null_session,
                binds_all=False, interface_scoped=True, call_index=protseq.index, address=protseq.address,
                security_descriptor=protseq.security_descriptor, null_session_basis=basis,
                from_interface_table=True,
            ))
        return rows
    if protseq.endpoint:
        return [protseq]
    for raw, endpoint in table:
        if endpoint and classify_protseq(raw) is protseq.family and protseq.family is not ProtseqFamily.OTHER:
            null_session, basis = _null_session(entry, protseq.family, endpoint, profile)
            return [Protseq(
                index=protseq.index, api=protseq.api, family=protseq.family, raw=protseq.raw,
                endpoint=endpoint, has_endpoint=True, reachability=protseq.reachability,
                null_session=null_session, binds_all=False, interface_scoped=True, call_index=protseq.call_index,
                address=protseq.address, security_descriptor=protseq.security_descriptor,
                null_session_basis=basis, from_interface_table=True,
            )]
    return [protseq]


def _reindex(rows: "List[Protseq]") -> "List[Protseq]":
    """Give each row its position as ``index`` and keep the originating call in ``call_index``."""
    out = []
    for position, row in enumerate(rows):
        source = row.source_call
        if position == row.index and row.call_index < 0:
            out.append(row)
            continue
        out.append(Protseq(
            index=position, api=row.api, family=row.family, raw=row.raw, endpoint=row.endpoint,
            has_endpoint=row.has_endpoint, reachability=row.reachability, null_session=row.null_session,
            binds_all=row.binds_all, interface_scoped=row.interface_scoped, call_index=source,
            address=row.address, security_descriptor=row.security_descriptor,
            null_session_basis=row.null_session_basis, from_interface_table=row.from_interface_table,
            table_status=row.table_status,
        ))
    return out


def interface_tables(interfaces: "Tuple[Interface, ...]") -> "Mapping[str, Interface]":
    """Interfaces with a supplied IDL endpoint table, keyed by :func:`normalize_uuid_key` of UUID and name.

    The first interface claiming a key wins, so a duplicate UUID cannot swap the
    table under a call.
    """
    found: dict = {}
    for iface in interfaces:
        if not iface.endpoints:
            continue
        for key in (normalize_uuid_key(iface.uuid), normalize_uuid_key(iface.name)):
            if key and key not in found:
                found[key] = iface
    return MappingProxyType(found)


def parse_protseqs(raw_calls: Any, limits: Limits, *,
                   null_session_profile: str = DEFAULT_NULL_SESSION_PROFILE,
                   tables: "Mapping[str, Interface] | None" = None,
                   ) -> "Tuple[Tuple[Protseq, ...], Tuple[str, ...], bool, int]":
    """Parse the list of call sites into protseqs, capped at ``limits.max_protseqs``.

    Returns ``(protseqs, warnings, truncated, seen)``. A list longer than the cap
    is truncated and recorded (``truncated`` and an "at least" warning), never
    dropped silently, so a report is still produced on oversized input. The
    rows an ``RpcServerUseAllProtseqsIf`` call expands to (``tables``, from
    :func:`interface_tables`) share that cap. One bounded warning each names
    the call sites whose reachability stays undecided (protocol sequence not
    recovered or not recognized), an ignored ``reachability`` override, a
    repeated ``(protocol sequence, endpoint)`` binding, an ``RpcServerUse*If``
    call whose interface reference resolves to no supplied endpoint table, and
    an ``address`` too long to render (treated as absent).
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
    rows: List[Protseq] = []
    ignored: List[int] = []
    unresolved: List[int] = []
    bad_addresses: List[int] = []
    expanded_over = 0
    for index, entry in enumerate(processed):
        where = f"use_protseq_calls[{index}]"
        item = require_mapping(entry, where)
        protseq, bad_override, address_ok = _parse_call(item, index, limits.max_name_len, null_session_profile)
        if bad_override:
            ignored.append(index)
        if not address_ok:
            bad_addresses.append(index)
        table: "Tuple[Tuple[str, str], ...]" = ()
        if protseq.interface_scoped:
            table, status = _table_for(item, tables or {}, limits.max_name_len, where)
            # The table only matters to a bind-all If call and to an If call
            # without its own endpoint; only those record why it is missing.
            if status and (protseq.binds_all or not protseq.endpoint):
                protseq = replace(protseq, table_status=status)
                if status == "unresolved":
                    unresolved.append(index)
        for row in _expand(protseq, item, table, null_session_profile):
            if len(rows) >= limits.max_protseqs:
                expanded_over += 1
                continue
            rows.append(row)
    if expanded_over:
        truncated = True
        warnings.append(
            f"interface endpoint tables expand the call sites to at least {len(rows) + expanded_over} "
            f"transport rows; only the first {limits.max_protseqs} were analyzed"
        )
    protseqs = tuple(_reindex(rows))
    warnings.extend(_quality_warnings(protseqs, ignored))
    if unresolved:
        warnings.append(
            f"at least {len(unresolved)} RpcServerUse*If call site(s) name no interface with a supplied IDL "
            f"endpoint table (reference missing or not matched); modeled without the table "
            f"(first: use_protseq_calls[{unresolved[0]}])"
        )
    if bad_addresses:
        warnings.append(
            f"at least {len(bad_addresses)} call site address value(s) were too long to render; ignored "
            f"(first: use_protseq_calls[{bad_addresses[0]}])"
        )
    return protseqs, tuple(warnings), truncated, seen


def _quality_warnings(protseqs: "Tuple[Protseq, ...]", ignored: "List[int]") -> "List[str]":
    """Bounded warnings for undecided reachability, ignored overrides and repeated bindings."""
    warnings: List[str] = []
    undecided = [row for row in protseqs if row.reachability is Reachability.UNKNOWN]
    if undecided:
        empty = sum(1 for row in undecided if not row.raw)
        warnings.append(
            f"at least {len(undecided)} transport row(s) have an unrecovered or unrecognized protocol "
            f"sequence ({empty} empty, {len(undecided) - empty} unrecognized); reachability undecided "
            f"(first: use_protseq_calls[{undecided[0].source_call}])"
        )
    if ignored:
        warnings.append(
            f"at least {len(ignored)} call site(s) carry a reachability override that is not one of "
            f"local, network or unknown; it was ignored (first: use_protseq_calls[{ignored[0]}])"
        )
    first_seen: dict = {}
    repeats = 0
    first_repeat = ""
    for row in protseqs:
        if not row.protseq_recovered:
            # Two calls whose protocol sequence was not recovered are not known
            # to bind the same transport.
            continue
        key = (row.family.value, row.raw.strip().lower(), row.endpoint.strip().lower())
        if key in first_seen:
            if not repeats:
                first_repeat = (f"use_protseq_calls[{row.source_call}] repeats "
                                f"use_protseq_calls[{first_seen[key]}]")
            repeats += 1
        else:
            first_seen[key] = row.source_call
    if repeats:
        warnings.append(
            f"at least {repeats} transport row(s) repeat an earlier (protocol sequence, endpoint) binding; "
            f"their cells are listed and counted again (first: {first_repeat})"
        )
    return warnings
