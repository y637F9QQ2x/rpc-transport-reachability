"""Cross the recovered transports with the interface inventory into an exposure grid.

This is the higher-order analysis the plugin adds over the generic IL-search and
backward-slice primitives the research workflow already has: it joins the
protocol-sequence bindings (:mod:`.protseq`) with the registered-interface
inventory and its ``RPC_IF_*`` flags (:mod:`.interfaces`) into a transport by
interface matrix, and raises a logic-contradiction flag on each cell and on the
whole binding.

The join is where the bug hides. A single bound protseq is a fact; a single
interface flag is a fact. Neither alone tells you that an interface the developer
meant to keep local is answering remote callers. Only crossing the two
enumerations does. The flags, per the public RPC documentation and CVE-2005-2150:

* ``raw-tcp-no-endpoint-acl`` - a network-exposed interface reachable over
  ``ncacn_ip_tcp`` or over an ``RpcServerUseAllProtseqs`` bind-all, whose
  endpoints carry no endpoint ACL.
* ``null-session-pipe`` - a network-exposed interface over ``ncacn_np`` on a pipe
  known to be anonymously reachable, where the interface does not require
  authentication (no ``RPC_IF_ALLOW_SECURE_ONLY``).
* ``unauthenticated-network`` - any network-exposed interface that does not
  require authentication.
* ``local-only-contradiction`` - an interface that is network-exposed although
  the same process marks another interface ``RPC_IF_ALLOW_LOCAL_ONLY``: the
  server author demonstrably knew to keep surfaces local, yet left this one open
  over a network transport.

Matrix-level: ``multiplexed-transport`` (one network transport carries several
interfaces, the documented RPC default that every registered interface is
reachable over any registered endpoint) and ``binds-all-protseqs``
(``RpcServerUseAllProtseqs`` binds every transport the host supports).

The analysis is detection only: it enumerates exposure, it emits no exploit.
"""

from __future__ import annotations

import json
from typing import Any, Callable, List, Optional, Tuple

from .coerce import bounded_text, require_mapping
from .interfaces import parse_interfaces
from .model import (
    DEFAULT_LIMITS,
    Cell,
    Exposure,
    Flag,
    Interface,
    Limits,
    MatrixReport,
    Protseq,
    ProtseqFamily,
    Reachability,
)
from .protseq import parse_protseqs

__all__ = ["build_matrix"]


def _cell(protseq: Protseq, iface: Interface, local_only_intent: bool) -> Cell:
    """Compute the exposure and flags of one interface over one transport."""
    flags: List[Flag] = []
    reasons: List[str] = []

    if protseq.reachability is Reachability.LOCAL:
        reasons.append("local transport (ncalrpc): reachable only from the same host")
        return Cell(protseq.index, iface.index, Exposure.LOCAL_ONLY, (), tuple(reasons))

    if protseq.reachability is Reachability.UNKNOWN:
        reasons.append("unrecognized protocol sequence: reachability not determined")
        return Cell(protseq.index, iface.index, Exposure.UNKNOWN, (), tuple(reasons))

    # A network-capable transport from here on.
    if iface.allow_local_only:
        reasons.append("RPC_IF_ALLOW_LOCAL_ONLY: the runtime rejects non-local calls to this interface")
        return Cell(protseq.index, iface.index, Exposure.LOCAL_ENFORCED, (), tuple(reasons))

    reasons.append(f"network transport ({protseq.family.value}) reaches this interface from off the host")

    if protseq.family in (ProtseqFamily.NCACN_IP_TCP, ProtseqFamily.ALL):
        flags.append(Flag.RAW_TCP_NO_ENDPOINT_ACL)
        reasons.append("raw TCP endpoints carry no endpoint ACL")

    if protseq.family is ProtseqFamily.NCACN_NP and protseq.null_session and not iface.secure_only:
        flags.append(Flag.NULL_SESSION_PIPE)
        pipe = protseq.endpoint or "(named pipe)"
        reasons.append(f"named pipe {pipe} is anonymously reachable and the interface is not secure-only")

    if not iface.secure_only:
        flags.append(Flag.UNAUTHENTICATED_NETWORK)
        reasons.append("interface does not require authentication (no RPC_IF_ALLOW_SECURE_ONLY)")

    if local_only_intent:
        flags.append(Flag.LOCAL_ONLY_CONTRADICTION)
        reasons.append("another interface in this process is marked local-only, but this one is network-exposed")

    return Cell(protseq.index, iface.index, Exposure.NETWORK_EXPOSED, tuple(flags), tuple(reasons))


# Deliberate upper bounds on the compact-JSON byte cost of the fixed parts of
# one serialized row, used to clamp the grid before any cell is built so
# report_to_dict's output stays under ``Limits.max_output_bytes``. The variable
# parts (endpoints, labels, names, flag tokens, the module name) are charged by
# their real escaped JSON length (:func:`_json_len`), never by their character
# count, so control characters, quotes, backslashes and non-ASCII text cannot
# push the output past the budget. The result is at or under the budget, except
# when even one transport and one interface exceed it; that case is recorded in
# the warnings.
_CELL_FIXED_BYTES = 768          # keys, indices, exposure, flags and fixed reason text of one cell dict
_CELL_DUPLICATION = 2            # a flagged cell is emitted a second time inside flagged_cells
_PROTSEQ_FIXED_BYTES = 256       # fixed keys and scalars of one protseqs[] entry
_INTERFACE_FIXED_BYTES = 272     # fixed keys of one interfaces[] entry, plus its network_exposed id
_REPORT_FIXED_BYTES = 8192       # counts, flag and exposure maps, summary flags, warnings
_FLAG_SEPARATOR_BYTES = 2        # the ", " between two rendered flag tokens in a list


def _json_len(text: str) -> int:
    """Serialized byte length of ``text`` as a JSON string, quotes included.

    ``ensure_ascii`` output is pure ASCII and is never shorter than the UTF-8
    encoding of the ``ensure_ascii=False`` output (a ``\\uXXXX`` escape is 6
    bytes, an astral surrogate pair 12, against at most 4 UTF-8 bytes), so this
    bounds both renderings.
    """
    return len(json.dumps(text))


def _protseq_cost(protseq: Protseq) -> int:
    return _PROTSEQ_FIXED_BYTES + _json_len(protseq.api) + _json_len(protseq.raw) + _json_len(protseq.endpoint)


def _interface_cost(iface: Interface) -> int:
    flags = sum(_json_len(token) + _FLAG_SEPARATOR_BYTES for token in iface.flags)
    return (_INTERFACE_FIXED_BYTES + _json_len(iface.uuid) + _json_len(iface.name)
            + _json_len(iface.label) + flags)


def _cell_cost(endpoint_len: int, label_len: int) -> int:
    # The endpoint is rendered in the cell and may be echoed again in a reason.
    return _CELL_DUPLICATION * (_CELL_FIXED_BYTES + 2 * endpoint_len + label_len)


def _clamp_grid(module: str, protseqs: Tuple[Protseq, ...], interfaces: Tuple[Interface, ...],
                limits: Limits) -> "Tuple[Tuple[Protseq, ...], Tuple[Interface, ...], List[str], bool]":
    """Reduce the grid so it stays within both caps; returns ``(protseqs, interfaces, warnings, truncated)``.

    The protseq and interface lists are each already capped; this guards their
    product (the grid) against two independent ceilings: ``max_cells`` (the cell
    count) and ``max_output_bytes`` (the serialized size, from the real escaped
    length of every endpoint, label, name and flag token present, so short
    names are not over-clamped). The protseq list is clamped first, keeping
    enough room for one interface; then the interface list. At least one
    transport and one interface are always kept. Truncation is recorded, never
    silent.
    """
    warnings: List[str] = []
    if not protseqs or not interfaces:
        return protseqs, interfaces, warnings, False
    budget = limits.max_output_bytes
    fixed = _REPORT_FIXED_BYTES + _json_len(module)
    endpoint_lens = [_json_len(protseq.endpoint) for protseq in protseqs]
    label_lens = [_json_len(iface.label) for iface in interfaces]
    first_interface = _interface_cost(interfaces[0])

    # Transports: by cell count (each kept transport holds at least one cell),
    # then by bytes (each kept transport's row plus its cell with interface 0).
    cell_cap = max(1, limits.max_cells)
    keep_ps = min(len(protseqs), cell_cap)
    used = fixed + first_interface
    for position in range(keep_ps):
        add = _protseq_cost(protseqs[position]) + _cell_cost(endpoint_lens[position], label_lens[0])
        if position >= 1 and used + add > budget:
            keep_ps = position
            break
        used += add
    over_budget = used > budget
    if keep_ps < len(protseqs):
        warnings.append(
            f"input binds at least {len(protseqs)} protocol sequence(s); only the first {keep_ps} were "
            f"crossed against the interfaces to stay within the cell and output byte budgets"
        )
    kept_ps = protseqs[:keep_ps]

    # Interfaces: by cell count, then by bytes over the kept transports.
    by_cells = max(1, cell_cap // keep_ps)
    endpoint_total = sum(endpoint_lens[:keep_ps])
    base = fixed + sum(_protseq_cost(protseq) for protseq in kept_ps)
    keep_if = min(len(interfaces), by_cells)
    used = base
    for position in range(keep_if):
        row = (_interface_cost(interfaces[position])
               + _CELL_DUPLICATION * (keep_ps * (_CELL_FIXED_BYTES + label_lens[position]) + 2 * endpoint_total))
        if position >= 1 and used + row > budget:
            keep_if = position
            break
        used += row
    over_budget = over_budget or used > budget
    if keep_if < len(interfaces):
        warnings.append(
            f"the full grid would hold at least {len(protseqs) * len(interfaces)} cells; only the first "
            f"{keep_if} interface(s) were crossed against the transports"
        )
    if over_budget:
        warnings.append(
            f"the output byte budget of {budget} bytes is smaller than one transport and one interface "
            f"need; the report may exceed it"
        )
    truncated = keep_ps < len(protseqs) or keep_if < len(interfaces)
    return kept_ps, interfaces[:keep_if], warnings, truncated


def build_matrix(analysis: Any, *, limits: Limits = DEFAULT_LIMITS,
                 should_cancel: Optional[Callable[[], None]] = None) -> MatrixReport:
    """Build the transport-to-interface exposure matrix for one server module.

    ``analysis`` is the structured Binary Ninja data: a mapping with an optional
    ``module``/``name``, a ``use_protseq_calls`` list (the recovered
    ``RpcServerUseProtseq*`` call sites with their string arguments), and an
    ``interfaces`` inventory (UUID, name and ``RPC_IF_*`` flags). Malformed input
    raises :class:`.errors.ParseError`; oversized input is truncated and recorded
    (``truncated`` and "at least N" warnings), never dropped silently.

    ``should_cancel`` is an optional callback polled once per transport while the
    grid is built; a long-running UI call passes one that raises to abort. The
    core never raises from it itself, so omitting it keeps the build pure.
    """
    data = require_mapping(analysis, "analysis")
    module = bounded_text(data.get("module") or data.get("name") or data.get("binary"),
                          limits.max_name_len, "analysis")

    protseqs, ps_warnings, ps_trunc, ps_seen = parse_protseqs(data.get("use_protseq_calls"), limits)
    interfaces_all, if_warnings, if_trunc, if_seen = parse_interfaces(data.get("interfaces"), limits)

    warnings: List[str] = list(ps_warnings) + list(if_warnings)

    # The process's local-only INTENT is a property of the whole interface
    # inventory and is decided before any grid clamp: an interface the caller
    # marked RPC_IF_ALLOW_LOCAL_ONLY proves the author knew to keep surfaces
    # local, and that fact must still flag the exposed interfaces even when the
    # cell budget later drops the local-only one from the rendered grid.
    local_only_intent = any(iface.allow_local_only for iface in interfaces_all)

    grid_protseqs, interfaces, clamp_warnings, cell_trunc = _clamp_grid(module, protseqs, interfaces_all, limits)
    warnings.extend(clamp_warnings)

    cells: List[Cell] = []
    for protseq in grid_protseqs:
        if should_cancel is not None:
            should_cancel()
        for iface in interfaces:
            cells.append(_cell(protseq, iface, local_only_intent))

    # The bind-all summary reads every parsed transport, so a grid clamp that
    # drops a bind-all call cannot erase the flag.
    summary_flags = _summary_flags(protseqs, cells)

    return MatrixReport(
        module=module,
        protseqs=grid_protseqs,
        interfaces=tuple(interfaces),
        cells=tuple(cells),
        summary_flags=summary_flags,
        warnings=tuple(warnings),
        truncated=ps_trunc or if_trunc or cell_trunc,
        protseqs_seen=ps_seen,
        interfaces_seen=if_seen,
    )


def _summary_flags(protseqs: Tuple[Protseq, ...], cells: "Tuple[Cell, ...] | List[Cell]") -> Tuple[Flag, ...]:
    # Count the network-exposed interfaces per transport in a single pass over
    # the grid, then test each transport against that map. A nested scan
    # (one O(cells) sum per protseq) is O(protseqs * cells), which on an
    # all-local-only grid never breaks early and blows up quadratically; this is
    # O(cells + protseqs).
    exposed_per_protseq: dict = {}
    for cell in cells:
        if cell.exposure is Exposure.NETWORK_EXPOSED:
            exposed_per_protseq[cell.protseq_index] = exposed_per_protseq.get(cell.protseq_index, 0) + 1

    flags: List[Flag] = []
    # One network transport carrying more than one (network-exposed) interface.
    if any(protseq.network_capable and exposed_per_protseq.get(protseq.index, 0) > 1
           for protseq in protseqs):
        flags.append(Flag.MULTIPLEXED_TRANSPORT)
    if any(protseq.binds_all for protseq in protseqs):
        flags.append(Flag.BINDS_ALL_PROTSEQS)
    return tuple(flags)
