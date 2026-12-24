"""Render a :class:`.model.MatrixReport` as JSON (for the orchestrator) and Markdown (for the UI).

:func:`build_transport_matrix` is the single entry point bn-orchestrator-mcp wraps:
it takes the supplied Binary Ninja analysis for one server module and returns a
plain JSON-serializable dict of the transport-to-interface exposure grid with
its flagged cells. No bytes are parsed; the function is pure composition over
the facts the caller supplies.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Callable, Dict, List, Optional, Tuple

from .matrix import build_matrix
from .model import (
    DEFAULT_LIMITS,
    Cell,
    Exposure,
    Flag,
    Interface,
    Limits,
    MatrixReport,
    Protseq,
)

__all__ = ["PIVOT_MAX_TRANSPORTS", "build_transport_matrix", "hidden_cell_count", "markdown_report",
           "plaintext_report", "report_to_dict", "reported_cell_count"]

_FLAG_LABEL = MappingProxyType({
    Flag.RAW_TCP_NO_ENDPOINT_ACL: "raw TCP, no endpoint ACL",
    Flag.NULL_SESSION_PIPE: "null-session pipe",
    Flag.UNAUTHENTICATED_NETWORK: "unauthenticated network reach",
    Flag.LOCAL_ONLY_CONTRADICTION: "local-only contradiction",
    Flag.MULTIPLEXED_TRANSPORT: "one transport multiplexes several interfaces",
    Flag.BINDS_ALL_PROTSEQS: "binds all protocol sequences",
})


def _protseq_to_dict(protseq: Protseq) -> Dict[str, Any]:
    return {
        "index": protseq.index,
        "api": protseq.api,
        "family": protseq.family.value,
        "protseq": protseq.raw,
        "endpoint": protseq.endpoint,
        "has_endpoint": protseq.has_endpoint,
        "reachability": protseq.reachability.value,
        "network_capable": protseq.network_capable,
        "null_session": protseq.null_session,
        "binds_all": protseq.binds_all,
        "interface_scoped": protseq.interface_scoped,
        "call_index": protseq.source_call,
        "address": protseq.address,
        "security_descriptor": protseq.security_descriptor,
        "null_session_basis": protseq.null_session_basis,
        "from_interface_table": protseq.from_interface_table,
    }


def _interface_to_dict(iface: Interface) -> Dict[str, Any]:
    return {
        "index": iface.index,
        "uuid": iface.uuid,
        "name": iface.name,
        "label": iface.label,
        "flags": list(iface.flags),
        "allow_local_only": iface.allow_local_only,
        "secure_only": iface.secure_only,
        "security_callback": iface.security_callback,
        "security_descriptor": iface.security_descriptor,
        "address": iface.address,
    }


def _cell_to_dict(report: MatrixReport, cell: Cell) -> Dict[str, Any]:
    protseq = report.protseqs[cell.protseq_index]
    iface = report.interfaces[cell.interface_index]
    return {
        "protseq_index": cell.protseq_index,
        "interface_index": cell.interface_index,
        "transport": protseq.family.value,
        "endpoint": protseq.endpoint,
        "interface": iface.label,
        "exposure": cell.exposure.value,
        "flags": [flag.value for flag in cell.flags],
        "reasons": list(cell.reasons),
        "mitigations": list(cell.mitigations),
    }


#: How many cells to render between two cancellation polls.
_CANCEL_POLL_INTERVAL = 4096


def report_to_dict(report: MatrixReport, *,
                   should_cancel: Optional[Callable[[], None]] = None,
                   progress: Optional[Callable[[int, int], None]] = None) -> Dict[str, Any]:
    """The full exposure matrix as a JSON-serializable dict.

    ``should_cancel`` is an optional callback polled while the (potentially large)
    cell list is rendered; a UI caller passes one that raises to abort.
    ``progress`` is called as ``progress(done, total)`` at the same points and
    once more as ``progress(total, total)`` when every cell is rendered.
    Omitting both keeps the rendering pure.
    """
    flag_counts: Dict[str, int] = {flag.value: 0 for flag in Flag}
    for cell in report.cells:
        for flag in cell.flags:
            flag_counts[flag.value] += 1
    exposure_counts: Dict[str, int] = {exposure.value: 0 for exposure in Exposure}
    for cell in report.cells:
        exposure_counts[cell.exposure.value] += 1

    cells: List[Dict[str, Any]] = []
    total = len(report.cells)
    for position, cell in enumerate(report.cells):
        if position % _CANCEL_POLL_INTERVAL == 0:
            if should_cancel is not None:
                should_cancel()
            if progress is not None:
                progress(position, total)
        cells.append(_cell_to_dict(report, cell))
    if progress is not None:
        progress(total, total)
    flagged = [entry for entry, cell in zip(cells, report.cells) if cell.is_flagged]
    return {
        "module": report.module,
        "protseqs_seen": report.protseqs_seen,
        "protseqs_analyzed": len(report.protseqs),
        "interfaces_seen": report.interfaces_seen,
        "interfaces_analyzed": len(report.interfaces),
        "cells_analyzed": len(report.cells),
        "truncated": report.truncated,
        "warnings": list(report.warnings),
        "null_session_profile": report.null_session_profile,
        "auth_info_registered": report.auth_info_registered,
        "summary_flags": [flag.value for flag in report.summary_flags],
        "flag_counts": flag_counts,
        "exposure_counts": exposure_counts,
        "network_exposed_interfaces": [iface.index for iface in report.network_exposed_interfaces],
        "flagged_cells": flagged,
        "protseqs": [_protseq_to_dict(protseq) for protseq in report.protseqs],
        "interfaces": [_interface_to_dict(iface) for iface in report.interfaces],
        "cells": cells,
    }


def build_transport_matrix(analysis: Any, *, limits: Limits = DEFAULT_LIMITS,
                           should_cancel: Optional[Callable[[], None]] = None,
                           null_session_profile: Optional[str] = None) -> Dict[str, Any]:
    """Build one module's transport-to-interface exposure matrix and return it as a dict.

    This is the orchestrator tool entry point (requirement ``bn_analysis``: the
    caller supplies the ``RpcServerUseProtseq*`` call sites with their string
    arguments and the interface+flag inventory). Returns a JSON-serializable
    dict; raises :class:`.errors.ParseError` on malformed input. ``should_cancel``
    is forwarded to the build and render stages for a UI caller; omit it for the
    orchestrator path.
    """
    report = build_matrix(analysis, limits=limits, should_cancel=should_cancel,
                          null_session_profile=null_session_profile)
    return report_to_dict(report, should_cancel=should_cancel)


def _escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


#: Characters that open a Markdown block (heading, quote, list, setext rule,
#: code fence) when they start a line.
_BLOCK_MARKERS = "#>-+*=`~"


def _escape_line(text: str) -> str:
    """Escape ``text`` for use as a whole Markdown line, so it cannot open a block."""
    line = _escape(text).strip()
    if line[:1] and line[0] in _BLOCK_MARKERS:
        line = "\\" + line
    return line


def _flag_text(cell: Cell) -> str:
    return ", ".join(_FLAG_LABEL[flag] for flag in cell.flags) or "-"


#: Exposure abbreviations of the Markdown pivot table.
_PIVOT_MARK = MappingProxyType({
    Exposure.NETWORK_EXPOSED: "exposed",
    Exposure.LOCAL_ENFORCED: "enforced",
    Exposure.LOCAL_ONLY: "local",
    Exposure.UNKNOWN: "?",
})
#: The pivot table lists at most this many transports as columns.
PIVOT_MAX_TRANSPORTS = 12
#: How many transports the multiplexed-transport summary line names.
_MULTIPLEX_NAMES = 8


def _transport_name(protseq: Protseq) -> str:
    endpoint = protseq.endpoint or ("(all)" if protseq.binds_all else "(dynamic)")
    return f"{protseq.family.value} {endpoint}"


def _multiplexed_transports(report: MatrixReport) -> List[Protseq]:
    exposed: Dict[int, int] = {}
    for cell in report.cells:
        if cell.exposure is Exposure.NETWORK_EXPOSED:
            exposed[cell.protseq_index] = exposed.get(cell.protseq_index, 0) + 1
    return [protseq for protseq in report.protseqs
            if protseq.network_capable and exposed.get(protseq.index, 0) > 1]


def _summary_line(report: MatrixReport, flag: Flag) -> str:
    line = f"- {_FLAG_LABEL[flag]}"
    if flag is Flag.MULTIPLEXED_TRANSPORT:
        names = _multiplexed_transports(report)
        if names:
            shown = ", ".join(_escape(_transport_name(protseq)) for protseq in names[:_MULTIPLEX_NAMES])
            more = f", and at least {len(names) - _MULTIPLEX_NAMES} more" if len(names) > _MULTIPLEX_NAMES else ""
            line += f" ({shown}{more})"
    return line


def reported_cell_count(report: MatrixReport, include_clean: bool = False) -> int:
    """How many cells the Markdown and plain-text reports would list without a row cap."""
    if include_clean:
        return len(report.cells)
    return sum(1 for cell in report.cells if cell.is_flagged or cell.exposure is Exposure.NETWORK_EXPOSED)


def _hidden_note(hidden: int) -> str:
    return (f"Note: at least {hidden} more cell(s) not shown; use Export Transport Matrix for the full "
            f"matrix.")


#: How many distinct call-site addresses one grouped Markdown row names.
_GROUP_ADDRESSES = 4


def _grouped_rows(report: MatrixReport, shown: List[Cell]) -> "List[Tuple[Cell, int, Tuple[str, ...]]]":
    """Collapse cells that repeat an earlier row's transport, endpoint, interface and result.

    Each row carries the distinct non-empty call-site addresses of the cells it
    stands for, so a group never hides an address the Address column would
    show. A row whose protocol sequence was not recovered is never grouped:
    two such calls are not known to bind the same transport.
    """
    rows: List[Tuple[Cell, int, Tuple[str, ...]]] = []
    position: Dict[Tuple[Any, ...], int] = {}
    for cell in shown:
        protseq = report.protseqs[cell.protseq_index]
        address = (protseq.address,) if protseq.address else ()
        if not protseq.protseq_recovered:
            rows.append((cell, 1, address))
            continue
        key = (protseq.family, protseq.endpoint.strip().lower(), protseq.binds_all, cell.interface_index,
               cell.exposure, cell.flags)
        if key in position:
            first, count, addresses = rows[position[key]]
            if address and address[0] not in addresses:
                addresses = addresses + address
            rows[position[key]] = (first, count + 1, addresses)
        else:
            position[key] = len(rows)
            rows.append((cell, 1, address))
    return rows


def _address_text(addresses: "Tuple[str, ...]") -> str:
    """The Address column of one (possibly grouped) row, naming at most :data:`_GROUP_ADDRESSES`."""
    if not addresses:
        return "-"
    shown = ", ".join(_escape(address) for address in addresses[:_GROUP_ADDRESSES])
    if len(addresses) > _GROUP_ADDRESSES:
        shown += f", and at least {len(addresses) - _GROUP_ADDRESSES} more"
    return shown


def hidden_cell_count(report: MatrixReport, *, include_clean: bool = False, max_rows: Optional[int] = None,
                      grouped: bool = False) -> int:
    """How many cells a report capped at ``max_rows`` rows leaves out.

    ``grouped`` selects the Markdown pane's counting (identical rows collapse
    into one "(xN)" row, so ``max_rows`` rows can cover more cells); without it
    each row is one cell, as in the plain-text pane. ``None`` means no cap.
    """
    if max_rows is None:
        return 0
    shown = _ordered_cells(report, include_clean)
    limit = max(0, max_rows)
    if not grouped:
        return max(0, len(shown) - limit)
    return sum(count for _cell, count, _addresses in _grouped_rows(report, shown)[limit:])


def _pivot_lines(report: MatrixReport, max_rows: Optional[int]) -> List[str]:
    """A compact interface-by-transport table (left-aligned, so it never reads as the main table)."""
    if not report.cells:
        return []
    if len(report.protseqs) > PIVOT_MAX_TRANSPORTS:
        return ["", f"Pivot omitted: {len(report.protseqs)} transports exceed the {PIVOT_MAX_TRANSPORTS}-column "
                    f"limit; see the table above or Export Transport Matrix."]
    grid: Dict[Tuple[int, int], Cell] = {(cell.interface_index, cell.protseq_index): cell for cell in report.cells}
    lines = ["", "## Interface by transport", ""]
    header = " | ".join(f"T{protseq.index}" for protseq in report.protseqs)
    lines.append(f"| Interface | {header} |")
    lines.append("| :--- " * (len(report.protseqs) + 1) + "|")
    limit = len(report.interfaces) if max_rows is None else max(0, max_rows)
    for iface in report.interfaces[:limit]:
        marks = []
        for protseq in report.protseqs:
            cell = grid.get((iface.index, protseq.index))
            if cell is None:
                marks.append("")
                continue
            mark = _PIVOT_MARK[cell.exposure]
            marks.append(f"{mark} ({len(cell.flags)})" if cell.flags else mark)
        lines.append(f"| {_escape(iface.label)} | " + " | ".join(marks) + " |")
    if len(report.interfaces) > limit:
        lines.append("")
        lines.append(f"Note: at least {len(report.interfaces) - limit} more interface row(s) not shown in the "
                     f"pivot; use Export Transport Matrix for the full matrix.")
    lines.append("")
    for protseq in report.protseqs:
        lines.append(f"- T{protseq.index}: {_escape(_transport_name(protseq))}")
    lines.append("")
    lines.append("Cells read exposed, enforced (runtime local-only), local or ? (undecided); "
                 "(n) counts the cell's flags.")
    return lines


def markdown_report(report: MatrixReport, title: str, *, include_clean: bool = False,
                    max_rows: Optional[int] = None) -> str:
    """A Markdown summary of the exposure matrix, flagged cells first.

    ``max_rows`` caps the table rows (and the pivot's interface rows) so a huge
    grid cannot freeze a report window; a cut is stated in the text. ``None``
    (the default) renders every row.
    """
    lines: List[str] = [f"# {_escape(title)}", ""]
    module = report.module or "(unnamed module)"
    lines.append(_escape_line(module))
    lines.append("")
    lines.append(
        f"{len(report.protseqs)} protocol sequence(s), {len(report.interfaces)} interface(s), "
        f"{len(report.flagged_cells)} flagged exposure(s)."
    )
    if report.summary_flags:
        lines.append("")
        for flag in report.summary_flags:
            lines.append(_summary_line(report, flag))
    if report.null_session_profile != "legacy":
        lines.append("")
        lines.append(f"Null-session profile: {report.null_session_profile}.")
    if report.auth_info_registered:
        lines.append("")
        lines.append("The module registers server authentication info (RpcServerRegisterAuthInfo); this alone "
                     "does not reject unauthenticated calls.")
    if report.truncated:
        lines.append("")
        lines.append(
            f"Note: input truncated; at least {report.protseqs_seen} protocol sequence(s) and "
            f"{report.interfaces_seen} interface(s) were present."
        )
    for warning in report.warnings:
        lines.append(f"- Warning: {_escape(warning)}")
    lines.append("")

    shown = _ordered_cells(report, include_clean)
    if not shown:
        lines.append("No network-exposed interfaces found.")
        return "\n".join(lines) + "\n"

    rows = _grouped_rows(report, shown)
    hidden = hidden_cell_count(report, include_clean=include_clean, max_rows=max_rows, grouped=True)
    if max_rows is not None:
        rows = rows[: max(0, max_rows)]
    with_address = any(protseq.address for protseq in report.protseqs)
    if with_address:
        lines.append("| Transport | Endpoint | Interface | Exposure | Flags | Address |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
    else:
        lines.append("| Transport | Endpoint | Interface | Exposure | Flags |")
        lines.append("| --- | --- | --- | --- | --- |")
    for cell, count, addresses in rows:
        protseq = report.protseqs[cell.protseq_index]
        iface = report.interfaces[cell.interface_index]
        endpoint = protseq.endpoint or ("(all)" if protseq.binds_all else "(dynamic)")
        transport = protseq.family.value + (f" (x{count})" if count > 1 else "")
        line = (f"| {_escape(transport)} | {_escape(endpoint)} | {_escape(iface.label)} "
                f"| {cell.exposure.value} | {_escape(_flag_text(cell))} |")
        if with_address:
            line += f" {_address_text(addresses)} |"
        lines.append(line)
    if hidden:
        lines.append("")
        lines.append(_hidden_note(hidden))
    lines.extend(_pivot_lines(report, max_rows))
    return "\n".join(lines) + "\n"


def plaintext_report(report: MatrixReport, title: str, *, include_clean: bool = False,
                     max_rows: Optional[int] = None) -> str:
    """A plain-text rendering of the matrix (shown beside the Markdown in the UI).

    ``max_rows`` caps the listed cells; a cut is stated in the text.
    """
    lines: List[str] = [title, ""]
    shown = _ordered_cells(report, include_clean)
    if not shown:
        lines.append("No network-exposed interfaces found.")
    hidden = hidden_cell_count(report, include_clean=include_clean, max_rows=max_rows)
    if max_rows is not None:
        shown = shown[: max(0, max_rows)]
    for cell in shown:
        protseq = report.protseqs[cell.protseq_index]
        iface = report.interfaces[cell.interface_index]
        lines.append(f"{protseq.family.value} -> {iface.label}: {cell.exposure.value} [{_flag_text(cell)}]")
        for reason in cell.reasons:
            lines.append(f"    - {reason}")
    if hidden:
        lines.append(_hidden_note(hidden))
    for warning in report.warnings:
        lines.append(f"warning: {warning}")
    return "\n".join(lines) + "\n"


#: Exposure rank for ordering: most to least interesting.
_EXPOSURE_RANK = MappingProxyType({
    Exposure.NETWORK_EXPOSED: 0,
    Exposure.LOCAL_ENFORCED: 1,
    Exposure.UNKNOWN: 2,
    Exposure.LOCAL_ONLY: 3,
})


def _ordered_cells(report: MatrixReport, include_clean: bool) -> List[Cell]:
    cells = list(report.cells)
    if not include_clean:
        cells = [cell for cell in cells if cell.is_flagged or cell.exposure is Exposure.NETWORK_EXPOSED]
    cells.sort(key=lambda cell: (0 if cell.is_flagged else 1, _EXPOSURE_RANK[cell.exposure],
                                 cell.protseq_index, cell.interface_index))
    return cells
