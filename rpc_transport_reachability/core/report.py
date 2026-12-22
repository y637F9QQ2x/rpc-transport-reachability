"""Render a :class:`.model.MatrixReport` as JSON (for the orchestrator) and Markdown (for the UI).

:func:`build_transport_matrix` is the single entry point the orchestrator wraps:
it takes the supplied Binary Ninja analysis for one server module and returns a
plain JSON-serializable dict of the transport-to-interface exposure grid with
its flagged cells. No bytes are parsed; the function is pure composition over
the facts the caller supplies.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any, Callable, Dict, List, Optional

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

__all__ = ["build_transport_matrix", "markdown_report", "plaintext_report", "report_to_dict"]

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
    }


#: How many cells to render between two cancellation polls.
_CANCEL_POLL_INTERVAL = 4096


def report_to_dict(report: MatrixReport, *,
                   should_cancel: Optional[Callable[[], None]] = None) -> Dict[str, Any]:
    """The full exposure matrix as a JSON-serializable dict.

    ``should_cancel`` is an optional callback polled while the (potentially large)
    cell list is rendered; a UI caller passes one that raises to abort. Omitting
    it keeps the rendering pure.
    """
    flag_counts: Dict[str, int] = {flag.value: 0 for flag in Flag}
    for cell in report.cells:
        for flag in cell.flags:
            flag_counts[flag.value] += 1
    exposure_counts: Dict[str, int] = {exposure.value: 0 for exposure in Exposure}
    for cell in report.cells:
        exposure_counts[cell.exposure.value] += 1

    cells: List[Dict[str, Any]] = []
    for position, cell in enumerate(report.cells):
        if should_cancel is not None and position % _CANCEL_POLL_INTERVAL == 0:
            should_cancel()
        cells.append(_cell_to_dict(report, cell))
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
                           should_cancel: Optional[Callable[[], None]] = None) -> Dict[str, Any]:
    """Build one module's transport-to-interface exposure matrix and return it as a dict.

    This is the orchestrator tool entry point (requirement ``bn_analysis``: the
    caller supplies the ``RpcServerUseProtseq*`` call sites with their string
    arguments and the interface+flag inventory). Returns a JSON-serializable
    dict; raises :class:`.errors.ParseError` on malformed input. ``should_cancel``
    is forwarded to the build and render stages for a UI caller; omit it for the
    orchestrator path.
    """
    report = build_matrix(analysis, limits=limits, should_cancel=should_cancel)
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


def markdown_report(report: MatrixReport, title: str, *, include_clean: bool = False) -> str:
    """A Markdown summary of the exposure matrix, flagged cells first."""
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
            lines.append(f"- {_FLAG_LABEL[flag]}")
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

    lines.append("| Transport | Endpoint | Interface | Exposure | Flags |")
    lines.append("| --- | --- | --- | --- | --- |")
    for cell in shown:
        protseq = report.protseqs[cell.protseq_index]
        iface = report.interfaces[cell.interface_index]
        endpoint = protseq.endpoint or ("(all)" if protseq.binds_all else "(dynamic)")
        lines.append(
            f"| {_escape(protseq.family.value)} | {_escape(endpoint)} | {_escape(iface.label)} "
            f"| {cell.exposure.value} | {_escape(_flag_text(cell))} |"
        )
    return "\n".join(lines) + "\n"


def plaintext_report(report: MatrixReport, title: str, *, include_clean: bool = False) -> str:
    """A plain-text rendering of the matrix (shown beside the Markdown in the UI)."""
    lines: List[str] = [title, ""]
    shown = _ordered_cells(report, include_clean)
    if not shown:
        lines.append("No network-exposed interfaces found.")
    for cell in shown:
        protseq = report.protseqs[cell.protseq_index]
        iface = report.interfaces[cell.interface_index]
        lines.append(f"{protseq.family.value} -> {iface.label}: {cell.exposure.value} [{_flag_text(cell)}]")
        for reason in cell.reasons:
            lines.append(f"    - {reason}")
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
