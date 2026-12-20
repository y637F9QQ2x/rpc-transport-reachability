"""Pure-Python core of RPC Transport Reachability (no Binary Ninja, no I/O, stdlib only).

The public surface is :func:`build_transport_matrix` (the orchestrator entry
point) and :func:`build_matrix` (which returns the structured
:class:`~rpc_transport_reachability.core.model.MatrixReport`).
"""

from __future__ import annotations

from .errors import LimitError, ParseError, TransportError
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
    ProtseqFamily,
    Reachability,
)
from .report import build_transport_matrix, markdown_report, plaintext_report, report_to_dict

__all__ = [
    "DEFAULT_LIMITS",
    "Cell",
    "Exposure",
    "Flag",
    "Interface",
    "LimitError",
    "Limits",
    "MatrixReport",
    "ParseError",
    "Protseq",
    "ProtseqFamily",
    "Reachability",
    "TransportError",
    "build_matrix",
    "build_transport_matrix",
    "markdown_report",
    "plaintext_report",
    "report_to_dict",
]
