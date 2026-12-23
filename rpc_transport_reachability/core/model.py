"""Immutable data model shared by the analysis stages.

Every value here is frozen and holds only plain data (strings, integers,
enumeration members and tuples), so a row can be compared, hashed and turned
into JSON without surprises, and nothing in the core keeps mutable state.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Tuple

__all__ = [
    "DEFAULT_LIMITS",
    "Cell",
    "Exposure",
    "Flag",
    "Interface",
    "Limits",
    "MatrixReport",
    "Protseq",
    "ProtseqFamily",
    "Reachability",
]


class ProtseqFamily(enum.Enum):
    """The protocol-sequence family a ``RpcServerUseProtseq*`` call binds."""

    NCALRPC = "ncalrpc"
    NCACN_NP = "ncacn_np"
    NCACN_IP_TCP = "ncacn_ip_tcp"
    NCACN_HTTP = "ncacn_http"
    NCADG_IP_UDP = "ncadg_ip_udp"
    NCACN_NB = "ncacn_nb"
    NCADG_IPX = "ncadg_ipx"
    NCACN_SPX = "ncacn_spx"
    NCACN_AT = "ncacn_at_dsp"
    NCACN_VNS = "ncacn_vns_spp"
    #: ``RpcServerUseAllProtseqs[Ex]`` binds every protocol sequence the host
    #: supports; no single protseq string is recovered, so it is modeled as this
    #: synthetic family and treated as network-reachable (the conservative case).
    ALL = "all"
    OTHER = "other"


class Reachability(enum.Enum):
    """Whether a protocol-sequence family is reachable from off the host."""

    LOCAL = "local"
    NETWORK = "network"
    UNKNOWN = "unknown"


class Exposure(enum.Enum):
    """How one interface is exposed over one transport, in a matrix cell."""

    #: The transport is local-only (ncalrpc): reachable only from the same host.
    LOCAL_ONLY = "local-only"
    #: The transport is network-capable, but the interface carries
    #: ``RPC_IF_ALLOW_LOCAL_ONLY``, so the runtime rejects non-local calls to it.
    LOCAL_ENFORCED = "local-enforced"
    #: The transport is network-capable and the interface does not restrict to
    #: local, so it answers remote callers.
    NETWORK_EXPOSED = "network-exposed"
    UNKNOWN = "unknown"


class Flag(enum.Enum):
    """A logic-contradiction flag, raised on a matrix cell or on the matrix.

    The first four are cell flags (they describe one interface over one
    transport); the last two are matrix-level flags (they describe the server's
    whole transport binding).
    """

    RAW_TCP_NO_ENDPOINT_ACL = "raw-tcp-no-endpoint-acl"
    NULL_SESSION_PIPE = "null-session-pipe"
    UNAUTHENTICATED_NETWORK = "unauthenticated-network"
    LOCAL_ONLY_CONTRADICTION = "local-only-contradiction"
    MULTIPLEXED_TRANSPORT = "multiplexed-transport"
    BINDS_ALL_PROTSEQS = "binds-all-protseqs"


#: Cell-level flags, in the order a report should list them.
CELL_FLAGS: Tuple[Flag, ...] = (
    Flag.RAW_TCP_NO_ENDPOINT_ACL,
    Flag.NULL_SESSION_PIPE,
    Flag.UNAUTHENTICATED_NETWORK,
    Flag.LOCAL_ONLY_CONTRADICTION,
)

#: Matrix-level flags, describing the whole transport binding.
MATRIX_FLAGS: Tuple[Flag, ...] = (
    Flag.MULTIPLEXED_TRANSPORT,
    Flag.BINDS_ALL_PROTSEQS,
)


@dataclass(frozen=True)
class Limits:
    """Hard caps that keep the analysis bounded on hostile or oversized input.

    ``max_cells`` bounds the rectangular grid (protocol sequences times
    interfaces) by count. Because a single cell can carry per-field text up to
    ``max_name_len`` (an endpoint, an interface label, an endpoint echoed inside
    a reason string), a count cap alone does not bound the serialized output:
    at the extreme, ``max_cells`` long-named cells would serialize to several
    gigabytes. ``max_output_bytes`` therefore bounds the whole rendered report
    independently, by estimating each row's worst-case byte cost and clamping the
    grid (recorded as a truncation, never dropped silently) so the dict
    :func:`~.report.report_to_dict` produces stays under it. The default is well
    under the suite's 256 MiB output ceiling, leaving headroom for the pretty
    printed (``indent=2``) export and the Markdown and plain-text renderings.
    """

    max_protseqs: int = 512
    max_interfaces: int = 8192
    max_flags_per_interface: int = 256
    max_name_len: int = 4096
    max_cells: int = 200000
    max_output_bytes: int = 128 * 1024 * 1024
    #: Entries an interface's IDL endpoint table (``endpoints``) may list.
    max_endpoints_per_interface: int = 256


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class Protseq:
    """One recovered ``RpcServerUseProtseq*`` binding."""

    index: int
    api: str
    family: ProtseqFamily
    raw: str
    endpoint: str
    has_endpoint: bool
    reachability: Reachability
    null_session: bool = False
    binds_all: bool = False
    interface_scoped: bool = False
    #: The input call site this row came from (an ``RpcServerUseAllProtseqsIf``
    #: call expanded over its interface's endpoint table yields several rows
    #: sharing one ``call_index``); ``-1`` means "same as ``index``".
    call_index: int = -1
    #: The call site's address as the caller gave it (``""`` when not supplied).
    address: str = ""
    #: Whether the call passed an endpoint security descriptor (presence only).
    security_descriptor: bool = False
    #: Why ``null_session`` holds: ``"declared"`` (the input's own
    #: ``null_session`` field) or the null-session profile name; ``""`` when false.
    null_session_basis: str = ""
    #: Whether the protocol sequence or endpoint came from the interface's IDL
    #: endpoint table rather than the call's own arguments.
    from_interface_table: bool = False
    #: For an ``RpcServerUse*If`` call that was not expanded from an IDL endpoint
    #: table: ``"not_supplied"`` (the input supplies no table at all) or
    #: ``"unresolved"`` (tables were supplied, but the call's interface reference
    #: names none of them). ``""`` otherwise.
    table_status: str = ""

    @property
    def source_call(self) -> int:
        """The index of the input call site this row was built from."""
        return self.index if self.call_index < 0 else self.call_index

    @property
    def protseq_recovered(self) -> bool:
        """Whether the row's protocol sequence is known (a recovered string, or a bind-all).

        Two rows whose protocol sequence was not recovered are not the same
        binding, so repeat detection and report grouping skip them.
        """
        return self.binds_all or bool(self.raw.strip())

    @property
    def network_capable(self) -> bool:
        """Whether a remote caller can reach this transport."""
        return self.reachability is Reachability.NETWORK


@dataclass(frozen=True)
class Interface:
    """One registered RPC interface and its ``RPC_IF_*`` flag inventory."""

    index: int
    uuid: str
    name: str
    flags: Tuple[str, ...]
    allow_local_only: bool
    secure_only: bool
    #: Whether a security callback is registered (presence only; never judged).
    security_callback: bool = False
    #: Whether an interface security descriptor is registered (presence only).
    security_descriptor: bool = False
    #: The registration's address as the caller gave it (``""`` when not supplied).
    address: str = ""
    #: The IDL ``[endpoint(...)]`` table as ``(protseq, endpoint)`` pairs (empty
    #: when the caller supplied none).
    endpoints: Tuple[Tuple[str, str], ...] = ()

    @property
    def label(self) -> str:
        """A short human label (name, else UUID, else the index)."""
        return self.name or self.uuid or f"interface {self.index}"


@dataclass(frozen=True)
class Cell:
    """The exposure of one interface over one transport."""

    protseq_index: int
    interface_index: int
    exposure: Exposure
    flags: Tuple[Flag, ...] = ()
    reasons: Tuple[str, ...] = ()
    #: Mitigating facts present in the input (a security callback, an interface
    #: or endpoint security descriptor). They never remove a flag: their
    #: presence is recorded, their strength is not evaluated.
    mitigations: Tuple[str, ...] = ()

    @property
    def is_flagged(self) -> bool:
        return bool(self.flags)


@dataclass(frozen=True)
class MatrixReport:
    """The full transport-to-interface exposure matrix for one server module."""

    module: str = ""
    protseqs: Tuple[Protseq, ...] = ()
    interfaces: Tuple[Interface, ...] = ()
    cells: Tuple[Cell, ...] = ()
    summary_flags: Tuple[Flag, ...] = ()
    warnings: Tuple[str, ...] = ()
    truncated: bool = False
    protseqs_seen: int = 0
    interfaces_seen: int = 0
    #: The null-session profile used for pipes without an explicit ``null_session``.
    null_session_profile: str = "legacy"
    #: Whether the input says the module registers server authentication info
    #: (``RpcServerRegisterAuthInfo``); recorded, not a mitigation by itself.
    auth_info_registered: bool = False

    @property
    def flagged_cells(self) -> Tuple[Cell, ...]:
        return tuple(cell for cell in self.cells if cell.is_flagged)

    @property
    def network_protseqs(self) -> Tuple[Protseq, ...]:
        return tuple(ps for ps in self.protseqs if ps.network_capable)

    @property
    def network_exposed_interfaces(self) -> Tuple[Interface, ...]:
        exposed = {
            cell.interface_index
            for cell in self.cells
            if cell.exposure is Exposure.NETWORK_EXPOSED
        }
        return tuple(iface for iface in self.interfaces if iface.index in exposed)
