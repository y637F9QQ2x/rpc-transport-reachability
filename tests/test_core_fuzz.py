"""Seeded fuzzing: the public surface returns a JSON-serializable dict or raises ParseError, never anything else.

The analyzer takes structured data, not bytes, so the fuzzer builds arbitrary
JSON-compatible values (and mutates a valid seed) and feeds them in. The only
tolerated failure is the plugin's own ParseError (LimitError is a subclass); any
other exception, a hang, or an unbounded result is a defect.
"""

from __future__ import annotations

import json
import random

from rpc_transport_reachability.core.errors import ParseError
from rpc_transport_reachability.core.interfaces import normalize_flag
from rpc_transport_reachability.core.matrix import build_matrix
from rpc_transport_reachability.core.model import Limits
from rpc_transport_reachability.core.protseq import classify_protseq, normalize_pipe_name
from rpc_transport_reachability.core.report import build_transport_matrix

MUTATIONS = 2500
_SMALL = Limits(max_protseqs=16, max_interfaces=16, max_flags_per_interface=8, max_name_len=256, max_cells=256)

_ATOMS = [
    None, True, False, 0, 1, -1, 7, 0x20, 0x28, 3.5, "", "ncacn_ip_tcp", "ncacn_np", "ncalrpc",
    "ncadg_ip_udp", "ncacn_http", "RpcServerUseProtseqEp", "RpcServerUseProtseqW", "RpcServerUseAllProtseqs",
    "RpcServerUseProtseqIf", "\\pipe\\lsarpc", "\\pipe\\private", "135", "RPC_IF_ALLOW_LOCAL_ONLY",
    "RPC_IF_ALLOW_SECURE_ONLY", "ALLOW_LOCAL_ONLY", "0x28", "self", "\n", "a|b", "A" * 300,
    # Oversized scalars that bypass json's literal guard on the orchestrator dict
    # path: a huge int, its negation, a huge hex-string int, and an over-length
    # plain string. The analyzer must fold or reject these, never crash str().
    10 ** 5000, -(10 ** 5000), "0x" + "f" * 5000, "A" * 20000,
    # Values for the optional fields: profiles, IDL endpoint strings, presence values.
    "legacy", "none", "domain-controller", "dc", "RpcServerUseAllProtseqsIf", "RpcServerUseProtseqIfW",
    "ncacn_np:[\\pipe\\x]", "ncalrpc:x", "D:(A;;GA;;;WD)", "c681d488", "0x401000",
]
_KEYS = ["module", "name", "use_protseq_calls", "interfaces", "api", "protseq", "endpoint", "reachability",
         "null_session", "interface_scoped", "uuid", "flags", "allow_local_only", "secure_only", "junk", "0",
         "interface", "endpoints", "address", "security_callback", "security_descriptor", "auth_info_registered",
         "null_session_profile", "protseq", "ep"]


def _value(rng: random.Random, depth: int):
    if depth <= 0 or rng.random() < 0.45:
        return rng.choice(_ATOMS)
    if rng.random() < 0.5:
        return [_value(rng, depth - 1) for _ in range(rng.randint(0, 4))]
    return {rng.choice(_KEYS): _value(rng, depth - 1) for _ in range(rng.randint(0, 4))}


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 6)):
        if not chars:
            break
        index = rng.randrange(len(chars))
        action = rng.random()
        if action < 0.4:
            chars[index] = rng.choice("{}[]\":,0917abctrunefls \\")
        elif action < 0.7:
            chars.insert(index, rng.choice("{}[]\":,0917abct "))
        else:
            chars.pop(index)
    return "".join(chars)


SEED = {
    "module": "efslsaext.dll",
    "use_protseq_calls": [
        {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_ip_tcp", "endpoint": "135"},
        {"api": "RpcServerUseProtseqEp", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"},
        {"api": "RpcServerUseProtseqEp", "protseq": "ncalrpc", "endpoint": "lsa"},
    ],
    "interfaces": [
        {"uuid": "c681d488", "name": "MS-EFSR"},
        {"uuid": "11111111", "name": "LocalThing", "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]},
    ],
}


def _check_result(result) -> None:
    assert isinstance(result, dict)
    text = json.dumps(result)  # must round-trip
    assert isinstance(json.loads(text), dict)
    assert len(result["cells"]) <= _SMALL.max_cells


def test_fuzz_random_values_only_raise_parse_error():
    rng = random.Random(0x7A17)
    for _ in range(MUTATIONS):
        candidate = _value(rng, depth=4)
        try:
            result = build_transport_matrix(candidate, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)


def test_fuzz_mutated_seed_json():
    rng = random.Random(0x6AD9E7)
    seed_text = json.dumps(SEED)
    checked = 0
    for _ in range(MUTATIONS):
        try:
            data = json.loads(_mutate(rng, seed_text))
        except ValueError:
            continue
        try:
            result = build_transport_matrix(data, limits=_SMALL)
        except ParseError:
            continue
        _check_result(result)
        checked += 1
    assert checked > 0


def test_fuzz_total_folders_never_raise():
    rng = random.Random(0x5111)
    for _ in range(MUTATIONS):
        atom = rng.choice(_ATOMS)
        # classify_protseq / normalize_pipe_name / normalize_flag are total folders.
        classify_protseq(atom)
        normalize_pipe_name(atom)
        normalize_flag(atom)


def test_deeply_nested_values_are_bounded():
    nested = {"use_protseq_calls": [{"api": {"deep": 1}, "protseq": ["x"], "endpoint": {"a": [1, 2]}}],
              "interfaces": [{"uuid": ["deep"], "name": {"k": "v"}, "flags": [["nested"]]}]}
    result = build_transport_matrix(nested, limits=_SMALL)
    assert isinstance(result, dict) and len(result["cells"]) == 1


def _structured_candidate(rng: random.Random) -> dict:
    """A well-shaped analysis exercising the IDL endpoint tables and the optional fields."""
    names = ["u0", "u1", "MS-EFSR", "missing"]
    interfaces = []
    for index in range(rng.randint(0, 5)):
        entry = {"uuid": names[index % 3], "name": rng.choice(names + [""])}
        if rng.random() < 0.7:
            entry["endpoints"] = [rng.choice([
                {"protseq": rng.choice(["ncacn_np", "ncalrpc", "ncacn_ip_tcp", "junk", ""]),
                 "endpoint": rng.choice(["\\pipe\\lsarpc", "x", "", "49700"])},
                rng.choice(["ncacn_np:[\\pipe\\samr]", "ncalrpc", ":", "ncacn_ip_tcp:[1]"]),
                rng.choice(_ATOMS),
            ]) for _ in range(rng.randint(0, 9))]
        for key in ("security_callback", "security_descriptor", "address", "flags"):
            if rng.random() < 0.3:
                entry[key] = rng.choice(_ATOMS)
        interfaces.append(entry)
    calls = []
    for _ in range(rng.randint(0, 6)):
        call = {"api": rng.choice(["RpcServerUseAllProtseqsIf", "RpcServerUseProtseqIfW", "RpcServerUseProtseqEp",
                                   "RpcServerUseAllProtseqs"]),
                "protseq": rng.choice(["ncacn_np", "ncalrpc", "ncacn_ip_tcp", "", "mystery"])}
        for key in ("interface", "endpoint", "reachability", "null_session", "address", "security_descriptor"):
            if rng.random() < 0.5:
                call[key] = rng.choice(names + list(_ATOMS[:12]))
        calls.append(call)
    analysis = {"use_protseq_calls": calls, "interfaces": interfaces}
    if rng.random() < 0.3:
        analysis["null_session_profile"] = rng.choice(["legacy", "none", "dc", "bogus", 7, None])
    if rng.random() < 0.3:
        analysis["auth_info_registered"] = rng.choice(_ATOMS[:12])
    return analysis


def test_fuzz_structured_tables_and_optional_fields():
    rng = random.Random(0x1D1E)
    checked = 0
    for _ in range(MUTATIONS):
        candidate = _structured_candidate(rng)
        try:
            result = build_transport_matrix(candidate, limits=_SMALL,
                                            null_session_profile=rng.choice([None, "none", "bogus"]))
        except ParseError:
            continue
        _check_result(result)
        assert len(result["protseqs"]) <= _SMALL.max_protseqs
        for row in result["protseqs"]:
            assert 0 <= row["call_index"] < len(candidate["use_protseq_calls"])
        checked += 1
    assert checked > MUTATIONS // 4
