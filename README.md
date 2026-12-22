# RPC Transport Reachability

RPC Transport Reachability turns a static recovery of a Windows RPC server's
transport bindings into a transport-to-interface exposure matrix. It crosses two
enumerations the research workflow exports from Binary Ninja and raises a logic
flag on each contradiction:

1. the protocol sequences the server binds, recovered from its
   `RpcServerUseProtseq` / `RpcServerUseProtseqEp` / `RpcServerUseProtseqIf` /
   `RpcServerUseAllProtseqs` call sites and the backward-sliced protocol-sequence
   and endpoint string arguments; and
2. the registered-interface inventory (UUID, name and the `RPC_IF_*` flags,
   including `RPC_IF_ALLOW_LOCAL_ONLY` and `RPC_IF_ALLOW_SECURE_ONLY`).

Neither enumeration alone shows the bug. A single bound protocol sequence is a
fact; a single interface flag is a fact. Only the join reveals that an interface
the developer meant to keep local is answering remote callers. For every
transport-by-interface cell the plugin decides the exposure (local-only,
runtime-enforced local, or network-exposed) and flags:

- `raw-tcp-no-endpoint-acl`: a network-exposed interface reachable over
  `ncacn_ip_tcp` or over an `RpcServerUseAllProtseqs` bind-all, whose endpoints
  carry no endpoint ACL;
- `null-session-pipe`: a network-exposed interface over `ncacn_np` on a pipe
  known to be anonymously reachable, where the interface is not secure-only;
- `unauthenticated-network`: any network-exposed interface that does not require
  authentication;
- `local-only-contradiction`: an interface left network-exposed although the
  same process marks another interface `RPC_IF_ALLOW_LOCAL_ONLY`, so the server
  author demonstrably knew to keep surfaces local.

At the matrix level it summarises `multiplexed-transport` (one network transport
carries several interfaces, the documented RPC default that every registered
interface is reachable over any registered endpoint) and `binds-all-protseqs`.

The analysis is detection only. It enumerates exposure and emits no exploit or
request. It parses no bytes: it consumes the analysis data the caller supplies,
so it runs offline on any platform.

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions),
or clone this repository into your user plugins folder:

- Linux: `~/.binaryninja/plugins`
- macOS: `~/Library/Application Support/Binary Ninja/plugins`
- Windows: `%APPDATA%\Binary Ninja\plugins`

The plugin has no runtime dependencies beyond Binary Ninja and the Python
standard library.

## Input format

The plugin consumes one server module as a JSON object (the structured export of
the research workflow's Binary Ninja analysis):

```json
{
  "module": "efslsaext.dll",
  "use_protseq_calls": [
    {"api": "RpcServerUseProtseqEpW", "protseq": "ncacn_ip_tcp", "endpoint": "135"},
    {"api": "RpcServerUseProtseqEpW", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"},
    {"api": "RpcServerUseProtseqW", "protseq": "ncalrpc", "endpoint": "lsasspirpc"}
  ],
  "interfaces": [
    {"uuid": "c681d488-d850-11d0-8c52-00c04fd90f7e", "name": "MS-EFSR"},
    {"uuid": "11111111-2222-3333-4444-555555555555", "name": "LocalThing",
     "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]}
  ]
}
```

Per call site, `api` is the function name and `protseq` / `endpoint` are the
sliced string arguments; `RpcServerUseAllProtseqs` carries no `protseq`. A
`null_session` boolean, an `interface_scoped` boolean and a `reachability`
override are optional. Per interface, `flags` may be a list of `RPC_IF_*` names
or an integer bit word, and `allow_local_only` / `secure_only` booleans override
the flag list. When `null_session` is absent, a named pipe is treated as
anonymously reachable only when its base name is one of the well-known
null-session pipes.

## Usage

Run the commands from the `Plugins > RPC Transport Reachability` menu:

- `Plugins > RPC Transport Reachability > Build Transport-To-Interface Matrix...`
  loads an exported analysis JSON file and shows the exposure matrix.
- `Plugins > RPC Transport Reachability > Build Transport Matrix from View Metadata`
  analyzes analysis data stored in this view's metadata (under
  `rpc_transport_reachability.analysis`), which the research workflow can write.
- `Plugins > RPC Transport Reachability > Export Transport Matrix...`
  loads an analysis JSON file and writes the full matrix as JSON.

Each report lists the flagged and network-exposed cells first and gives, per
cell, the transport, endpoint, interface, exposure and flags.

### Exposure

| Exposure | Meaning |
| --- | --- |
| `network-exposed` | a network transport reaches this interface from off the host |
| `local-enforced` | network transport bound, but `RPC_IF_ALLOW_LOCAL_ONLY` makes the runtime reject remote calls |
| `local-only` | the transport is local (`ncalrpc`) |
| `unknown` | the protocol sequence was not recognized, so reachability is undetermined |

## Settings

Settings live under `Settings > RPC Transport Reachability`:

| Key | Title |
| --- | --- |
| `rpc_transport_reachability.showReport` | Show report |
| `rpc_transport_reachability.includeCleanCells` | Include non-exposed cells |

## Limitations

- The quality of a row depends on the accuracy of the supplied analysis: the
  recovered call sites, the sliced protocol-sequence and endpoint strings and
  the interface flags are all taken as given. The plugin composes those facts,
  it does not recover them from the binary.
- `RPC_IF_ALLOW_LOCAL_ONLY` is read as the runtime enforcing local-only reach;
  an interface that is reachable through a different code path is out of scope.
- The null-session judgement uses a built-in list of well-known anonymously
  reachable pipe names; a deployment's actual `NullSessionPipes` configuration
  can differ. Supply `null_session` per call site to be exact.
- `RpcServerUseAllProtseqs` is modeled conservatively as a network-reachable
  bind-all; the exact per-host set of transports it opens is not enumerated.
- The `multiplexed-transport` summary restates a documented default of the RPC
  runtime, not a per-server defect; it is meaningful as the exposure consequence
  of binding a network transport, which is why it is a summary note.

## Prior art

This plugin computes a static, no-execution transport-to-interface exposure
matrix. The tools below address nearby problems; they are credited here and no
code is taken from any of them.

- NtObjectManager / sandbox-attacksurface-analysis-tools
  (https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools,
  James Forshaw / Google Project Zero, Apache-2.0) parses RPC servers from PE
  files and, with `Get-RpcEndpoint`, lists endpoints and filters by protocol
  sequence. The interface-to-transport correlation is resolved at runtime or
  through the endpoint mapper, not by statically recovering the
  `RpcServerUseProtseq*` call sites from the server's code, and it emits no
  exposure matrix.
- RpcView (https://github.com/silverf0x/RpcView, J-M Borello, J Boutet,
  J Bouetard, Y Girardin, GPL-3.0) reads the endpoint array from a running
  process and lists interfaces per endpoint. It is a runtime Windows explorer;
  this plugin is static and offline and builds a matrix.
- RPC Investigator (https://github.com/trailofbits/RpcInvestigator,
  Trail of Bits and Aaron LeMasters, Apache-2.0) is a Windows GUI over
  NtObjectManager that lists RPC servers and endpoints from PE files and
  processes. It inherits that project's endpoint handling and emits no static
  exposure matrix.
- RPC Toolkit (https://github.com/akamai/akamai-security-research, Akamai,
  Apache-2.0) scrapes interface registration and the security callback from PE
  files. It models registration and the callback, not the protocol-sequence
  bindings, and builds no transport matrix.

Concept lineage, credited as public research: the Microsoft "Null Sessions" and
"Specifying Endpoints" documentation, CVE-2005-2150 (the documented RPC default
that every interface in a process is reachable through any open endpoint), and
Haidar Kabibo's POC2024 talk on forgotten null sessions and MS-RPC interfaces.

No code from these projects is used; this implementation follows the public
Windows SDK (`rpcdce.h`) and Microsoft Learn documentation and consumes only the
analysis facts the caller supplies.
This project is not affiliated with or endorsed by any of them.

## Development

Run the tests the way CI does, under CPython 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The core is pure standard-library Python with no Binary Ninja dependency; the
tests run against a small stand-in for the Binary Ninja API in
`tests/fake_binaryninja/`.

Opt-in environment variables for the tests:

| Variable | Effect |
| --- | --- |
| `BN_INSTALL_DIR` | path to a Binary Ninja installation, so `tests/test_api_conformance.py` can check the API surface instead of skipping |
| `RPC_TRANSPORT_REACHABILITY_PERF` | reserved for opt-in wall-clock timing assertions; the suite has none today, so setting it changes nothing (any future timing check stays behind it so shared CI runners do not fail on timing) |

## License

MIT. Third-party material kept in this repository, each under its own notice:

- `.github/workflows/release.yml` is copied unmodified from the Binary Ninja
  sample plugin (`Vector35/sample_plugin`, MIT); see `.github/PROVENANCE.md`.
- `tests/fake_binaryninja/` is a small stand-in for the Binary Ninja Python API
  (`Vector35/binaryninja-api`, MIT); see `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
