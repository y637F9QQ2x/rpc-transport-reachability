# RPC Transport Reachability

RPC Transport Reachability turns a static recovery of a Windows RPC server's
transport bindings into a transport-to-interface exposure matrix. It crosses two
enumerations, supplied as JSON by any exporter that writes the input schema
below, and sets review flags on the cells:

1. the protocol sequences the server binds, recovered from its
   `RpcServerUseProtseq` / `RpcServerUseProtseqEp` / `RpcServerUseProtseqIf` /
   `RpcServerUseAllProtseqs` call sites and the recovered protocol-sequence and
   endpoint string arguments; and
2. the registered-interface inventory (UUID, name and the `RPC_IF_*` flags,
   including `RPC_IF_ALLOW_LOCAL_ONLY` and `RPC_IF_ALLOW_SECURE_ONLY`).

The join lists the interfaces that the supplied bindings and flags leave
reachable by remote callers. For every
transport-by-interface cell the plugin decides the exposure (local-only,
runtime-enforced local, network-exposed, or unknown when the protocol sequence
is missing or not recognized; see Exposure below) and sets these flags:

- `raw-tcp-no-endpoint-acl`: a network-exposed interface reachable over
  `ncacn_ip_tcp`, or over an `RpcServerUseAllProtseqs` bind-all, which the plugin
  treats as including TCP; TCP endpoints carry no endpoint ACL;
- `null-session-pipe`: a network-exposed interface over `ncacn_np` on a pipe
  treated as anonymously reachable (declared by the input, or by the selected
  null-session profile), where the interface is not secure-only. A secure-only
  interface on such a pipe is not flagged, but its cell states that
  `RPC_IF_ALLOW_SECURE_ONLY` does not block an anonymous NULL-session bind;
- `unauthenticated-network`: any network-exposed interface that does not require
  authentication. A registered security callback or interface security
  descriptor is listed in the cell's `mitigations` and reasons but does not
  clear the flag;
- `local-only-contradiction`: an interface left network-exposed although
  another interface in the same process carries `RPC_IF_ALLOW_LOCAL_ONLY`.

Two flags describe the whole matrix: `multiplexed-transport` when one network
transport carries more than one network-exposed interface, and
`binds-all-protseqs` when a call binds every protocol sequence.

The plugin reads only the supplied JSON and reports exposure. It does not parse
the binary or send RPC requests, so it runs offline on every platform Binary
Ninja supports (Windows, Linux and macOS).

## Installation

Install from the Binary Ninja Extension Manager (Plugins > Manage Extensions),
or clone this repository into your user plugins folder:

- Linux: `~/.binaryninja/plugins`
- macOS: `~/Library/Application Support/Binary Ninja/plugins`
- Windows: `%APPDATA%\Binary Ninja\plugins`

The plugin has no runtime dependencies beyond Binary Ninja and the Python
standard library.

## Input format

The plugin consumes one server module as a JSON object, produced by any exporter
that writes the schema below (for example from Binary Ninja call-site and
string-argument recovery):

```json
{
  "module": "example-server.dll",
  "use_protseq_calls": [
    {"api": "RpcServerUseProtseqW", "protseq": "ncacn_ip_tcp", "address": "0x180012a4c"},
    {"api": "RpcServerUseProtseqEpW", "protseq": "ncacn_np", "endpoint": "\\pipe\\lsarpc"},
    {"api": "RpcServerUseProtseqEpW", "protseq": "ncalrpc", "endpoint": "examplelrpc"}
  ],
  "interfaces": [
    {"uuid": "c681d488-d850-11d0-8c52-00c04fd90f7e", "name": "MS-EFSR"},
    {"uuid": "11111111-2222-3333-4444-555555555555", "name": "LocalThing",
     "flags": ["RPC_IF_ALLOW_LOCAL_ONLY"]}
  ]
}
```

Top level:

| Field (aliases) | Meaning |
| --- | --- |
| `module` (`name`, `binary`) | the server module name, shown in the report |
| `use_protseq_calls` | list of call sites, below |
| `interfaces` | list of registered interfaces, below |
| `null_session_profile` | optional: `legacy`, `domain-controller` or `none`; overrides the setting |
| `auth_info_registered` | optional: the module calls `RpcServerRegisterAuthInfo` (recorded, not a mitigation) |

Per call site:

| Field (aliases) | Meaning |
| --- | --- |
| `api` (`name`) | the function name, e.g. `RpcServerUseProtseqEpW` (decorations such as `__imp_` or `@16` are accepted) |
| `protseq` (`protocol_sequence`) | the protocol-sequence string argument; `RpcServerUseAllProtseqs*` carries none |
| `endpoint` (`ep`) | the endpoint string argument |
| `interface` (`interface_uuid`, `uuid`) | optional: the UUID or name of the interface an `RpcServerUse*If` call passes |
| `null_session` | optional boolean: whether the pipe is anonymously reachable (wins over the profile) |
| `interface_scoped` | optional boolean: treat the call as an `If` variant |
| `reachability` | optional override: `local`, `network` or `unknown`; any other value is ignored with a warning |
| `security_descriptor` | optional: the call passes an endpoint security descriptor (presence only, not evaluated) |
| `address` | optional: the call-site address (integer or text), shown in the report (a value too long to render is ignored with a warning) |

Per interface:

| Field (aliases) | Meaning |
| --- | --- |
| `uuid` (`uuid_str`, `iid`) | the interface UUID |
| `name` (`interface`) | an optional display name |
| `flags` | the `RPC_IF_*` registration flags: a list of names, an integer bit word, or an OR-expression string; `null` (not recovered) is read as no flags and named in a warning |
| `allow_local_only`, `secure_only` | optional booleans that override the flag list |
| `security_callback` | optional: a security callback is registered (boolean, name or address; presence only) |
| `security_descriptor` | optional: an interface security descriptor is registered (`RpcServerRegisterIf3`; presence only) |
| `endpoints` | optional IDL `[endpoint(...)]` table: `[{"protseq": ..., "endpoint": ...}]` or `"ncacn_np:[\\pipe\\x]"` strings; at most 256 entries per interface are used (a longer table is cut with a warning), and a value that is not such a list is ignored with a warning |
| `address` | optional: the registration address, carried into the JSON (a value too long to render is ignored with a warning) |

`flags` are the `RPC_IF_*` flags passed to `RpcServerRegisterIf*`. They are not
the `RPC_SERVER_INTERFACE.Flags` field of the interface structure (for example
`0x04000000`, where bit `0x1` is `RPC_INTERFACE_HAS_PIPES`) that an interface
inventory such as RPC Interface Inventory reports: feeding that field in as
`flags` would misread bit `0x1` as `RPC_IF_AUTOLISTEN`.

`RpcServerUseAllProtseqsIf` binds the protocol sequences and endpoints the
interface specification declares. When the call names its `interface` and that
interface supplies `endpoints`, the call is expanded into one transport row per
declared entry; otherwise it is modeled as a bind-all and its cells say
"IDL-declared protseq set not supplied", or, when tables are supplied but the
reference matches none of them, "interface reference not resolved to a supplied
IDL endpoint table" (with a warning). The reference is matched case-insensitively
against the UUID or name, with or without braces. `RpcServerUseProtseqIf` without an
`endpoint` takes the endpoint the table declares for its protocol sequence.

When `null_session` is absent, a named pipe is treated as anonymously reachable
when its base name is in the selected null-session profile: `legacy` (the
default; a fixed list of 17 pipe names drawn from NT-era null-session guidance:
`netlogon`, `lsarpc`, `samr`, `browser`, `srvsvc`, `wkssvc`, `spoolss`,
`epmapper`, `netdfs`, `atsvc`, `eventlog`, `ntsvcs`, `scerpc`, `winreg`,
`llsrpc`, `comnap` and `comnode`; it is not a copy of any one Windows release's
default `NullSessionPipes` value, and pipes such as `trkwks`, `trksvr`,
`locator` and `sql\query` are not in it), `domain-controller` (`netlogon`,
`lsarpc` and `samr`) or `none` (a stock Windows 10/11 or member server, whose
`NullSessionPipes` is empty and `RestrictNullSessAccess` is 1). The cell reason
names the profile that applied.

## Usage

Run the commands from the `Plugins > RPC Transport Reachability` menu:

- `Plugins > RPC Transport Reachability > Build Transport-To-Interface Matrix...`
  loads an exported analysis JSON file and shows the exposure matrix.
- `Plugins > RPC Transport Reachability > Build Transport Matrix from View Metadata`
  builds the matrix from the analysis JSON stored in this view's metadata under
  `rpc_transport_reachability.analysis`, where an exporter can write it. A value
  that is not valid JSON or not a JSON object is reported as an error.
- `Plugins > RPC Transport Reachability > Export Transport Matrix...`
  loads an analysis JSON file and writes the full matrix as JSON.

Each report lists the flagged and network-exposed cells first and gives, per
cell, the transport, endpoint, interface, exposure and flags (and the call-site
address when the input has one). Rows that repeat an earlier transport,
endpoint, interface and result are grouped as `(xN)`, and a warning names the
repeated bindings. A compact interface-by-transport pivot follows the table
when there are at most 12 transports. The report window lists at most 5000
rows and says how many more cells it left out; the JSON export always holds the
full matrix.

### Exposure

| Exposure | Meaning |
| --- | --- |
| `network-exposed` | a network transport reaches this interface from off the host |
| `local-enforced` | network transport bound, but `RPC_IF_ALLOW_LOCAL_ONLY` makes the runtime reject remote calls |
| `local-only` | the transport is local (`ncalrpc`) |
| `unknown` | the protocol sequence is missing or not recognized, so reachability is undetermined |

## Settings

Settings live under `Settings > RPC Transport Reachability`:

| Key | Title |
| --- | --- |
| `rpc_transport_reachability.showReport` | Show report |
| `rpc_transport_reachability.includeCleanCells` | Include non-exposed cells |
| `rpc_transport_reachability.nullSessionProfile` | Null-session profile |

## Limitations

- Every row is only as accurate as the supplied call sites, sliced
  protocol-sequence and endpoint strings and interface flags, which the plugin
  takes as given. The plugin ships without an exporter. A value the exporter
  could not resolve becomes whatever it writes. An endpoint taken from a table
  inside a loop arrives as one row with an empty endpoint, an endpoint security
  descriptor passed through a stack slot arrives as absent, and `flags: null`
  is read as an empty flag set (with a warning). A cell can then come out
  network-exposed when the real registration is local-only or secure-only.
- `RPC_IF_ALLOW_LOCAL_ONLY` is read as the runtime enforcing local-only reach;
  an interface that is reachable through a different code path is out of scope.
- The null-session check uses the selected profile's pipe names; a
  deployment's actual `NullSessionPipes` configuration can differ, and the
  `legacy` list both includes pipes (for example `srvsvc`) and omits pipes (for
  example `trkwks`) relative to documented defaults. Supply `null_session` per
  call site to be exact.
- `local-only-contradiction` is computed per process: it fires on every
  network-exposed interface whenever any sibling interface is local-only. It
  does not know which interfaces are network-facing by design (for example
  `lsarpc` beside local-only interfaces in `lsasrv.dll`), so treat it as a hint
  to review, not as evidence of a registration mistake.
- The matrix mostly restates what the call sites and flags already show; its
  added value is the per-interface split (local-only, secure-only, flagged) on a
  shared transport. On modules whose only bindings are `ncalrpc` every cell is
  `local-only`.
- `RPC_IF_ALLOW_SECURE_ONLY` only requires an authentication level above NONE;
  Microsoft Learn states it still lets clients through on the NULL session. A
  secure-only interface on an anonymously reachable pipe is therefore not
  flagged `null-session-pipe`, but its cell reason says it is not blocked.
- Security callbacks and interface or endpoint security descriptors are
  recorded by presence only; their logic and ACLs are not evaluated.
- `RpcServerUseAllProtseqs` is modeled conservatively as a network-reachable
  bind-all; the exact per-host set of transports it opens is not enumerated.
  `RpcServerUseAllProtseqsIf` is modeled the same way unless the interface's
  IDL endpoint table is supplied.
- `multiplexed-transport` is a matrix-level summary, not a per-server defect: it
  follows the documented RPC default that every registered interface is
  reachable over any registered endpoint.
- Measured on 16 Windows service modules (7 and 9 in two file sets), with input
  built from Binary Ninja analysis facts and checked against the code: 62 of 64
  and 23 of 23 cells were right. The two wrong cells came from the `legacy` pipe
  list and from unresolved flags (both described above). The network-exposed
  rows were well-known public interfaces, and plain strings already point to the
  same modules. The `null-session-pipe` flag, bind-all and IDL endpoint tables
  did not occur in those files, and the plugin's commands have not been run
  inside Binary Ninja on a real file; only the pure core was exercised.

## Prior art

This plugin computes a static, no-execution transport-to-interface exposure
matrix. The tools below address nearby problems; they are credited here and no
code is taken from any of them.

- NtObjectManager / sandbox-attacksurface-analysis-tools
  (https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools,
  James Forshaw / Google Project Zero, Apache-2.0) parses RPC servers from PE
  files and, with `Get-RpcEndpoint`, lists endpoints and filters by protocol
  sequence, resolving the interface-to-transport correlation at runtime or
  through the endpoint mapper. This plugin works from statically recovered
  `RpcServerUseProtseq*` call sites and presents the result as an exposure
  matrix.
- RpcView (https://github.com/silverf0x/RpcView, J-M Borello, J Boutet,
  J Bouetard, Y Girardin, GPL-3.0) reads the endpoint array from a running
  process and lists interfaces per endpoint, as a runtime Windows explorer.
  This plugin works statically and offline and presents a matrix.
- RPC Investigator (https://github.com/trailofbits/RpcInvestigator,
  Trail of Bits and Aaron LeMasters, Apache-2.0) is a Windows GUI over
  NtObjectManager that lists RPC servers and endpoints from PE files and
  processes, using that project's endpoint handling. This plugin adds a static
  exposure matrix over supplied call-site data.
- RPC Toolkit (https://github.com/akamai/akamai-security-research, Akamai,
  Apache-2.0) scrapes interface registration and the security callback from PE
  files, modeling interface registration and the callback. This plugin focuses
  on the protocol-sequence bindings and crosses them with the interfaces.

Concept lineage, credited as public research: the Microsoft "Null Sessions" and
"Specifying Endpoints" documentation, CVE-2005-2150 (the documented RPC default
that every interface in a process is reachable through any open endpoint), and
Haidar Kabibo's POC2024 talk on forgotten null sessions and MS-RPC interfaces.

No code from these projects is used; this implementation follows the public
Windows SDK (`rpcdce.h`) and Microsoft Learn documentation and consumes only the
analysis facts the caller supplies.
This project is not affiliated with or endorsed by any of them.

## Development

Run the tests as `.github/workflows/ci.yml` defines them, under CPython 3.10 to 3.13:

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
| `RPC_TRANSPORT_REACHABILITY_PERF` | gates wall-clock timing assertions so shared CI runners do not fail on timing; no test has such an assertion today, so setting it has no effect |

## License

MIT. Third-party material kept in this repository, each under its own notice:

- `.github/workflows/release.yml` is copied unmodified from the Binary Ninja
  sample plugin (`Vector35/sample_plugin`, MIT); see `.github/PROVENANCE.md`.
- `tests/fake_binaryninja/` is a small stand-in for the Binary Ninja Python API
  (`Vector35/binaryninja-api`, MIT); see `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
