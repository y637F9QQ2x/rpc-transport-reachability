<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# rpc-transport-reachability: measurement record (released 1.0.2, set A)

## What was run

- Released source: `git archive 1.0.2` exported to `bn-measure/_released/rpc-transport-reachability` (plugin.json version 1.0.2).
- Orchestrator status (`runs/factsA/_tools/orch_status.py`, plugins root `bn-measure/_released`, run under the bn-orchestrator-mcp venv):
  row `rpc-transport-reachability`: version 1.0.2, location `bn-measure/_released/rpc-transport-reachability`, released_copy true, binaryninja_imported false.
  Saved to `bn-measure/runs/setA/orch_status_rpc-transport-reachability.json`. Every plugin output row also records `plugin_file` under `_released/`.
- Route A was not run. The plugin never reads bytes. Its only input is an analysis JSON, and recon gives the route as B. No `answers/.../A/` exists.
- Route B: a local extractor script (`build.py`) turned the BN facts into one input for each file. Call-site args came from the HLIL text in `subjects`, and RegisterIf args from `rpc_interfaces.registration_sites`. When HLIL was missing or symbolic (lsasrv, trkwks), a capstone linear decode from the function start filled the gap. `oracle.py` ran on the same facts, and the plugin input was built from the oracle's PE-dereferenced strings and GUIDs, so both sides see identical facts.
  - Plugin rows: `bn-measure/runs/setA/rpc-transport-reachability/B/<name>.json`
  - Answer key: `bn-measure/answers/rpc-transport-reachability/B/<name>.json`
- Files without facts in runs/factsA were not run: combase.dll, SenseNAS.exe, samsrv.dll, termsrv.dll, ttdrecord.dll. ttdrecord was the only file with `RpcServerUseAllProtseqsIf`, so binds-all and raw-tcp were never exercised.

## Files used

| file | sha256 | sites (oracle census = facts) | cells | plugin wall s (incl. python start) |
| --- | --- | --- | --- | --- |
| appinfo.dll | 0a2256ce353e737f12fb6fa256dc929e97df011b246429363c7b075f67d958c5 | 9/9 | 14 | 0.12 |
| StorSvc.dll | 6be92ca57e2fdb7b070a5d64b81a28e014c61d0b97613b51043ab77fb3705f16 | 3/3 | 2 | 0.21 |
| XblGameSave.dll | 9d2eacbc8fd2e43fdd2b680804a7aca3da5f22fc98ef9436601d5aa8c159bfd3 | 2/2 | 1 | 0.16 |
| embeddedmodesvc.dll | f4b8a5dbe2dc04261b085e9d7a7dc8739756cd8ad55c9a778d919384d4063ce7 | 2/2 | 1 | 0.13 |
| srvsvc.dll | b0a8ea88f1a43a41dfd544c2aeaa5048e0731121f5d8dea119ab89e2a99b2316 | 6/6 | 9 | 0.13 |
| trkwks.dll | 0822558b8a449fe60db4fbd706975e9a314464de991118639e72e6687310d15d | 3/3 | 2 | 0.14 |
| lsasrv.dll | 2e8938ae50bd85a6047aa3ac9a4ae1554a90c59598ae96598d0a67464e3f3fe0 | 15/15 | 35 | 0.12 |

Every file ran to completion without a crash, hang or truncation. cells_analyzed equals protseqs times interfaces on every file. The single warning (srvsvc: a repeated ncalrpc binding is counted again) matches the documented behaviour.

## Fidelity of facts versus bytes

- Every HLIL string argument was compared with the UTF-16 string at the capstone-resolved `lea` target: 10 of 10 matched (ncalrpc, ncacn_np, `\PIPE\srvsvc`, `AppInfoSandboxLaunch`).
- lsasrv had no HLIL for its RPC sites, so every arg came from capstone. 14 of 14 flag and ifspec checks agreed with the facts' registration_sites.
- The mismatches were all cases where the resolver could not decode a computed value, for example `lea r9d,[rax+0x29]` in appinfo. None of them contradicted the facts.
- Gaps in the facts:
  1. trkwks `RpcServerRegisterIfEx` flags are "undetermined" (r9_1). Decoding `CRpcServer::Initialize` and its caller at 0x18000ac91 with capstone gives flags = `(rdi==0)`, so 0 or 1 (AUTOLISTEN at most). Neither LOCAL_ONLY nor SECURE_ONLY is set.
  2. StorSvc 0x18003e491 flags are undetermined. The cell is ncalrpc, so this does not matter.
- Extraction limits:
  1. lsasrv 0x1800b71d2 is `RpcServerUseProtseqEpW(ncalrpc, ..., table[rbx])` in a loop over 4 endpoints. It becomes one row with an empty endpoint.
  2. lsasrv 0x1800b6f15 passes its SD from a stack slot (`r9=[rbp-1]`), so endpoint-security-descriptor presence is unknown and is reported as absent.

## M5: match to the answer key (route B)

- All rows: 62/64 right (96.9%).
- By exposure kind:
  - local-only: 53/53
  - local-enforced: 6/6
  - network-exposed: 3/4
  - unknown: 0/1
- Highest-severity rows (flagged / network-exposed): 3/5 right (60%).
- Required places (answer-key network-exposed cells): 4/4 found. Required call sites: 40/40 present (facts = census).
- Documented cases were not measured (0/0) because there is no spec.json or documented-case list.
- Undecided share: plugin 0/64; answer key 1/64.

Wrong rows:

1. srvsvc.dll cell (2,2): ncacn_np `\PIPE\srvsvc` x 4b324fc8 (flags 0x91, callback).
   - Plugin: network-exposed [null-session-pipe, unauthenticated-network, local-only-contradiction].
   - The answer key has the same row without null-session-pipe.
   - Cause: the plugin's `legacy` list includes srvsvc, which is not in the oracle's NullSessionPipes default list.
2. trkwks.dll cell (0,0): ncacn_np `\pipe\trkwks` x 300f3532 (flags unresolved in facts).
   - Plugin: network-exposed [unauthenticated-network]. The answer key says unknown.
   - The plugin reads `flags: null` as an empty flag set and gives no warning. The bytes show flags of 0 or 1, so the exposure happens to be right. Under the real legacy default list, which contains TrkWks, the row still lacks null-session-pipe, because the plugin's 17-pipe list omits trkwks, trksvr, locator and sql\query.

## Blind judgement from bytes/facts (all 64 rows, fixed order: file, protseq_index, interface_index)

- 53 local-only rows: right. Each one's protseq string was confirmed ncalrpc from bytes, and every registration exists.
- 6 local-enforced rows: right. Constants 0xa9 and 0x29 x3 (lsasrv) and 0xb1 and 0xa1 (srvsvc) were confirmed by decode, and all contain 0x20.
- 3 lsasrv network-exposed rows on `\pipe\lsass` (0x91 lsarpc, 0x49 secure-only, 0x1 dssetup): exposure and flags right per the definitions.
- srvsvc network-exposed row: the exposure is right. The null-session-pipe flag comes from a profile assumption that does not match the documented default list.
- trkwks: exposure right by bytes, but the flag set is incomplete under legacy (null-session-pipe missing).
- Result from bytes: 62/64 right. Flagged rows: 3/5.
- Both the plugin and the key leave `\pipe\lsass` unflagged, although it is the target of the lsarpc/samr/netlogon aliases and a legacy null-session view would flag it.

## Auditor read of the top 20 (plugin order: network-exposed, then local-enforced, then local-only)

- 5 of 20 are worth a follow-up: lsarpc and dssetup over `\pipe\lsass`, afc07e2e over `\pipe\lsass` (secure-only), srvsvc over `\PIPE\srvsvc`, and trkwks over `\pipe\trkwks`. All are well-known public interfaces.
- The other 15 are local rows and carry no signal.
- Plain strings (`ncacn_np` plus a pipe name exist only in lsasrv, srvsvc and trkwks) point to the same three modules as fast. The plugin adds the per-interface local-only/secure-only split on a shared pipe. That split depends entirely on the extractor, and the plugin ships without one.
- local-only-contradiction fired on 4 rows (lsasrv 3, srvsvc 1). All 4 are interfaces that are network-facing by design, so none points to a developer intent error.

## Pass/fail per criterion

| criterion | result |
| --- | --- |
| >=95% right, highest-severity rows | FAIL: 3/5 (60%) |
| >=85% right, all rows | PASS: 62/64 (96.9%) |
| >=85% required places | PASS: 4/4 network cells, 40/40 sites |
| >=80% documented cases | not measured (no documented-case list) |
| no crash/hang/silent-cut/wrong-count | FAIL (silent): `flags: null` (unresolved) is read as an empty flag set with no warning and no unknown exposure (trkwks); there was no crash, hang or cut, and counts are consistent |
| >=5 of top-20 worth following, shows something plain views do not | borderline PASS: 5/20; the gain is only the per-interface flag split |
| README/plugin.json sentences true on real files | FAIL, see below |

README sentences that are false on these files:

- "`legacy` (the default; the NT-era `NullSessionPipes` list of 17 pipes such as lsarpc, samr, spoolss and winreg)". The shipped list differs from the documented default. It omits TrkWks, TrkSvr, LOCATOR and SQL\QUERY and adds srvsvc, wkssvc, netdfs, atsvc, eventlog, ntsvcs and scerpc. This caused wrong rows on srvsvc.dll and trkwks.dll. The default list was taken from published Windows security guidance and was not re-checked online in this run.
- "The join finds interfaces that the developer meant to keep local but that answer remote callers". local-only-contradiction fires module-wide. On lsasrv (lsarpc, dssetup) and srvsvc the 4 rows it marks are interfaces that are network-facing by design.

The overall set A result is FAIL because of the 60% highest-severity accuracy, the silent unresolved-flag assumption and the README null-session list claim. The weak point is not on the known weak-point list (N/A).

## Set B decision

Independent deciding judge, held-out set B. Nothing here was taken from the fix author's claims.

### Versions

- RELEASED: `git archive 1.0.2` exported to `bn-measure/_decideB/rpc-transport-reachability/released` (`__version__` 1.0.2).
- FIXED: the workspace checkout `suite/rpc-transport-reachability` at HEAD 4a51718 ("Warn when interface flags are null and correct null-session list wording"; `__version__` still 1.0.2).
- Code diff 1.0.2..HEAD: `core/interfaces.py` adds a warning when `flags` is explicitly null. `core/protseq.py` and `core/matrix.py` change only comments and docstrings. `DEFAULT_NULL_SESSION_PIPES` is unchanged. README and plugin.json longdescription wording also changed.
- Both cores were run in-process (`build_transport_matrix`). After every run, `'binaryninja' in sys.modules` was False. Neither core imports binaryninja (checked by grep).

### Method

- Route A does not apply, as on set A.
- Route B: the inputs were built from `runs/factsB/<name>.json`.
  - Call-site census: frozen `oracle.py` `census()`, which uses pefile, capstone and the IAT.
  - UseProtseq args: HLIL text at the site. Where HLIL was missing (AppXDeploymentServer 0x1801f5fd0, schedsvc 0x18007fa9e and 0x18007fb94), a capstone register track from the function start filled them.
  - RegisterIf args: `rpc_interfaces.registration_sites`.
- The answer key is the frozen `oracle.py` `build()` (profile legacy) on those facts, fed with the same protseqs and interfaces as the plugin.
- Extractor and runners are local helper scripts (`buildB.py`, `runplug.py`, `cmp.py`). Outputs:
  - Facts, key and analysis inputs: `bn-measure/_decideB/rpc-transport-reachability/work/`
  - Plugin rows: `.../released_rows/` and `.../fixed_rows/`
- Fidelity checks:
  - HLIL string args against UTF-16/ASCII strings at the capstone `lea` targets: 13/13 match.
  - RegisterIf flags, constant in the facts, against a capstone r9 track: 7/7 match. The schedsvc 0x18007c4cd value-set 0x9 was confirmed by hand (`lea r9d,[rbx+9]` on the ebx==0 path).
  - Not confirmed from bytes: the value-set flags for appidsvc (0x29), bthserv (0x1) and sysmain (0x9). All three are ncalrpc-only, so exposure does not depend on them.
- Oracle artifact: in IntelIHVRouter16 24.12070.0.1 the census counts the delay-load thunks 0x18006d612 (`jmp [UseProtseqEpW slot]`) and 0x18006d624 (`jmp [RegisterIf3 slot]`) as call sites. They give one transport with a null protseq and one interface with a null uuid and null flags, which adds 2 unknown cells and 1 local-only cell. The oracle was kept frozen and the same rows were fed to the plugin.

### Files used (set B selection, 12 files)

| file | version | sha256 | run | sites | cells |
| --- | --- | --- | --- | --- | --- |
| appidsvc.dll | 10.0.26100.8457 | 0505c43da0a303f6c5a4b0f48727744a7f55d8ab88adf54c7350d6ef75cfe0f6 | yes | 2 | 1 |
| AppXDeploymentServer.dll | 10.0.26100.10248 | 91748a71fbec53f17e16402326085d9a4fcd250eafdf29a2184ccfdbd73c4e2d | yes | 3 | 2 |
| bthserv.dll | 10.0.26100.10068 | fb54b90661225d5c811ac9e600eef066a524bac4a3405e06a9fddd7d01eea52a | yes | 3 | 1 |
| IntelIHVRouter16.dll | 23.12160.0.1 | 9b2eeadf3c2c2a515394cbe438d2c36a5cd3bb839b0655d305472d0ce912b67c | not run (no facts) | - | - |
| IntelIHVRouter16.dll | 24.12050.0.3 | e0c04f3a48dea5cf5ef9189896e59efd7db3f40e00e06fbe982ab5dbfe22c547 | not run (no facts) | - | - |
| IntelIHVRouter16.dll | 24.12070.0.1 | 37578acc39120aa652e77141ace0cfa2aadffdc57eacae2d002c60a882314e2a | yes | 6 | 4 |
| pcasvc.dll | 10.0.26100.10248 | c8c381ce2117eff77f0c1949c66c8e0ba45c7bb8eeb95f9213847c204e838395 | yes | 2 | 1 |
| schedsvc.dll | 10.0.26100.9974 | 8854c53d903aef6f3ff705156a44bf59dd4c6edc37a553ab0907e5a2033e35a4 | yes | 8 | 9 |
| sysmain.dll | 10.0.26100.10068 | 5315ab473e9669af1bf2b55e8977077dc6a6870842543f82e21cf0cdea312996 | yes | 3 | 1 |
| netlogon.dll | (System32) | fdf4731370515edc1714e939f516ddda4efceb088787c7b87e20299a61373cd9 | yes | 7 | 4 |
| wkssvc.dll | (System32) | 1ad5ad9e2cd02b7658596fb2a9a67d27b2440052445bb258427183c4f46572c0 | not run (no facts) | - | - |
| rpcss.dll | (System32) | 73af4e0257056cc1f2fbb863180456466cb14ff2993a55378379fbb56c9386c7 | not run (no facts) | - | - |

- For all 9 files that were run, the oracle census matches the facts: 37/37 sites, none missing.
- Total cells: 23.
- Not exercised on set B:
  - null-session-pipe: the only ncacn_np pipe is netlogon's `\pipe\lsass`, which is in neither list.
  - bind-all, IDL tables and endpoint security descriptors on ncacn_np.

### Released vs fixed (route B)

| measure | released 1.0.2 | fixed HEAD 4a51718 |
| --- | --- | --- |
| all rows right (exposure + 4 cell flags) | 23/23 (100%) | 23/23 (100%) |
| highest-severity rows right (network-exposed or flagged, either side) | 5/5 (100%) | 5/5 (100%) |
| required places (key network-exposed cells found) | 5/5 | 5/5 |
| required call sites present | 37/37 | 37/37 |
| documented cases | not measured (0/0, no documented-case list) | not measured (0/0) |
| summary_flags equal to key | 9/9 files | 9/9 files |
| crash / hang / truncation | none / none / none (max 0.3 ms per file) | none / none / none |
| exposure_counts and flag_counts consistent with cells | 9/9 | 9/9 |
| silent assumption on `flags: null` (IntelIHVRouter16 interfaces[1]) | silent, no warning (no row impact on set B) | warning emitted |
| top-20 worth following | 5/20 | 5/20 |

- The rows of the two versions are identical. Only the warnings differ: FIXED adds the null-flags warning on IntelIHVRouter16.
- The 5 network-exposed rows:
  - netlogon 12345678-...-cffb (flags 0x91, callback) over ncacn_ip_tcp, twice (two calls: UseProtseqEpExA and UseProtseqExW). Flags: raw-tcp and unauthenticated-network.
  - netlogon 12345678-...-cffb over `\pipe\lsass`. Flag: unauthenticated-network.
  - schedsvc 0a74ef1c and 86d35949 (flags 0x9, secure-only) over ncacn_ip_tcp. Flags: raw-tcp and local-only-contradiction.
- schedsvc 3a9ef155 (0x29) over TCP is local-enforced.
- Top 20 has 5 rows worth a follow-up, of which 4 are distinct (the two netlogon TCP rows are the same interface). All of them are well-known public interfaces (MS-NRPC, and MS-TSCH ITaskSchedulerService 86d35949; 0a74ef1c was not identified).
- Plain strings already show that `ncacn_ip_tcp` occurs in schedsvc and netlogon. The plugin adds the per-interface split on the shared TCP transport: in schedsvc, 2 secure-only interfaces are exposed and 1 is local-enforced. Borderline.
- `flag_counts.multiplexed-transport` is 0 while `summary_flags` names it on schedsvc. flag_counts counts per-cell flags only, as designed, so this is not counted as a wrong count.

### README / plugin.json sentences on set B

- RELEASED, false:
  1. The join sentence quoted in set A. On set B, local-only-contradiction fires on schedsvc 0a74ef1c and 86d35949. 86d35949 is the TCP-served MS-TSCH interface and is network-facing by design (from public spec knowledge; not re-checked online in this run).
  2. The `legacy` 17-pipe sentence quoted in set A. The shipped list still differs from that default (code fact, unchanged). No set B row exercises it.
- FIXED, checked true on set B:
  - The rewritten join sentence.
  - The `flags: null` "named in a warning" claim (IntelIHVRouter16).
  - The local-only-contradiction limitation (fires on all network-exposed interfaces when a sibling is local-only: schedsvc 2/2).
  - Secure-only suppresses unauthenticated-network (schedsvc).
  - A callback is listed as a mitigation and does not clear the flag (netlogon).
  - local-enforced (schedsvc 3a9ef155).
  - unknown on a missing protseq (IntelIHVRouter16).
  - The repeated-binding warning (netlogon, schedsvc).
  - "only ncalrpc bindings, every cell local-only" (appidsvc, AppX, bthserv, pcasvc, sysmain).
  - The legacy-list wording, which now matches `DEFAULT_NULL_SESSION_PIPES`.
  - plugin.json longdescription: multiplexed-transport when one network transport carries more than one network-exposed interface (schedsvc).
- FIXED, not verified: bind-all, IDL-table expansion, null-session-pipe, Markdown report grouping, pivot, 5000-row cap, and the UI and metadata commands (no BN run).

### Decision

- Weak point (set A: silent `flags: null`): confirmed on set B.
  - RELEASED reads IntelIHVRouter16 interfaces[1] `flags: null` as an empty flag set, with no warning.
  - FIXED names it in a warning.
  - On set B it changes no row: that interface is crossed only with ncalrpc and a null protseq.
- FIXED on set B passes:
  - highest-severity 5/5
  - all rows 23/23
  - required places 5/5
  - every run completed, with consistent counts
  - README and plugin.json sentences that set B exercises
  - top-20: borderline, 5/20
- Documented cases are not measured (no list). 4 of 12 set B files were not run (no facts).
- Final verdict: fixed. Measurement caveats: only 23 rows; null-session-pipe and bind-all were not exercised; the set A srvsvc list divergence still exists in code and is now documented.

## Final record summary (2026-12-29)

Finalized from this record and the run, fix and decide outputs on disk. No new measurement was run for this summary; anything not on disk is marked not measured.

- Before numbers (set A, released version): sections "M5: match to the answer key (route B)" and "Blind judgement from bytes/facts".
- After numbers, set A (fixed version): not measured. Only the released version was measured on set A.
- After numbers, set B (released and fixed versions): section "Set B decision".
- Files used, with sha256: 7 distinct values in the set A table and 12 in the set B table.
- Fix applied: commit 4a51718 (2026-12-29) "Warn when interface flags are null and correct null-session list wording", 4 files changed, 64 insertions(+), 10 deletions(-), in README.md, rpc_transport_reachability/core/interfaces.py, rpc_transport_reachability/core/protseq.py and tests/test_core_interfaces.py. It is the FIXED version in the set B section.
- Not verified: after-fix numbers on set A, route A, the five set A files without facts, documented cases, and the FIXED features listed as not verified in the set B section.
