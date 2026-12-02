<!-- axiloom-spec-sync: key=SPEC-002 type=spec state=accepted rev_no=3 rev_id=rev_qu3274pxnvwkfz4tcbiwbss5qa -->

> **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_qu3274pxnvwkfz4tcbiwbss5qa`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-002](./CONF-002.md), [SPEC-007](./SPEC-007.md)

# SPEC-002: Netfilter Identity, Protected Enforcement, and Incident Journal

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room contract for the macOS NetworkExtension content-filter subsystem (`apps/netfilter`), its Go control/CLI boundary (`internal/security/netfilterctl`, `cmd/mac-firewall/netfilter.go`), its bounded hash-chained incident journal (`internal/security/journal`), and watcher action reconciliation (`internal/security/firewallwatch/reconcile.go`).

- **Maturity:** `vectors` (Swift & Go unit/race suites verify identity resolution, protect-list trust, bounded flow/ring tables, fsync-before-control, and read-only hash-chain verification; live system-extension drop coexistence remains an attended runtime boundary).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External Tunnel / VPN Provider (out of scope):** VPN/TUN adapters, encrypted tunnel routing, and live packet-tunnel tests are external subsystems. Netfilter MUST NOT mutate tunnel routes and MUST protect explicitly listed tunnel daemons via the root-owned protect-list.
- **External Agent Runtime / Seat Provider (out of scope):** Supervised agent sessions, autonomous classifiers, and room/chat incident delivery are out of scope. Classifiers MUST NEVER invoke `kill`/`block`; owner incident notifications are formatted locally and persisted as `report_pending` until an external operator/dispatcher records `report_done`.
- **External SSO / Identity & Grant Provider (out of scope):** Federated identity issuance is out of scope; XPC control peer authentication binds strictly to local Apple code signing (`anchor apple generic`, extension's own `TeamIdentifier`, and exact app bundle identifier).

## 2. Terminology & Numbered Rule Inventory

- **Protect-List:** Root-owned (`uid == 0`), non-symlink JSON file (`mac-infra.netfilter-protect/v1`) enumerating protected apps, path prefixes, signing IDs, and host suffixes that enforcement MUST NEVER kill, block, or slow.
- **Incident Journal:** Caller-owned (`0700`/`0600`) append-only NDJSON ring (`journal.ndjson`, capacity `10000`, max `1024 B/entry`) protected by a SHA-256 hash chain over sequential entries.
- **Fsync-Before-Control:** Mandatory invariant requiring an intent entry (`kill_intent`, `block_intent`, `unblock`) to be appended and `fsync`ed to `journal.ndjson` BEFORE invoking the control binary/XPC endpoint.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-NF-001` | `decided` | Missing, malformed, oversized (`> 65536 B`), symlinked, non-root-owned, group/world-writable (`mode & 0022 != 0`), setuid/sticky (`mode & 07000 != 0`), or multi-linked (`nlink != 1`) protect-lists MUST disable enforcement (`protect = nil`) and allow all flows. Protected targets MUST NEVER be killed, blocked, or registered for data callbacks. |
| `MB-NF-002` | `decided` | Flow identity MUST resolve first via `audit_token_t` (`SecCodeCopyGuestWithAttributes`). PID fallback (`resolve(pid:observedAt:)`) MUST verify `sysctl(KERN_PROC_PID)` process birth time `before <= observedAt` BEFORE `proc_pidpath` and confirm identical `after == before` AFTER lookup; any mismatch or failure MUST return `.unresolved` (`source: "none"`, `path: null`). |
| `MB-NF-003` | `decided` | `kill`, `block`, and `unblock` MUST append and `fsync` the intent entry in the verified incident journal BEFORE invoking the control app. Journal failure MUST abort with `"journal write failed, nothing sent: ..."` and zero XPC calls. |
| `MB-NF-004` | `decided` | Watcher action reconciliation MUST verify every logged `ok == true` extension `kill`/`block`/`unblock` action against a matching journal intent (same `actor` + `target`, `e.TS - a.TS <= 2s` and `a.TS - e.TS <= 2m`) and append `reconcile_mismatch` on any unmatched enforcement action. |
| `MB-NF-005` | `decided` | Temporary blocks MUST be in-memory only, MUST cap duration to `(0, 24h]` (`86400s`), MUST vanish on extension restart, and MUST prune expired rules (`expiry <= now`) on every match/handle call. |
| `MB-NF-006` | `decided` | `journal.ReadExisting` MUST be strictly read-only (never creates directories, lock files, or journal files), MUST validate private directory/file ownership and stability, MUST reject invalid UTF-8 / duplicate JSON keys / `null` / unknown keys, and MUST verify the full retained hash chain with closed reason codes. |
| `MB-NF-007` | `open` | Live coexistence with third-party VPN system extensions and full negative refusal-code vector parity across independent stacks remain open; implementations MUST fail closed on unknown fields or unreadable trust roots. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Validated root-owned protect-list, valid non-protected target, fsynced journal intent, and authenticated XPC peer; flow allowed, watched, or explicit action executed.
  - `Refuse`: Missing/unsafe protect-list, protected target, invalid target/duration, failed journal write, or unauthorized XPC peer; zero enforcement mutation.
  - `Close`: Drop matched flow handle outside lock (`update(flow, using: .drop(), for: .any)`), expire block rule at `expiry <= now`, or evict oldest flow when registry reaches `4096`.

### Flow Decision & Control FSM
| Step | Guard / Rule | Next / Result | Error / Action |
| --- | --- | --- | --- |
| `StartFilter` / `ControlReq` | Reload protect-list via descriptor-anchored `openat` (`uid == 0`, `mode & 0022 == 0`, `mode & 07000 == 0`, `nlink == 1`, `<= 64 KiB`) | `protect = loaded` | `protect = nil` (enforcement disabled) |
| `DecideNewFlow(1)` | `protect == nil` | `.allow("enforcement disabled: no protect-list")` | None |
| `DecideNewFlow(2)` | `protect.protects(facts) != nil` | `.allow("protected: <why>")` (not registered) | None |
| `DecideNewFlow(3)` | `rules.match(facts, now, protect) != nil` | `.drop(rule)` + log `op="blocked_new"` | None |
| `DecideNewFlow(4)` | Unmatched non-protected flow | Register in FIFO `FlowRegistry` (cap `4096`) -> `.watch` (`passWindow = 1 MiB`, `peek = 1 B`) | Evict oldest if full |
| `ControlExecute` | Validate request -> verify `protect` -> not protected -> `journal.Append(intent)+fsync` -> invoke `NetFilter` (`30s`, `1 MiB`) -> `journal.Append(result)` -> if applied `kill`/`block`, `journal.Append(report_pending)` | JSON `Result` + `IncidentRU` | Refusal logged or aborted before XPC |

**Identity Enums:**
- `SigningStatus`: `"signed"`, `"adhoc"` (`kSecCodeSignatureAdhoc = 0x2`), `"unsigned"`, `"unverified"`, `"unresolved"`.
- `IdentitySource`: `"audit_token"`, `"pid_path"`, `"none"`.
- `Journal.Kind` (11 closed values): `"warning"`, `"alarm"`, `"kill_intent"`, `"kill_result"`, `"block_intent"`, `"block_result"`, `"unblock"`, `"undo"`, `"reconcile_mismatch"`, `"report_pending"`, `"report_done"`.

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### XPC Control Protocol (`apps/netfilter/Extension/Control.swift`)
- Extension bundle ID: `works.relux.mac-infra.netfilter.extension`; App bundle ID: `works.relux.mac-infra.netfilter`.
- Mach service: `$(TeamIdentifierPrefix)works.relux.mac-infra.netfilter.extension`; `@objc protocol NetFilterControlXPC { func handle(_ request: Data, reply: @escaping (Data) -> Void) }`.
- Peer requirement on `NSXPCListener`: `anchor apple generic and certificate leaf[subject.OU] = "<team>" and identifier "works.relux.mac-infra.netfilter"`. Unreadable team ID or service name logs `{"op":"control_service","ok":false,"error":"no service name or team"}` and refuses to start listener.
- Payload cap: `16384 B` (`invalid target: request too large`).
- `ControlRequest`: `{op: "kill"|"block"|"unblock"|"list", flow_id?, target?: {app?, host?, port?}, duration_seconds?, rule_id?, actor?}`.
- `ControlResponse`: `{ok: bool, error?: string, killed: []FlowFacts, rule?: {id, target, expiry}, rules: []BlockRule, killable_flows: int}`.
- Closed `EnforcementError` format set:
  - `"protect-list missing: enforcement is disabled"`
  - `"protect-list invalid: <why>"` (`larger than 64 KiB`, `expected {schema, entries}`, `unknown entry key`, `undecodable`, `schema`, `no entries`, `each entry needs exactly one matcher and a reason`)
  - `"invalid target: <why>"` (`needs app or host`, `port out of range`, `too long`, `actor required`, `kill needs flow_id or target`, `block needs target and duration_seconds`, `unblock needs rule_id`, `duration must be in (0, 24h]`, `request too large`, `undecodable request`)
  - `"target is protected: <why>"`
  - `"unknown rule <id>"`
  - `"unknown or no longer killable flow <id>"`

### Protect-List Schema (`mac-infra.netfilter-protect/v1`)
- Default path: `/Library/Application Support/works.relux.mac-infra.netfilter/protect.json` (`<= 65536 B`, reader caps `65537 B`).
- Exact top-level keys: `{"schema": "mac-infra.netfilter-protect/v1", "entries": [...]}` (non-empty).
- Each entry closed to `{"app_path", "app_path_prefix", "signing_id", "host_suffix", "reason"}` with **exactly one** non-empty matcher and non-empty `reason`.
- Host matching: case-insensitive exact match OR `.`-prefixed subdomain suffix (`name == h || name.hasSuffix("." + h)`).
- Descriptor-anchored trust checks (identical in Swift and Go): root `open(..., O_NOFOLLOW|O_DIRECTORY)` -> `openat` every ancestor (`S_IFDIR`, `uid == 0`, `mode & 0022 == 0`) -> `openat` leaf (`S_IFREG`, `nlink == 1`, `uid == 0`, `mode & 0022 == 0`, `mode & 07000 == 0`).

### Incident Journal Schema & CLI (`internal/security/journal`, `cmd/mac-firewall/netfilter.go`)
- Files in `--journal-dir` (`0700` caller-owned non-symlink): `journal.ndjson` (`0600`), `journal.lock` (`flock LOCK_EX`). Capacity `10000`, `MaxEntryBytes = 1024`, compaction trigger `11000` (atomic `.journal-*` -> `0600` -> `Sync` -> `Rename`).
- `Entry` JSON: `{seq: uint64 (>=1), ts: RFC3339, kind, source, actor, target, action, expiry?: RFC3339, undo?: string, ref?: uint64, prev_hash: string, hash: 64-hex}`. `hash = sha256(json(entry with hash=""))`.
- `journal.ReadExisting` limits: `readMaxBytes = 16 MiB`, `readMaxLine = 4096`, `readMaxEntries = 11000`; pre/post `fstat` stability check; closed `ReadError.Reason` enum: `"not_found"`, `"unreadable"`, `"unsafe_path"`, `"malformed"`, `"chain_invalid"`.
- Unified log contract: subsystem `"works.relux.mac-infra.netfilter"`, categories `"flow"` (15 closed JSON fields) and `"action"`. Watcher verifies sender `userID == 0`, `processImagePath == senderImagePath`, matching `/Library/SystemExtensions/<UUID>/works.relux.mac-infra.netfilter.extension.systemextension/Contents/MacOS/works.relux.mac-infra.netfilter.extension`.
- CLI (`mac-firewall netfilter`): `kill | block | unblock | reported | alarm | warning | list | status | help`; JSON stdout; exit `0` ok, `1` refused/failed, `2` usage. Target limits: `actor 1..64`, `reason 1..120` (except `unblock`), `app <= 256`, `host <= 128`, `flow_id/rule_id <= 64`, `port 0..65535`, `event 1..100`.
- `NetFilter` app CLI (`apps/netfilter/App/main.swift`): `activate | deactivate | enable | disable | remove | status | kill | block | unblock | list` (exit `0`/`1`/`2`).

## 5. Honest Threat Model, Security & Access Control Invariants

- **Same-UID Boundary:** The local journal and Go CLI run under the operator UID and cannot defend against another compromised process under the same UID; the bounded SHA-256 hash chain detects retained-window edits locally but is NOT remote attestation.
- **Read-Only Root Sandbox Exception:** The system extension requires a documented read-only file-read sandbox exception so `SecStaticCodeCreateWithPath` can verify code signatures during PID fallback; this broadens signature-read visibility without granting write privileges.
- **No Payload Retention:** `FilterDataProvider` peeks `1 B` inbound/outbound and passes `1 MiB` windows without retaining flow payloads.
- **Fail-Safe Enforcement:** Any protect-list read, ownership, or parse failure immediately disables enforcement (allowing flows rather than breaking host connectivity or killing protected services).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-002` (`apps/netfilter/Tests/NetFilterIdentityTests/{AppIdentityTests,EnforcementTests,ProtectListFileTests}.swift`, `internal/security/netfilterctl/ctl_test.go`, `internal/security/journal/{journal,readonly}_test.go`, `internal/security/firewallwatch/{netfilter,reconcile,netfilter_corpus}_test.go`, `cmd/mac-firewall/netfilter_test.go`).
- **Runner Tool:** `TOOL-002` (`go vet ./...`, `go test -race -count=1 ./internal/security/netfilterctl ./internal/security/journal ./internal/security/firewallwatch ./cmd/mac-firewall`, and `swift test --package-path apps/netfilter --scratch-path /tmp/netfilter-build` on Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Identity & PID Fallback | `ownAuditTokenResolves`, `pidFallbackResolvesSignedPlatformBinary` | `unsignedAndUnreadablePaths`, `goneOrReusedPidsAreUnresolved` | `swift test` |
| Protect-List & Enforcement | `protectListDecoding`, `protectListMatching`, `killDropsWatchedFlows`, `blocksExpireAndAreBounded`, `TestProtectListFileContent` | `noProtectListMeansNoEnforcement`, `protectedFlowsAreNeverKilled`, `fileTrustCases`, `TestProtectListFileTrust`, `TestRefusedProtectListNeverExecutes`, `TestProtectedTargetsRefused`, `TestProtectListRequired` | `swift test`, Go `-race` |
| Journal & Reconciliation | `TestRingBounded`, `TestConcurrentAppends`, `TestKillJournalsAndReports`, `TestBlockAndUnblock`, `TestReported`, `TestReconcileAction` | `TestNoKillWithoutJournal`, `TestTamperDetected`, `TestReplacedRecordBreaksChain`, `TestUnsafePathsRefused`, `TestReadExistingUnsafePaths`, `TestReadExistingMalformed`, `TestReadExistingChainBeforeSelection` | Go `-race`, `go vet` |
| Live System Extension | Attended owner activation & status check only | Live drop coexistence with external VPN extensions remains unverified here | Attended only |
