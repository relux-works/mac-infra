# Mac Bastion — Unified Compiled Specification

- **Project ID:** `proj_xqgisz7wvigfq23tcoa52pgrhi`
- **Board Sequence (`board_seq`):** `130`
- **Published Nodes:** `8` (`3` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: Workstation safety, custody and honest operational evidence](./specs/AXIOM-001.md) (`accepted`)
- **3. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: Declarative application firewall and shadow observation](./specs/SPEC-001.md) (`accepted`)
  - [`SPEC-002` — SPEC-002: Netfilter identity, protected enforcement and incident journal](./specs/SPEC-002.md) (`accepted`)
  - [`SPEC-003` — SPEC-003: Host health watchdog and heavy-lane admission](./specs/SPEC-003.md) (`accepted`)
  - [`SPEC-004` — SPEC-004: Read-only security posture, baselines and coverage-aware drift](./specs/SPEC-004.md) (`accepted`)
  - [`SPEC-005` — Hardware-backed key custody, SSH signer and KEK boundary](./specs/SPEC-005.md) (`accepted`)
  - [`SPEC-006` — Operational diagnostics, process priority and repository hygiene](./specs/SPEC-006.md) (`accepted`)
  - [`SPEC-007` — Retained netfilter digest wire contract and aggregate-only rendering](./specs/SPEC-007.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: Workstation safety, custody and honest operational evidence

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r2` (`rev_4vlrxot3svt7osggznnibrhk7q`)
- **Supports:** `SPEC-005`, `SPEC-006`

# AXIOM-001: Workstation Safety, Custody, and Honest Operational Evidence

## 1. Abstract, Scope & Non-Goals

This foundational axiom establishes the non-negotiable operational safety, hardware custody, read-only observation, privacy, and empirical evidence invariants governing the **Mac Bastion** product suite (`mac-firewall`, `apps/netfilter`, `mac-security`, `mac-keyvault`, `mac-keyvault-enclave`, `mac-keyvault-kek`, `mac-load-profile`, `mac-video-profile`, `mac-disk-profile`, `mac-cleanup`, `mac-policy-journal`, and `sysadmin/cmd/host-watch`).

**Normative Keywords:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document and all specifications grounded on it are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

**Non-Goals & Abstract Out-of-Scope Subsystem Boundaries:**
All specifications grounded on `AXIOM-001` MUST reference sibling or external infrastructure strictly through abstract interface contracts and MUST mark those subsystems **out of scope** for Mac Bastion:
1. **External Tunnel / VPN Provider (out of scope):** Network tunnel lifecycle, routing tables, split-DNS, and live packet-tunnel validation (for example, WireGuard/VLESS/OpenConnect wrappers) are external subsystems. Mac Bastion MAY observe local process/network evidence read-only, MUST NOT mutate active tunnel interfaces on an interactive primary workstation, and MUST delegate live tunnel operations to an authorized external provider running on an isolated secondary verification host.
2. **External Agent Runtime / Seat Provider (out of scope):** Supervised agent sessions, process scheduling, seat confinement, and inter-agent messaging (for example, Haligward Sanctuary or agent CLI harnesses) are external subsystems. Mac Bastion MUST NOT silently restart, terminate, or mutate live external runtime sessions without explicit operator authority.
3. **External SSO / Identity & Grant Provider (out of scope):** Federated identity issuance, single sign-on login flows, organizational role grants, and remote attestation authorities (for example, external OIDC/SSO registries) are external subsystems. Local Mac Bastion custody interfaces bind strictly to local OS kernel peer credentials, code-signing identities, and explicit local policy records.
4. **External Host Sysadmin & Ops Delivery Plane (out of scope):** Fleet host administration, unattended LaunchDaemon deployment, live PF firewall mutation, and external room/chat alert delivery belong to an external ops plane consuming Mac Bastion's read-only aggregate contracts.

## 2. Terminology & Numbered Rule Inventory

- **Interactive Primary Workstation:** The operator's active GUI workstation hosting live interactive sessions.
- **Secondary Verification Host:** A dedicated remote build/verification host used to offload race-enabled test suites and authorized integration checks.
- **Attended Owner Decision:** An explicit interactive approval performed by the local workstation owner (for example, Touch ID, login password, or explicit CLI confirmation flag).
- **Unknown Coverage:** An explicit machine-readable verdict denoting inaccessible, truncated, timed-out, or root-gated evidence; NEVER silently coerced to healthy or empty.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-SAFE-001` | `decided` | Automated tools and agents MUST NOT start, stop, test, or mutate external VPN/TUN interfaces or live PF firewall rules on an Interactive Primary Workstation. Any live tunnel verification belongs to an out-of-scope Tunnel/VPN Provider on an authorized Secondary Verification Host after explicit operator verification of active processes (`PID`, birth time, `cwd`). |
| `MB-SAFE-002` | `decided` | Privileged actions — `sudo`, privileged helper or `LaunchDaemon` installation, Keychain ACL changes, and production key-custody binary rebuilds — REQUIRE an Attended Owner Decision and MUST NEVER execute unattended. Live external agent sessions MUST be preserved absent an explicit move/restart directive. |
| `MB-SAFE-003` | `decided` | Audit and diagnostic collectors MUST be bounded in wall-clock time, output bytes, filesystem depth, and entry count; MUST be read-only (no shell, no `sudo`, no silent remediation); MUST exclude credentials, secret payloads, and raw command error dumps from published receipts; and MUST report inaccessible evidence as explicit Unknown Coverage. No scan proves host cleanliness. |
| `MB-SAFE-004` | `decided` | Key-custody boundaries MUST fail closed before private-key access on any schema, invariant, peer-credential, code-signing, namespace, expiry, or audit-log failure. Network observation MUST default to shadow-only; guarded enforcement MUST require an explicit root-owned protect-list and fsync-before-control journal intent, NEVER an autonomous classifier decision. |
| `MB-SAFE-005` | `decided` | Published specifications, conformance suites, and tooling registries MUST adhere to public-by-default hygiene: zero external employer/client names, zero personal usernames or home paths, zero secrets or tokens, and zero legacy brand names. Scratch, caches, and build artifacts MUST live under `/tmp` or `TMPDIR`. |
| `MB-SAFE-006` | `decided` | Source compilation, race-enabled unit tests, signed commits, installed binaries, live PIDs, and end-to-end runtime checks are distinct epistemic claims and MUST NOT be substituted for one another. Headless SSH runs blocked by macOS Keychain GUI restrictions (`errSecInteractionNotAllowed`) MUST be reported candidly as unverified rather than simulated. |
| `MB-SAFE-007` | `decided` | Every derived `SPEC-*` grounded on `AXIOM-001` MUST be clean-room reconstructible across 6 deterministic sections, MUST tag each rule `decided` or `open` (failing closed on `open`), and MUST pair with an executable `CONF-*` conformance suite and dual-pinned `tooling` registry entries. |

---

## 3. Normative Specifications (RFC 2119 / RFC 8174)

### SPEC-001: Declarative application firewall and shadow observation

- **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r2` (`rev_7q56l62qqjtft5oi45z6v4blvi`)

# SPEC-001: Declarative Application Firewall and Shadow Observation

## 1. Abstract, Scope & Non-Goals

This specification defines the normative clean-room contract for declarative macOS Application Layer Firewall (ALF) configuration, rollback-safe apply via a privileged root helper boundary, and unprivileged shadow-only observation (`mac-firewall`, `internal/security/firewall`, `internal/security/firewallwatch`, and `internal/maccore` firewall service).

- **Maturity:** `vectors` (unit, fixture, and `-race` coverage on declarative planning/rollback and watch collectors/storage; full refusal-code matrix and independent dual implementation remain open).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External Tunnel / VPN Provider (out of scope):** Packet-tunnel lifecycle, routing tables, and live VPN/TUN tests are external subsystems. `mac-firewall` MUST NOT alter VPN/TUN interfaces or live PF packet-filter rules on an interactive primary workstation.
- **External Agent Runtime / Seat Provider (out of scope):** Supervised agent sessions, seat confinement, and external alert/chat delivery (for example, Haligward Sanctuary or room posters) are out of scope; `mac-firewall watch` writes local private state and emits digests only when explicitly invoked.
- **External SSO / Identity & Grant Provider (out of scope):** Federated identity and remote grant verification are out of scope; local privilege authorization uses OS kernel UID/socket ownership, root-owned trusted paths, and Apple code-signing anchors.
- **Autonomous Classifier Enforcement (non-goal):** Embedding/kNN model outputs are strictly advisory; classifiers MUST NOT mutate ALF, PF, or netfilter enforcement state.

## 2. Terminology & Numbered Rule Inventory

- **Loosening Step:** Any firewall mutation that widens inbound/outbound access (`block_all=off`, `stealth=off`, `allow_signed_builtin=on`, `allow_signed_downloaded=on`, `app_add_allow`, `app_allow`, `app_remove` of a blocked app).
- **Shadow Observation:** Unprivileged, read-only collection and local classification of ALF, `nettop`, and optional netfilter events without mutating host firewall policy.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-FW-001` | `decided` | `apply` MUST validate the complete configuration and plan, REQUIRE explicit `--apply`, write an `apply_intent` audit entry before the first mutation, verify post-apply readback and allowed-app code-signing identity, and roll back started steps in reverse on failure while NEVER disabling global ALF. |
| `MB-FW-002` | `decided` | Every loosening app step (`app_add_allow`, `app_allow`) MUST verify Apple generic code-signing validity (`codesign --verify -R=anchor apple generic`) and non-empty `Identifier` + `TeamIdentifier` both at plan time and immediately after apply. |
| `MB-FW-003` | `decided` | `watch` MUST remain strictly shadow-only (`mode: "shadow"`), persist private caller-owned (`0700`/`0600`) state, sanitize/redact raw IPs and control bytes in templates, and explicitly track dropped lines, monotonic wall-clock holds, unrecognized ALF shapes, slow ops, and write refusals. |
| `MB-FW-004` | `decided` | Model/kNN classifier outputs MUST remain advisory only and MUST fail closed to `decide` (`novel` or `classifier_unavailable`) rather than suppressing anomalies. |
| `MB-FW-005` | `decided` | `watch repair` MUST require the watcher to be stopped (exclusive `watch.lock`), write originals with `SHA256SUMS` and repaired copies to a fresh external `--out` directory, and exit `0` only when post-repair `OpenStore` + disposable startup verify cleanly with zero `retained_unsafe` findings. |
| `MB-FW-006` | `open` | Independent second implementation and 100% negative refusal-code vector parity remain open; implementations MUST fail closed on unknown ALF/config/journal constructs. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Input config, peer authority, signatures, and invariants validated; plan or observation proceeds.
  - `Refuse`: Any schema, ownership, symlink, signing, busy-lock, or audit-intent check fails; zero host mutations occur.
  - `Close`: Terminate bounded request/child process on deadline/overflow, or record explicit coverage gap (`coverage_evicted`, `stall`, `legacy_unknown`, `not_running`, `write_refused`, `write_failed`).

### Declarative Firewall Apply FSM
| State / Step | Guard / Rule | Next State | Refusal / Failure |
| --- | --- | --- | --- |
| `LoadConfig` | Regular file, caller UID, `perm & 0022 == 0`, `<= 65536 B`, strict JSON | `Observe` | `refused` (exit `1`) |
| `Observe` | Exact parse of `socketfilterfw` (5 flags) + `launchctl` | `Plan` | `refused` (fail closed on unknown output) |
| `Plan` | `apps <= 256`, non-symlink existing paths, loosening apps pass `VerifySigned` | `planned` / `no_change` | `refused` (zero mutations) |
| `BeforeMutation` | Helper persists `apply_intent` to root-owned `audit.jsonl` (`0644`, `Nlink==1`) | `ExecuteSteps` | `refused` (zero mutations) |
| `ExecuteSteps` | Sequential allowlisted `ExecRunner` argv; `--setglobalstate` allows ONLY `"on"` | `Readback` | `Rollback` |
| `Readback` | Re-`Observe` produces 0 residual plan steps AND `reverifyAllowed` matches `Identifier`+`TeamID` | `applied` | `Rollback` |
| `Rollback` | Independent `context.WithoutCancel` (`RollbackTimeout = 2m`); reverse `Undo` (never `global_on`) | `rolled_back` if `State.comparable()` matches `Before`, else `rollback_failed` + `Drift` | exit `1` |
| `EnforceOn` | Triggered every `5m` iff `managed.json` exists; re-enables global ALF if off | `enforced` | Logged to `audit.jsonl` |

**Outcomes:** `"status"`, `"planned"`, `"no_change"`, `"applied"`, `"refused"`, `"rolled_back"`, `"rollback_failed"`, `"enforced"`.
**Step Kinds:** `"global_on"`, `"stealth"`, `"block_all"`, `"allow_signed_builtin"`, `"allow_signed_downloaded"`, `"app_add_allow"`, `"app_add_block"`, `"app_allow"`, `"app_block"`, `"app_remove"`, `"service_disable"`, `"service_stop"`.

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Surface & Exit Codes
- Exit codes: `0` success, `1` operational error / refusal / rollback, `2` usage / bad flag / missing required arg.
- Root-helper-backed subcommands (UNIX socket to `mac-infra-core`, max req `256 KiB`, max `16` conns, `10s` read/write timeouts, `30s` queue timeout -> busy refusal `"firewall busy: another firewall operation is running; retry"`):
  - `mac-firewall status [--json]` (rejects `--config`, `--apply`; exits `1` if `ListenerError != ""`).
  - `mac-firewall plan [--config PATH] [--json]` (dry-run; rejects `--apply`).
  - `mac-firewall apply [--config PATH] [--apply] [--json]` (without `--apply`, executes `plan` dry-run).
  - `mac-firewall init-config [--config PATH]` (default `~/.config/mac-infra/firewall.json`; creates dir `0700`, file `O_CREAT|O_EXCL` `0600`, `apps.mode="listed"`).
- Shadow watch subcommands (`watch`):
  - `watch run --config PATH` (foreground, traps `SIGINT`/`SIGTERM`).
  - `watch digest --config PATH --since DURATION [--json [--split]]` (`--split` requires `--json`; positive Go duration).
  - `watch status --config PATH [--json]`
  - `watch classify --config PATH --fixtures FILE [--json]`
  - `watch repair --config PATH --out DIR` (exits `0` iff `Opens && Starts && StartCheckError == "" && len(RetainedUnsafe) == 0`).

### Closed Declarative Config (`mac-infra.firewall/v1`)
- Exact JSON keys (`DisallowUnknownFields()`, single object, `<= 65536 B`): `schema` (`"mac-infra.firewall/v1"`), optional `*bool` `stealth`, `block_all`, `allow_signed_builtin`, `allow_signed_downloaded` (`nil` = unmanaged; NO global disable field), `apps: {mode: "listed"|"exact", allow: []string, block: []string}` (`len(allow)+len(block) <= 256`, clean abs non-symlink paths `<= 1024 B`, no duplicates), `services: {disable: []string}` (allowlist: `apache` -> `org.apache.httpd`).
- Closed `ExecRunner` allowlist (`20s` timeout, `1 MiB` stdout cap, `WaitDelay = 1s`): `/usr/libexec/ApplicationFirewall/socketfilterfw`, `/bin/launchctl`, `/usr/bin/codesign`, `/usr/bin/plutil`, `/usr/sbin/lsof`.

### Closed Watch Config (`mac-infra.firewall-watch/v1`) & Storage Contract
- Required keys (zero implicit defaults, caller-owned regular file `perm & 0022 == 0`, `<= 65536 B`): `schema`, `state_dir` (clean abs `0700` non-symlink), `max_entries` (`1..100000`), `retention_days` (`1..3650`), `nettop_interval`, `deny_spike_count` (`>= 1`), `deny_spike_window`, `k` (`>= 1`), `novelty_similarity` (`(0, 1]`), `classifier_timeout`, `llama_server` (abs), `model` (abs), `model_sha256` (64 hex), `labelled_pool` (abs, max `10000` rows), `save_interval`, `signer_failure_ttl`, `max_state_bytes` (`1..1 GiB`), `max_model_bytes` (`1..1 TiB`), `netfilter_source` (`*bool`), `netfilter_journal_dir` (abs).
- Collectors: ALF (`log stream --style ndjson --info --predicate 'subsystem == "com.apple.ALF.ApplicationFirewall"'`, queue `64`, line limit `64 KiB`, `SampleLimit = 16` masked templates), Nettop (`/usr/bin/nettop -L 1 -n -x -J bytes_out`, async single-flight, `4 MiB` cap, `confirmImage` via `sysctl(kern.proc.pid)` `P_comm`+`P_starttime` + `proc_pidpath` + `csops(CS_OPS_CDHASH=5)`).
- Signature cache: native `SecStaticCodeCheckValidity` (`kSecCSDoNotValidateExecutable|kSecCSDoNotValidateResources|kSecCSNoNetworkAccess`, provenance `"security-framework-v1"`), requiring `runningCDHash == fileCDHash` (40 lowercase hex).
- Advisory rules (`noise` | `digest` | `decide`): hard rules (`hard_deny_spike`, `hard_non_allow`, `hard_unsigned_inbound`, `hard_unverified_inbound`) + policy rules (`policy_user_path`, `policy_raw_ip`, `policy_upload_spike`, `policy_exposed_service`, `policy_torrent`, `policy_non_network_app`, `policy_unsigned_outbound`, `policy_unusual_port` `{4444,6667,1337,31337,9001,9050}`, `policy_apple_lan`, `policy_apple_outbound` `{443,80,53,123,5223}`).
- Classifier IPC: `llama_server --offline --host <state_dir>/llm.sock --embedding --pooling last -m /dev/fd/3` (empty env, SHA-256 + `fstat`-verified model fd, UNIX socket verified via `LOCAL_PEERPID == child.pid`).
- Durability & refusal markers: `watch.lock` (`LOCK_EX|LOCK_NB` -> `"watcher already running"`), `state.json`, `state-journal.jsonl` (snapshot at `5m` / `500` records / `8 MiB`, `journalMaxTailSpans = 256`), `events-YYYY-MM-DD.jsonl`, `new-events.flag` (`100ms` debounce), `last-write-refusal.json` (`{at, field, kind}` where `kind` in `{"journal","snapshot","write_failed","unknown"}`, cap `32`, loop cap `3`). Shape errors: `errInvalidState` (`"shape"`, `"entry.time_order"`, `"coverage.span_order"`, `"coverage.stall_order"`).

## 5. Honest Threat Model, Security & Access Control Invariants

- **Privilege Boundary:** The root helper daemon (`mac-infra-core`) is the sole privileged execution boundary; installation, LaunchDaemon custody, and ACL changes require an attended owner. `apply` refuses without `audit.jsonl` persistence; root helper checks `O_NOFOLLOW`, root UID, `Nlink == 1`, and ACLs on `/Library/PrivilegedHelperTools/works.relux.mac-infra/firewall/`.
- **Incomplete Visibility:** Sampled `nettop` bursts and ALF logs omit short-lived flows and kernel-level drops; signature verification failures MUST NOT degrade to trusted identity (`noCDHash = "none"`).
- **Privacy & Redaction:** `Sanitize` replaces invalid UTF-8 (`U+FFFD`), IPv4/IPv6 literals with `[ip]`, control chars with spaces, truncates UTF-8-safely to `1024 B`; public health exposes ONLY `unrecognized-fw-template-1..N`.
- **Same-UID Limit:** Unprivileged watch state protects against group/world tampering (`0700`/`0600`) but cannot defend against a compromised process running under the same UID.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-001` (`internal/security/firewall/firewall_test.go`, `internal/maccore/firewall_service_test.go`, `internal/security/firewallwatch/*_test.go`, `cmd/mac-firewall/{main,watch}_test.go`; fixtures in `internal/security/firewall/testdata/listapps-host-261017.txt` and `internal/security/firewallwatch/testdata/`).
- **Runner Tool:** `TOOL-001` (`go vet ./...` and `MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -race -count=1 ./cmd/mac-firewall ./internal/security/firewall ./internal/security/firewallwatch ./internal/maccore` offloaded to Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Declarative Plan & Apply | `TestApplyThenIdempotent`, `TestSeedConfigRoundTrip`, `TestEnforceOn`, `TestStatusParsesRealLsofOutput` | `TestApplyRequiresExplicitFlag`, `TestGroupWritableConfigRefused`, `TestMidApplyFailureRollsBack`, `TestReadbackMismatchRollsBack`, `TestRollbackFailureReportsDrift`, `TestBeforeMutationFailureRefuses`, `TestPlanRefusesMissingAndSymlinkPaths`, `TestAllowedAppReverifiedAfterApply` | `-race`, `go vet` |
| Helper Boundary | `TestTrustedFirewallStoreWrites`, `TestFirewallEnforcementOnlyWhenManaged` | `TestFirewallServiceRevalidatesRequests`, `TestFirewallApplyFailsClosedWithoutAudit`, `TestFirewallBusyRefusesInsteadOfQueueing`, `TestTrustedFirewallStoreRefusesUntrustedPaths` | `-race`, `go vet` |
| Watch Collectors & Durability | `TestNettopAsync`, `TestSplit`, `TestJournal`, `TestRepair` | `TestClock`, `TestRefusal`, `TestWriteFailed`, `TestShutdown`, `TestHealthSamplesPrivacy`, `TestUTF8Boundary`, `TestPlainSigner` | `-race`, `go vet` |
| Live Runtime Bound | Opt-in `MAC_FIREWALL_REAL_MODEL=1` (`TestWatchRealModel`) | Live Interactive Primary Workstation PF/ALF mutation explicitly excluded per `AXIOM-001` (`MB-SAFE-001`) | Attended only |

---

### SPEC-002: Netfilter identity, protected enforcement and incident journal

- **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r2` (`rev_dfcrmp5fwp3ye2ga72yjg4gkeu`)
- **Supports:** `SPEC-007`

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

---

### SPEC-003: Host health watchdog and heavy-lane admission

- **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r2` (`rev_63fxww4ofnzvnmflaasyjtodu4`)

# SPEC-003: Host Health Watchdog and Heavy-Lane Admission

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room contract for the host health watchdog (`sysadmin/cmd/host-watch`) and the local `exec-degraded` admission flag used to gate heavy concurrent build/test lanes when macOS execution latency, `syspolicyd`, or crash-report signals indicate host degradation.

- **Maturity:** `vectors` (65 unit/race/security-boundary tests in `sysadmin/cmd/host-watch/main_test.go` covering probe stacking, hysteresis, descriptor-anchored symlink-safe flag I/O, strict state decoding, and at-least-once delivery; independent second implementation remains open).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External Agent Runtime / Seat Provider (out of scope):** Scheduling heavy agent lanes, pausing/resuming supervised sessions, and process-tree lifecycle management (for example, Haligward Sanctuary or external test orchestrators) are out of scope. Consumers interact with `host-watch` ONLY via read-only `stat` / existence checks on the canonical `exec-degraded` flag file.
- **External Notification / Messaging Transport (out of scope):** Room/chat notice delivery is delegated to an external CLI binary passed via `--a2a`; `host-watch` enforces bounded invocation, timeout, output-size limits, and at-least-once retry state without owning transport authentication or room routing.
- **External Tunnel / VPN Provider & SSO Provider (out of scope):** Network tunnels, remote credentials, and Keychain operations are completely outside `host-watch` scope; `host-watch` MUST NEVER read Keychain items, invoke `sudo`, restart system daemons, or kill foreign processes.

## 2. Terminology & Numbered Rule Inventory

- **Exec-Degraded Flag:** Regular file (`0644`) at the exact canonical path `$HOME/Library/Application Support/host-health/exec-degraded` containing a single JSON status line.
- **Heavy Lane:** A CPU/memory/I/O-intensive workload (such as a full `-race` suite or native build) whose admission checks the `exec-degraded` flag before starting.
- **Inflight Guard:** Per-probe single-occupancy lock (`runner.inflight[key]`, `watcher.probeBusy`, `watcher.scanBusy[sourceKey]`) preventing overlapping child execution.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-HOST-001` | `decided` | Observation MUST invoke only fixed Apple system binaries (`/bin/launchctl`, `/usr/bin/osascript`, `/bin/ps`, `/usr/sbin/sysctl`, `/usr/bin/true`) plus `<self> --probe-exec`, MUST bound child output (`1 MiB`) and deadlines (`10s` observe/scan/notify, `15s` probe), and MUST NEVER stack an outstanding probe, directory scan, or child key (`errChildHeld`). |
| `MB-HOST-002` | `decided` | When the `exec-degraded` flag is present (or unparseable), consumers MUST NOT start new heavy lanes, MUST NOT interrupt already-running work, and MUST record held lanes as unable to start (never as passed). |
| `MB-HOST-003` | `decided` | Entering degraded state MUST publish the flag via descriptor-anchored `openat(..., O_NOFOLLOW)` + atomic `renameat` and retry on every tick if write fails or the flag is externally deleted. Clearing MUST require sustained continuous healthy ticks for `--clear-after` (`[10m, 24h]`) with zero `execBad`, zero `unknown` checks, a post-incident fresh exec probe (`launchedAt > DegradedSince`), and zero observation gaps (`<= 2*interval + 10s`). |
| `MB-HOST-004` | `decided` | `--dry-run` and `--once` MUST be strictly read-only: MUST suppress desktop notifications, external `--a2a` posts, flag checks/writes/removals, and all writes to `--state-dir` (`state.json`, `events.jsonl`, `heartbeat`). |
| `MB-HOST-005` | `decided` | Persistent state (`state.json`, `version: 1`, `0600`) MUST decode with `DisallowUnknownFields()`, reject trailing tokens and unknown versions without silent migration, and append `events.jsonl` (`O_NOFOLLOW|O_NONBLOCK`, regular file check) only after `state.json` persists. |
| `MB-HOST-006` | `decided` | Crash-report scanning MUST inspect regular filenames only (never reading report bodies), seed existing files silently on first successful scan per source, pair `<dir>` with `<dir>/Retired` so retirement never re-alerts, and throttle per class (`5m`) with held-report accumulation. |
| `MB-HOST-007` | `open` | Independent second implementation and automated daemon recovery actions remain out of scope / open; implementations MUST fail closed on unknown state versions or symlinked path components. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Flag absent => heavy lane MAY start; clean config & healthy probes => watchdog remains quiet or advances recovery window.
  - `Refuse`: Invalid/uncleaned CLI path, non-canonical `--degraded-flag`, symlink component (`ELOOP`/`ENOTDIR`), unknown state version, or held inflight child => refuse without unsafe mutation.
  - `Close`: Kill timed-out child (`proc.Kill()`), treat inaccessible/timed-out probe as `"unknown"` (`healthy=false`), and clear degraded flag only after sustained `--clear-after` healthy interval.

### Health & Degraded Admission FSM
| State | Trigger / Condition | Next State | Side Effect |
| --- | --- | --- | --- |
| `Healthy` | `execBad == false` | `Healthy` | Quiet tick; update `heartbeat` (`0600`) |
| `Healthy` | `execBad == true` (`syspolicyd` not running or restarted, new `syspolicyd` crash report, `exec.probe` alert/timeout `> 15s`, or `exec.stuck >= 3`) | `Degraded` | Set `DegradedSince`, queue `"degraded"` alert, write `exec-degraded` flag |
| `Degraded` | `!flagPresentAnchored` | `Degraded` | Retry `writeFlag` every tick; on failure set `degraded.flag=unknown` |
| `Degraded` | `execBad || !healthy || gap` | `Degraded` | Reset `HealthySince = ""` |
| `Degraded` | `!execBad && healthy && !gap && HealthySince == ""` | `Recovering` | Set `HealthySince = now` |
| `Recovering` | `now - HealthySince >= clearAfter` | `Healthy` | `removeFlag` (on error stay `Degraded` + `degraded.flag=unknown`), queue CLEARED alert, clear `DegradedSince`/`HealthySince` |

**Levels:** `"ok"`, `"warn"`, `"alert"`, `"critical"`, `"unknown"`.
**Observation Gap:** `now.Sub(lastTick) > 2*interval + 10s` OR `tickDuration > 2*interval + 10s`.
**Resource Checks (alert-only; NEVER set `execBad` or clear `healthy`):** `mem.pressure`, `mem.swap`, `disk.free`, `fseventsd.watchdog`.

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Surface & Validation (`sysadmin/cmd/host-watch/main.go`)
- Self-probe fast path: `host-watch --probe-exec` (exact `len(os.Args) == 2`) -> exit `0` immediately.
- Exit codes: `0` success, `1` `os.Executable()` error or tick error in `--once`, `2` flag validation error.
- Required flags (zero implicit defaults):
  - `--reports-dirs` (CSV of clean abs paths; each dir + `<dir>/Retired` scanned as paired sources)
  - `--tool-report-prefixes` (CSV matching `^[A-Za-z0-9._-]+$`)
  - `--state-dir` (clean abs path; `0700`, caller UID, non-symlink)
  - `--degraded-flag` (MUST equal exact `$HOME/Library/Application Support/host-health/exec-degraded`)
  - `--a2a` (clean abs path), `--as`, `--room`, `--topic` (all non-empty)
  - Exactly one of `--to` (CSV) or `--unaddressed` (bool) — mutually exclusive (`"--unaddressed and --to are mutually exclusive"` / `"--to or --unaddressed"`).
  - `--data-volume` (clean abs mount point for `syscall.Statfs`), `--fseventsd-watchdog-label` (non-empty)
  - Bounded durations: `--interval` `[1s, 1m]`, `--probe-every` `[--interval, 10m]`, `--post-timeout` `[1s, 1m]`, `--clear-after` `[10m, 24h]`.
  - Optional booleans (default `false`): `--notify`, `--once`, `--dry-run`.
- Clean-path rule (syntactic, before filesystem touch): `filepath.IsAbs(p) && filepath.Clean(p) == p`.

### Exec-Degraded Flag Contract (`flag.go`)
- Path: `$HOME/Library/Application Support/host-health/exec-degraded`, mode `0644`.
- Payload (single JSON object + `\n`): `{"reason":"<sorted non-ok syspolicyd/exec k=v or fallback>","since":"<RFC3339 UTC>","host_watch_pid":<int>}`.
- Symlink-safe descriptor walk (`openFlagDir`): requires path below `$HOME`, opens `$HOME` (`O_RDONLY|O_DIRECTORY|O_CLOEXEC`), walks each component via `unix.Openat(..., O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` (`Mkdirat` `0755` on write). Refuses `ELOOP`/`ENOTDIR`.
- Atomic write: `Openat(dirfd, ".<name>.tmp-<pid>-<ns+i>", O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC, 0644)` (up to 6 retries on `EEXIST`), `Chmod(0644)`, `Close`, `Renameat`. Presence: `Fstatat(..., AT_SYMLINK_NOFOLLOW)` requiring `S_IFREG` (symlinks -> `false`). Remove: `Unlinkat(dirfd, name, 0)`.

### Probe Thresholds, Persistence & External Post Contract
- Probe thresholds:
  - `exec.probe`: `/usr/bin/true` (`control`) + `<self> --probe-exec` (`probe`), timeout `15s`. `(err!=nil && control>500ms) -> unknown`; `err!=nil -> alert`; `control>500ms -> warn`; `probe>5s -> alert`; `probe>2s -> warn`; else `ok`. Stale if `now - launchedAt > 2*probeEvery + 15s` or `!launchedAt.After(DegradedSince)`.
  - `exec.stuck`: `/bin/ps -axo pid=,etime=,rss=,state=,comm=`, counts non-zombie (`!HasPrefix(state,"Z")`) absolute non-Apple paths (excluding `/System/`, `/usr/`, `/bin/`, `/sbin/`, `/Library/Apple/`) with `age >= 30s` and `rss <= 256 KiB`. `n >= 20 || (n >= 3 && StuckRising >= 3)` -> `critical`; `n >= 3` -> `alert`.
  - `syspolicyd`: `/bin/launchctl print system/com.apple.security.syspolicy` (`state != "running"` or `runs` increase while running -> `alert`, `execBad=true`).
  - Crash reports: regular filenames only — `^syspolicyd[-_].*\.(ips|spin|hang)$`, `^WindowServer[-_].*\.(ips|spin|hang)$`, `^(<prefixes>)[-_].*\.(ips|spin|hang)$`; `5m` per-class throttle; `10s` scan deadline.
  - Resources (alert-only): `mem.pressure` (`1->ok, 2->warn, 4->alert`), `mem.swap` (`>=0.5->warn, >=0.9->alert`, refuses `used > total`), `disk.free` (`<10%->warn, <5%->alert`), `fseventsd.watchdog` (`disabled` or unloaded -> `alert`).
- `state.json` (`stateVersion = 1`, `0600` atomic write): `{version, seen, seeded_sources, levels, service:{state,runs,pid}, pending, next_seq, acked, in_flight:{first,last}, degraded_since, healthy_since, stuck_rising, last_stuck, last_tick, class_alerted, held_reports}`.
- `heartbeat` (`0600` atomic write): `<RFC3339>\n` per non-readOnly tick.
- `events.jsonl` (`O_CREATE|O_APPEND|O_WRONLY|O_NOFOLLOW|O_NONBLOCK` `0600`, `IsRegular()`): `{"seq":int64,"at":"HH:MM:SSZ","key":string,"text":string}`.
- External `--a2a` post (allowed iff `!once && healthy && (DegradedSince == "" || HealthySince != "")`): argv `["--as", as, "post", room, "--topic", topic, "--kind", "notice", ("--to", to)?, text]`, max `20` entries / `3000 B` (`truncMark = " …[truncated; full text in events.jsonl]"`), `\n` -> `" ⏎ "`, at-least-once via `in_flight` saved prior to exec; stderr diagnostic capped at `200` runes.
- Child runner limits: `maxChildOutput = 1 MiB`, `drainAfterExit = 500ms`; refusal sentinels `errChildHeld` (`"previous child still held"`), `errOutputIncomplete` (ignored on `a2a-post` exit `0`).

## 5. Honest Threat Model, Security & Access Control Invariants

- **Zero Privilege Escalation:** Runs unprivileged; zero `sudo`, zero Keychain reads, zero foreign process kills, zero LaunchDaemon mutations.
- **Symlink & TOCTOU Hardening:** Descriptor-anchored `openat`/`fstatat`/`renameat`/`unlinkat` (`O_NOFOLLOW`) protects the flag directory and leaf against mid-run symlink swaps and same-inode replacements; `events.jsonl` opens with `O_NOFOLLOW|O_NONBLOCK` to prevent FIFO blocking attacks.
- **Honest Liveness Limits:** A fresh `heartbeat` proves only that the watchdog loop ticked; it does NOT prove external notice delivery or host cleanliness. Delivery requires independent external receipt evidence; audits MUST NOT post synthetic messages merely to test delivery.
- **Copy Drift Caveat:** If an external host-ops repo maintains a separate copy of `host-watch`, both copies MUST NOT be presumed identical without hash/test parity verification.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-003` (`sysadmin/cmd/host-watch/main_test.go`, 65 unit/race tests).
- **Runner Tool:** `TOOL-007` (`cd sysadmin && go vet ./... && go test -race -count=1 ./...` offloaded to Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| CLI & Flag Path Safety | `TestValidate`, `TestValidateAddressingIntent`, `TestFlagFileSafety` | `TestPathsMustBeClean`, `TestFlagPathExactAndNoSymlinks`, `TestFlagSymlinkAfterStartup`, `TestFlagSwapBetweenCheckAndUse`, `TestFlagSameInodeSwap`, `TestFlagLeafSymlink`, `TestStateDirModes` | `-race`, `go vet` |
| State Machine & Hysteresis | `TestHealthyIsQuiet`, `TestCrashDegradesQueuesThenRecovers`, `TestFlagWriteRetriedDuringIncident`, `TestJudgeProbe` | `TestUnknownEvidenceNeverClears`, `TestProbeBeforeIncidentIsNotEvidence`, `TestObservationGapResetsWindow`, `TestStalledObservationResetsWindow`, `TestDryRunStateDoesNotSuppressLiveFlag`, `TestDryRunLeavesLiveIncident`, `TestOnceIsReadOnly` | `-race`, `go vet` |
| Anti-Stacking & Persistence | `TestBacklogDrainsInBoundedPosts`, `TestDeliveryInvariantRestartAtEachStep`, `TestReportSourcesIndependent`, `TestRetiredMoveIsNotANewReport`, `TestReportThrottle` | `TestHungProbeNotStacked`, `TestRunnerBoundsLaunchStage`, `TestReportScanDeadline`, `TestStalledSourceKeepsOtherAlerts`, `TestStateFormatStrict`, `TestStateTrailingContentRefused`, `TestEventsFileNoFollow`, `TestEventLogFIFODoesNotBlock` | `-race`, `go vet` |

---

### SPEC-004: Read-only security posture, baselines and coverage-aware drift

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r2` (`rev_2bixakqbcnos52gyeuoktghvoy`)

# SPEC-004: Read-Only Security Posture, Baselines, and Coverage-Aware Drift

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room contract for bounded, read-only macOS security posture evidence collection, immutable private persistence baselines, fixed-target indicator-of-compromise (IOC) sweeps, and coverage-aware drift computation (`cmd/mac-security` and `internal/security/{security,observe,posture,persistence,exposure,ssh,ioc,files,json}.go`).

- **Maturity:** `vectors` (unit and `-race` tests cover closed command vocabulary, strict OS output parsers, symlink/TOCTOU refusal, baseline immutability, and coverage-aware drift; root-only and WAN reachability checks remain explicitly unverified/out-of-scope for unprivileged runs).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **Remediation & Host Mutation (non-goal):** `mac-security` MUST NEVER invoke `sudo`, modify firewall/SSH/launchd/system settings, or overwrite existing baseline files.
- **External Tunnel / VPN Provider & Router/WAN Discovery (out of scope):** Live VPN/TUN inspection, packet capture, router UPnP/NAT probing, and external WAN reachability testing are out of scope; local non-loopback listener bindings MUST NOT be claimed as proven WAN reachability.
- **External SSO / Identity & Credential Stores (out of scope):** Keychain secrets, private SSH keys, `authorized_keys` contents, `ssh-add` key comments/fingerprints, sudoers, and federated credentials MUST NOT be read or emitted.
- **External Ops & Board Publishing Plane (out of scope):** Raw scan reports remain local private artifacts; any external summary/export pipeline MUST run an explicit sanitizer stripping secrets, auth headers, and private URLs.

## 2. Terminology & Numbered Rule Inventory

- **Coverage-Aware Drift:** Baseline comparison that reports `removed` entries ONLY for sources whose coverage status is `"ok"` in BOTH the baseline and current snapshots, listing every non-`"ok"` source in `drift.unknown`.
- **Safe Parent Chain (`safeParents`):** Ancestor traversal via `os.Lstat` verifying every parent directory exists, is a real directory, and has zero symlink components.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-SEC-001` | `decided` | `CommandRunner` MUST enforce a closed 23-command exact-match vocabulary (`path + " " + args`), MUST NEVER invoke a shell or `sudo`, MUST discard `stderr` (`io.Discard`) and set `stdin = nil`, and MUST enforce per-command timeout (`4s`), output cap (`2 MiB`, `ErrOutputLimit`), `WaitDelay = 1s`, and global CLI timeout (`45s`). |
| `MB-SEC-002` | `decided` | Every collector MUST record `started_at`, `finished_at`, `commands` (`CommandEvidence` with nullable `exit_code`), and explicit `status` in `{"ok", "partial", "unavailable"}`. Unavailable, root-gated, truncated, or timed-out evidence MUST remain explicit coverage loss and MUST NEVER be reported as clean or absent. |
| `MB-SEC-003` | `decided` | Persistence baseline capture (`SaveBaseline`) MUST validate the snapshot, enforce `<= 2 MiB`, verify `safeParents(path)`, and create a new private file (`O_WRONLY|O_CREATE|O_EXCL`, mode `0600`), refusing any overwrite and removing partial files on write/close failure. |
| `MB-SEC-004` | `decided` | `LoadBaseline` and `LoadRules` MUST read via `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` with pre/post `os.SameFile` inode verification (`readFile`, `<= 2 MiB`), enforce strict JSON (`strictJSON` max nesting depth `64`, zero duplicate keys, zero trailing tokens, `DisallowUnknownFields`, zero case-folded member aliases, non-null required fields), and fail closed on any ambiguity. |
| `MB-SEC-005` | `decided` | `Compare(old, current)` MUST report `removed` entries ONLY when `covOld[src] == "ok" && covNew[src] == "ok"`; any source with `partial` or `unavailable` coverage in either snapshot MUST be emitted in sorted `drift.unknown`. |
| `MB-SEC-006` | `decided` | SSH inspection MUST NOT expand `Include` directives, MUST NOT open `authorized_keys` files (existence via `Lstat` only), and MUST suppress `ssh-add -l` fingerprints and comments (reporting `agent_key_count` only). IOC reports MUST expose only rule IDs and match counts, NEVER patterns or matched file/network content. |
| `MB-SEC-007` | `open` | Stable identity projection for `login-items`, `profiles`, and `system-extensions` remains open; those inventory sources MUST remain `"partial"` and excluded from persistence drift until platform-validated projections are specified. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Valid CLI args, valid macOS host (`runtime.GOOS == "darwin"`), validated IOC/baseline JSON, and safe parent chain; scan/baseline/diff executes.
  - `Refuse`: Unknown command/flags/extra args or invalid `--ioc-file` (exit `2`); non-macOS, corrupt baseline, existing baseline target, or unsafe symlink ancestor (exit `1`).
  - `Close`: Bound command execution at `4s`/`2 MiB` (`"interrupted"` / `"output_limit"`), persistence walk at depth `32` / `10000` entries, SSH config scan at depth `8` / `128` entries, and mark affected source `"partial"` or `"unavailable"`.

### Execution Pipeline & Data Model
| Command | Pipeline | Output (exit `0`) | Error Exits |
| --- | --- | --- | --- |
| `scan` | `Persistence` + `Exposure` (5 checks) + `Posture` (5 checks) + `SSH` + `IOC` = 13 checks | `Report{schema:1, generated_at, checks, persistence}` | `2` usage/IOC; `1` non-darwin/IO |
| `baseline --file P` | `Persistence` -> attach `evidence` -> `SaveBaseline(P)` (`O_EXCL`, `0600`) | `Snapshot{schema:1, captured_at, evidence, entries, coverage}` | `2` usage; `1` exists/unsafe/IO |
| `diff --file P` | `LoadBaseline(P)` -> live `Persistence` -> `Compare(old, snap)` | `Drift{schema:1, compared_at, added, changed, removed, unknown}` | `2` usage; `1` load/compare/IO |

**Core Types & Enums:**
- `Check.Status`, `Coverage.Status`: `"ok" | "partial" | "unavailable"`.
- `CommandEvidence.Status`: `"ok" | "unavailable" | "interrupted" | "output_limit"`.
- `Finding.Severity`: `"info" | "warning" | "critical"`.
- `Entry`: `{source, path (clean relative, non-empty, not ".."/"../"), sha256 (64 lowercase hex), mode (0..0777)}`.
- `Listener`: `{pid, owner_uid, bind, protocol}` (no process name or argv).

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Surface & Exit Codes (`cmd/mac-security/main.go`)
- Subcommands:
  - `mac-security scan [--json] [--ioc-file PATH]` (rejects `--file`)
  - `mac-security baseline --file NEW_PATH [--json]` (requires `--file`)
  - `mac-security diff --file BASELINE [--json]` (requires `--file`)
  - `mac-security version` -> `mac-security <Version> <Commit> <BuildDate>`
  - `mac-security help | --help` -> exit `0`
- Output routing: `--json` emits indented JSON (`"  "`) to stdout and 1-line summary to stderr; without `--json`, 1-line summary to stdout.
- Exit codes: `0` completed (findings or partial coverage may exist), `1` operational error (`cannot load valid baseline`, `mac-security requires macOS`, `home unavailable`, save/compare/encode failure), `2` usage / unknown command / extra args / invalid `--ioc-file` / duplicate or excessive (`> 128`) IOC rules.

### Closed 23-Command Read-Only Vocabulary (`internal/security/security.go`)
`CommandRunner` admits ONLY exact `path + " " + strings.Join(args, " ")` matches (any other command returns `"command not allowed"`):
1. `/usr/sbin/lsof -nP -i -Fpn`
2. `/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN -Ts -F pufPnT`
3. `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`
4. `/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode`
5. `/sbin/pfctl -s info`
6. `/usr/bin/csrutil status`
7. `/usr/sbin/spctl --status`
8. `/usr/bin/fdesetup status`
9–14. `/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate {AutomaticCheckEnabled|AutomaticDownload|ConfigDataInstall|CriticalUpdateInstall|AutomaticallyInstallMacOSUpdates}` and `/Library/Preferences/com.apple.commerce AutoUpdate`
15. `/usr/bin/defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info CFBundleShortVersionString`
16. `/usr/bin/profiles list -output stdout-xml`
17. `/usr/bin/systemextensionsctl list`
18. `/usr/bin/sfltool dumpbtm`
19. `/usr/bin/crontab -l`
20. `/usr/sbin/systemsetup -getremotelogin`
21. `/usr/sbin/systemsetup -getremoteappleevents`
22. `/bin/launchctl print-disabled system`
23. `/usr/bin/ssh-add -l`

### 13 Scan Checks, Parsers & Closed Schemas
- **Persistence (`persistence`):** 8 fixed dirs (`system-daemons`, `system-agents`, `apple-daemons`, `apple-agents`, `user-agents`, `periodic`, `cron-files`, `privileged-helpers`, walk depth `<= 32`, `maxEntries = 10000`) + 4 command sources (`user-cron` fingerprinted as `Path="inventory", Mode=0` on non-empty success; `login-items`, `profiles`, `system-extensions` stay `"partial"`).
- **Exposure (5 checks):** `listeners` (strict `lsof -F pufPnT` parser: `p`, `u`, `f`, `P=TCP`, `n` host:port, `T` `ST=LISTEN`/`QR=<digits>`/`QS=<digits>`, trailing `\n` required; always `"partial"`, `RequiresRoot: true`; warns `non_loopback_listener`), `application_firewall` (`State = 0|1|2`), `stealth_mode` (`is on|is off`), `packet_filter` (`pfctl -s info`, strict regexes, `RequiresRoot: true`), `sharing` (`launchctl print-disabled system`, rejects duplicate labels; `remote_login`, `screen_sharing`, `file_sharing`, `remote_management`; always `"partial"`).
- **Posture (5 checks):** `sip`, `gatekeeper`, `filevault`, `software_update` (6 defaults keys: all 6->`ok`, 1..5->`partial`, 0->`unavailable`), `xprotect` (`^[0-9]+(?:\.[0-9]+){0,3}$`, `<= 64` chars, always `"partial"`).
- **SSH (`ssh`):** fixed `~/.ssh/config`, `/private/etc/ssh/ssh_config`, `config.d/*.conf` (depth `<= 8`, `<= 128` entries; warns `forward_agent`, `Include` sets `"partial"`), `Lstat` presence of `authorized_keys`, `ssh-add -l` count only (`f[1]` starts with `"SHA256:"`).
- **IOC (`ioc`):** 13 default rules + optional `--ioc-file` JSON array of `{"id", "target", "pattern"}` (`<= 128` total, unique `ID` `1..64` `[A-Za-z0-9-_]`, `Pattern` `1..256`). Closed targets: `"tmp-name"` (`/private/var/tmp`, glob no `/`), `"launch-name"` (`/Library/Launch{Daemons,Agents}`, glob no `/`), `"shell-content"` (`/private/etc/zsh*`, substring), `"network"` (`lsof -nP -i -Fpn` `n` lines, substring). Matches emit `critical` `ioc_match` with rule ID and count only.
- **Baseline JSON (`LoadBaseline`):** exact closed keys — `Snapshot`: required `{schema, entries, coverage}`, optional `{captured_at, evidence}`; `Entry`: `{source, path, sha256, mode}`; `Coverage`: required `{source, status}`, optional `{detail}`. No nulls, no duplicates, no case aliases, `schema == 1`, unique sources and `source+"/"+path`, valid coverage enums, declared sources only, `mode <= 0777`, 64 lowercase hex `sha256`.

## 5. Honest Threat Model, Security & Access Control Invariants

- **No Clean-Host Guarantee:** Absence of IOC hits, exit code `0`, or empty first-baseline diff NEVER proves host cleanliness. Kernel extensions, other users, root SSH keys, sudoers, process argv, encrypted C2, nested temporary payloads, and non-system setuid binaries are explicitly outside coverage.
- **Symlink & Replacement Protection:** `readFile` checks `safeParents`, `Lstat` regular `<= 2 MiB`, `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, and post-open `os.SameFile(before, after)`.
- **Secret Suppression:** Command `stderr` is unconditionally discarded; `ssh-add -l` comments/fingerprints and IOC plugin patterns/matched payloads never enter JSON output.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-004` (`cmd/mac-security/main_test.go`, `internal/security/{security,posture,persistence,exposure,ssh,ioc}_test.go`; fixture `internal/security/testdata/lsof-listen-host-261018.txt`).
- **Runner Tool:** `TOOL-003` (`go vet ./... && go test -race -count=1 ./cmd/mac-security ./internal/security` offloaded to Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Command Runner & Posture | `TestObserveEvidence`, `TestPostureStrictProtectionStates`, `TestPostureXProtectVersionIsLimitedEvidence` | `TestRunnerClosedVocabularyAndOutputBound`, `TestPostureUpdatePreferencesDoNotInventDefaults`, `TestSecurityCollectorsFixedCommandsAndAbsentEvidence` | `-race`, `go vet` |
| Exposure & SSH | `TestExposureListenerParserRealLsof`, `TestExposureListenerParserQueueFields`, `TestExposureFirewallStrictStates`, `TestSSHHygieneDeclarationsAndSecretSuppression` | `TestExposureListenerParser`, `TestExposureListenerEmptyAndFailure`, `TestExposurePacketFilterStrictState`, `TestExposureSharingCoverage`, `TestSSHDoesNotExpandPrivateKeyInclude`, `TestSSHUnsafeConfigDirectoryPartial` | `-race`, `go vet` |
| Persistence, Baselines & IOC | `TestPersistenceDriftAndLostCoverage`, `TestIOCPlantedAndHarmlessControl`, `TestMergeIOCRules` | `TestCommandValidation`, `TestBaselinePrivateNoOverwriteAndValidation`, `TestPersistenceSymlinkAndCancellation`, `TestBaselineRejectsAmbiguousMembers`, `TestBaselineRejectsCaseAliases`, `TestMissingSourceUnsafeAncestor`, `TestPersistenceEntryBound`, `TestIOCPluginClosedTarget` | `-race`, `go vet` |

---

### Hardware-backed key custody, SSH signer and KEK boundary

- **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Depth:** `1` · **Revision:** `r1` (`rev_ttywcpg75r5mdblm3zjmf2pfte`)
- **Grounded On:** `AXIOM-001`

1. Abstract, Scope & Non-Goals
Govern mac-keyvault, Secure Enclave helper, SSH agent and mac-keyvault-kek. Excludes attended provisioning, ACL changes and production binary rebuilds in this audit. Maturity: prose. Acceptance does not certify implementation conformance.

2. Terminology & Numbered Rule Inventory
MB-KV-001 [decided]: Key operations MUST validate service/purpose/kind/version and record invariants before private-key use; malformed or ambiguous signer messages MUST be refused.
MB-KV-002 [decided]: SSH agent MUST enforce pinned keys, peer/socket policy, namespace and expiry; audit failure MUST withhold the signature.
MB-KV-003 [decided]: KEK release MUST require the bound caller identity and hardened runtime checks; unsupported or forged clients MUST receive no plaintext key.

3. State Machine, Verdict Semantics & Data Model
Signer: hello -> one response per request -> EOF Close. SSH unlock expires and confirmation follows configured sign/unlock policy. KEK unwrap is a single authenticated socket request. Refuse unknown metadata, usage, key generation or private-operation authority. Admit means validated authority/input; Refuse means no authorized mutation; Close means terminate the bounded request or record incomplete coverage.

4. Wire / CLI / Config / Registry Contract
Key labels derive from works.relux.mac-keyvault.<kind>.<service>.<purpose>.v<N>; schema-2 records carry policy. signer serve uses JSONL contract 1; duplicate/unknown members and extra documents MUST fail closed. SSH sockets require owned private directories; KEK audit is metadata-only and hash-chained.

5. Threat Model, Security & Access Control
Nonextractable key custody does not prevent authorized misuse by a compromised admitted caller. Secure Enclave keys are device-bound; user-presence operations remain owner-only. Tests MUST confine Keychain access before initialization and MUST NOT rebuild installed custody binaries.

6. Conformance Matrix, Vectors & Race Gates
Sources: internal/keyvault, signerclient, keychaingate, kek; pkg/kekclient; scripts/keyvault-test-confined.sh. Positive: fake-backed signing, SSH verification and KEK envelope; negative: duplicate JSON, expired unlock, wrong peer, failed audit and forged record. Run confined go test -race -count=1 and go vet. Real Keychain, Secure Enclave, Touch ID and live KEK release remain deliberately untested without attended authorization. Full refusal-code coverage and independent dual implementation remain open; they MUST NOT be claimed without evidence.

---

### Operational diagnostics, process priority and repository hygiene

- **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Depth:** `1` · **Revision:** `r1` (`rev_fn3pn4jkzlgtucrbspbjuz6xqy`)
- **Grounded On:** `AXIOM-001`

1. Abstract, Scope & Non-Goals
Govern mac-load-profile, prio-audit, suite-audit and workspace evidence lifecycle across both repositories. Excludes live tunnel diagnosis on m1max and automatic scheduling or session restarts. Maturity: prose. Acceptance does not certify implementation conformance.

2. Terminology & Numbered Rule Inventory
MB-OPS-001 [decided]: Process evidence MUST use PID/parent/birth/cwd/executable facts; it MUST NOT expose argv/env credentials or authorize broad-pattern kills.
MB-OPS-002 [decided]: suite-audit MUST group nested test binaries under their outer suite and report overlap honestly; compilation-only work remains a visibility limit.
MB-OPS-003 [decided]: Scratch and test/build caches MUST remain under /tmp or TMPDIR. Before legacy tree removal, valued decisions MUST be promoted to Axiloom and running artifact references checked.

3. State Machine, Verdict Semantics & Data Model
Audit snapshot -> parsed or refused -> evidence receipt. Priority findings compare selected processes and ancestry with explicit floor; missing ancestry is incomplete evidence. A test result is pass/fail/unverified independently from host health. Admit means validated authority/input; Refuse means no authorized mutation; Close means terminate the bounded request or record incomplete coverage.

4. Wire / CLI / Config / Registry Contract
prio-audit requires --ps or --input, --names and --min-pri. suite-audit requires --ps or --input. mac-load-profile capture/snapshot/inspect must use an explicit /tmp artifact directory; tunnel commands are reserved for work-mac under AXIOM-001. Existing CLI defaults that create .temp remain a migration finding until separately fixed.

5. Threat Model, Security & Access Control
Reading a snapshot never grants authority to restart another session. Legacy task records may contain sensitive evidence; relocation MUST preserve private custody and MUST NOT publish raw contents. Global profile/runtime state MUST remain untouched by workspace cleanup.

6. Conformance Matrix, Vectors & Race Gates
Sources: local-sysadmin/cmd/{prio-audit,suite-audit}, cmd/mac-load-profile, internal/loadprofile and workspace instructions. Positive: valid ancestry and nested suites; negative: malformed snapshots, overlaps and low-priority ancestor. Run local-sysadmin -race and go vet. No live tunnel action forms part of this audit; unresolved default-path migration stays explicit. Full refusal-code coverage and independent dual implementation remain open; they MUST NOT be claimed without evidence.

---

### Retained netfilter digest wire contract and aggregate-only rendering

- **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Depth:** `1` · **Revision:** `r1` (`rev_kyabn4q6s6rpelxfzdgzxwjwoy`)
- **Grounded On:** `SPEC-002`

1. Abstract, Scope & Non-Goals
Add an optional retained netfilter section to the existing local split digest and render aggregate-only status in fw-digest. Maturity: prose. Excludes flow-count inference, full code identity, novelty claims, enforcement, service restart and message delivery.

2. Terminology & Numbered Rule Inventory
MB-DIG-001 [decided]: Producer MUST count retained event rows in an inclusive validated window, MUST separate inbound/outbound/unknown direction, and MUST NOT describe rows as complete flow counts.
MB-DIG-002 [decided]: Consumer MUST distinguish supported, unsupported and invalid; missing/unknown schema is unsupported, malformed known-schema data is invalid, never verified-empty.
MB-DIG-003 [decided]: Coverage and journal availability MUST remain independent of event counts and current collection enablement. Renderer MUST expose only validated scalar aggregates and fixed enums, never app/host rows or raw errors.
MB-DIG-004 [decided]: Existing legacy split fields and text prefix MUST retain their prior semantics. Invalid state MUST refuse before any partial JSON emission.

3. State Machine, Verdict Semantics & Data Model
Read retained state -> validate -> available or history_absent; independent journal status verified/unavailable/invalid. Admit validated known-schema aggregates; Refuse malformed known-schema input; Close incomplete history as explicit unavailable. Coverage status is covered/partial/unavailable; eviction, stalls, legacy gaps and truncation remain explicit.

4. Wire / CLI / Config / Registry Contract
mac-firewall watch digest --json --split MUST invoke SplitWithNetfilter. netfilter schema mac-infra.netfilter-digest/v1, basis retained_events. Closed fields: schema,basis,status,reason,collection_status,capabilities,window,per_app,destinations,unsigned_or_adhoc_outbound,odd_ports,known_fp,alarms. Counts, tuple ordering and sums MUST reconcile; duplicate decoded JSON keys, trailing data, invalid integers/UTF-8/windows and unknown members MUST invalidate known-schema sections. Full flow counts, code identity and novelty remain unavailable. Journal failures use fixed reason codes without payload/error text.

5. Threat Model, Security & Access Control
Retained destination tuples are local private evidence, not an external export. Consumer MUST drop all such rows before rendering. Journal reader MUST verify the retained chain without creating/repairing history. Same-UID storage tampering and incomplete historical collection remain limitations. No secret, credential, internal URL or raw error may enter rendered output; no live enforcement or notice is authorized by generating a digest.

6. Conformance Matrix, Vectors & Race Gates
Producer fixtures cover exact windows, coverage boundaries, eviction/stall precedence, unavailable/empty journals and chain failures. Consumer tests MUST independently reject duplicate/unknown fields, malformed counts, mismatched aggregates and bad coverage while preserving admitted Unicode locally. Cross-repository fixtures MUST match byte-for-byte and real producer output MUST parse in the consumer. Run Go -race -count=1 plus vet on producer/CLI and consumer. Run a private read-only generation/render smoke without posting; full refusal coverage and live scheduled delivery remain unclaimed.

---

