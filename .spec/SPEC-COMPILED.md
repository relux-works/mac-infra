# Mac Bastion — Unified Compiled Specification

- **Project ID:** `proj_xqgisz7wvigfq23tcoa52pgrhi`
- **Board Sequence (`board_seq`):** `308`
- **Published Nodes:** `17` (`17` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-001` — AXIOM-001: Workstation safety, custody and honest operational evidence](./specs/AXIOM-001.md) (`accepted`)
- **3. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-001` — SPEC-001: Declarative application firewall and shadow observation](./specs/SPEC-001.md) (`accepted`)
  - [`SPEC-002` — SPEC-002: Netfilter identity, protected enforcement and incident journal](./specs/SPEC-002.md) (`accepted`)
  - [`SPEC-003` — SPEC-003: Host health watchdog and heavy-lane admission](./specs/SPEC-003.md) (`accepted`)
  - [`SPEC-004` — SPEC-004: Read-only security posture, baselines and coverage-aware drift](./specs/SPEC-004.md) (`accepted`)
  - [`SPEC-005` — SPEC-005: Hardware-backed key custody, signer contract 1, SSH agent bridge and KEK boundary](./specs/SPEC-005.md) (`accepted`)
  - [`SPEC-006` — SPEC-006: Operational diagnostics, profiling and workspace hygiene](./specs/SPEC-006.md) (`accepted`)
  - [`SPEC-007` — SPEC-007: Retained netfilter digest wire contract and aggregate-only rendering](./specs/SPEC-007.md) (`accepted`)
  - [`SPEC-008` — SPEC-008: Local Camera Capture, Retention, and Bounded Frame-Event Hook Contract](./specs/SPEC-008.md) (`accepted`)
- **7. Executable Conformance Suites**
  - [`CONF-001` — CONF-001: Declarative Firewall & Shadow Watch Conformance Suite](./specs/CONF-001.md) (`accepted`)
  - [`CONF-002` — CONF-002: Netfilter Identity, Protect-List & Incident Journal Conformance Suite](./specs/CONF-002.md) (`accepted`)
  - [`CONF-003` — CONF-003: Host Health Watchdog & Exec-Degraded Flag Conformance Suite](./specs/CONF-003.md) (`accepted`)
  - [`CONF-004` — CONF-004: Read-Only Security Posture, Baselines & Drift Conformance Suite](./specs/CONF-004.md) (`accepted`)
  - [`CONF-005` — CONF-005: Keyvault Golden Signer Contract 1, SSH Agent & KEK-1 Conformance Suite](./specs/CONF-005.md) (`accepted`)
  - [`CONF-006` — CONF-006: Diagnostics, Profiling, Cleanup Planning & Policy Journal Conformance Suite](./specs/CONF-006.md) (`accepted`)
  - [`CONF-007` — CONF-007: Retained Netfilter Digest Wire v1 Conformance Vector Suite](./specs/CONF-007.md) (`accepted`)
  - [`CONF-008` — CONF-008: Local camera capture, retention & frame-event hook conformance suite](./specs/CONF-008.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-001: Workstation safety, custody and honest operational evidence

- **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r3` (`rev_ludjkul2yn2gxq3ivhfb7xfcu4`)
- **Supports:** `SPEC-001`, `SPEC-002`, `SPEC-003`, `SPEC-004`, `SPEC-005`, `SPEC-006`, `SPEC-008`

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

- **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_wztuvqlwxv3o4pl7npjjoxjvcy`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-001`, `SPEC-007`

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

- **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_qu3274pxnvwkfz4tcbiwbss5qa`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-002`, `SPEC-007`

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

- **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_y4th3keu4gi6acspxlfjeadmu4`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-003`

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

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_l5iy4lqv46ngvwidxgeddkalrm`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-004`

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

### SPEC-005: Hardware-backed key custody, signer contract 1, SSH agent bridge and KEK boundary

- **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_qk6mny4rva46k55owyofnnyrme`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-005`

# SPEC-005: Hardware-Backed Key Custody, Signer Contract 1, SSH Agent Bridge, and KEK Boundary

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room contract for hardware-backed P-256 key custody on macOS: the `mac-keyvault` CLI and schema-2 record model (`cmd/mac-keyvault`, `internal/keyvault`), the JSONL Signer Contract 1 server and stdlib-only Go consumer client (`internal/keyvault/signerclient`), the CryptoKit Secure Enclave helper (`cmd/mac-keyvault-enclave`), the restricted OpenSSH agent bridge and confirmation dialog (`ssh-agent`, `confirm-dialog`), the service Key Encryption Key (KEK) unwrap/rebind broker (`cmd/mac-keyvault-kek`, `internal/keyvault/kek`, `pkg/kekclient`, contract `kek-1`), and pre-init Keychain test confinement (`internal/keyvault/keychaingate`, `scripts/keyvault-test-confined.sh`).

- **Maturity:** `vectors` (93-file golden wire corpus in `internal/keyvault/testdata/signer-v1/`, 21/21 stream error codes covered in both directions, confined `-race` suites for vault/SSH/KEK; live Keychain, Secure Enclave, and Touch ID presence tests require an attended GUI session and remain unverified over headless SSH).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External SSO / Identity & Grant Provider (out of scope):** Federated login, token issuance, OIDC/SAML claims, and remote authorization registries (for example, external SSO/PKI issuers) are out of scope. Consumers interact with `mac-keyvault` solely via Signer Contract 1 (`signer serve`), restricted OpenSSH agent sockets, or `kek-1` local UNIX sockets.
- **External Agent Runtime / Seat Provider (out of scope):** Supervised agent orchestration, seat sandboxing, and policy approvals outside local OS peer-UID/code-signature checks are out of scope.
- **External Tunnel / VPN Provider (out of scope):** Downstream consumers signing tunnel authorization statements (such as `works.relux.vpn-core.authorize/v1`) or unwrapping tunnel store KEKs are external subsystems; `mac-keyvault` only validates local digest/statement format and hardware custody gates.
- **Migration of Pre-Existing Keys (non-goal):** Only newly created keys under `works.relux.mac-keyvault.` enter the vault; existing SSH/Git/Keychain keys outside the prefix MUST NEVER be read, imported, modified, or deleted.

## 2. Terminology & Numbered Rule Inventory

- **Vault Label:** Derived key identifier `works.relux.mac-keyvault.<kind>.<service>.<purpose>.v<N>` (`N >= 1`). Callers address items strictly via `<service>/<purpose>` (`--kind`, `--version`); raw labels are refused with `foreign_label`.
- **Fingerprint:** `base64.RawURLEncoding(SHA-256(DER(SPKI)))`.
- **Presence Enforcement:** Touch ID or login password via a fresh `LAContext` (`SecAccessControlCreateFlags` `.privateKeyUsage | .userPresence`, zero reuse window), verified before every presence signature with a silent probe that MUST fail.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-KV-001` | `decided` | Every CLI and stream operation MUST enforce prefix isolation (`RequireOwnLabel`), strict address grammar (`service`/`purpose` `^[a-z0-9-]{1,40}$`), strict single-document JSON decoding (`CheckDocument` + `DisallowUnknownFields`, rejecting duplicate decoded/Unicode-escaped member names at every depth), and the full per-kind 17-row invariant table (`ValidateStored`) BEFORE touching Security.framework or private keys. |
| `MB-KV-002` | `decided` | `signer serve` (Contract 1) MUST pin the resolved generation `version >= 1` at the hello line for the entire session (immune to subsequent `rotate`), MUST emit only closed `StreamErrorCodes` (21 codes), MUST fold every ECDSA P-256 signature to low-S (`s <= n/2`) and re-verify under its own SPKI before emitting, and MUST check member presence before value decoding. |
| `MB-KV-003` | `decided` | `signerclient.Client` MUST judge raw JSON lines before typed decode (`DecodeObject`/`CheckDocument`), MUST enforce closed envelope shapes and hello/result identity binding (re-verifying `pub` fingerprint, `sign` signature via `crypto/ecdsa`, `verify` verdict, and `describe` via `ValidateStored`), and MUST kill the server and permanently fail with `ErrProtocol` on any violation. |
| `MB-KV-004` | `decided` | `--enclave` keys MUST store device-bound CryptoKit blobs (`0600` in owned `0700` dir) with atomic `O_NOFOLLOW`/`RENAME_EXCL` I/O and MUST NEVER silently fall back to software Keychain. `--user-presence` signatures MUST run a silent probe first and refuse (`presence_not_enforced`) if it succeeds. |
| `MB-KV-005` | `decided` | `ssh-agent` MUST expose ONLY `REQUEST_IDENTITIES (11)` and `SIGN_REQUEST (13)` for explicitly version-pinned keys (`1..32`), enforce kernel peer UID (`LOCAL_PEERCRED`), refuse pre-existing sockets, enforce wall-clock `--unlock-for` expiry (`(0, 24h]`), parse strict `PROTOCOL.sshsig` when `--sign-namespace` is set, and withhold signatures fail-closed if `--audit-log` write+`fsync` fails. |
| `MB-KV-006` | `decided` | `mac-keyvault-kek` (Contract `kek-1`) MUST authenticate callers via `LOCAL_PEERTOKEN` + `SecCodeCheckValidity` (`kSecCSNoNetworkAccess`), require valid 40-hex `CDHash`, hardened runtime (`0x10000`), library validation (`0x2000`), and `!GetTaskAllow`, re-verify identical peer identity AFTER ECIES decrypt, `fsync` the SHA-256 hash-chained audit log BEFORE returning plaintext KEK, and zero all KEK buffers on every path. |
| `MB-KV-007` | `open` | Non-`key` record creation (`public-key`, `certificate`, `secret`), `ec-p384`/`rsa-3072` primitives, `export-private`, and attended production binary rebuilds remain reserved/open; implementations MUST refuse them with `unsupported_kind`, `unsupported_algorithm`, or `unsupported_primitive`. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Input syntax, schema-2 invariants, primitive registry row, usage/validity gates, peer credentials, and audit persistence succeed; operation executes.
  - `Refuse`: Policy or contract violation (`exit 3` for policy refusals, `exit 2` for usage, `exit 1` for operational/security/signature-invalid failures); zero private-key operation or store mutation occurs.
  - `Close`: EOF on `signer serve` stdin (`exit 0`); kill server & mark client broken on `ErrProtocol`/`ErrContract`; unlink same-inode socket and exit on `ssh-agent` expiry or single-request `kek-1` completion.

### Core State Machines
| Component | Lifecycle | Failure / Termination |
| --- | --- | --- |
| Signer Contract 1 | `Start` -> `Hello(contract=1, version>=1, fingerprint)` -> `Loop(describe\|pub\|sign\|verify)` -> `EOF` (`exit 0`) | Startup failure -> 1 error hello + exit `1\|2\|3`; request error -> error response, stream continues; client protocol mismatch -> kill + `ErrProtocol` |
| SSH Agent Bridge | Validate flags/keys -> open+lock `--audit-log` -> unlock confirm (if `unlock\|both`) -> create `0600` socket -> serve `11`/`13` (max `16` peers, `2m` deadline) -> unlink same-inode socket | Expiry (`1s` wall-clock poll), `SIGINT`/`SIGTERM`, or audit `Append` failure (withholds sig, marks log broken) |
| KEK Broker (`kek-1`) | Create fresh `0600` socket (`< 104 B`, `umask 0177`) -> print `"listening <PATH>\n"` -> accept 1 conn (`10s` timeout) -> pre-check peer -> read 1 JSONL `unwrap\|rebind` -> decrypt ECIES -> re-check identical peer & requirement -> `fsync` hash-chained audit -> write response -> zero KEK & unlink | Any gate/audit error -> zero KEK, append `refused` audit entry (when audit healthy), emit closed error code |

**Schema-2 `Record` (18 fields, persisted in `kSecAttrApplicationTag` / enclave JSON `tag`):**
`schema` (`2`), `kind` (`"key"|"public-key"|"certificate"|"secret"`), `service`, `purpose`, `version` (`>=1`), `title` (`<=80` runes), `description`, `algorithm` (`"ec-p256"` for keys; `"aes-256-gcm"|"opaque"` for secrets), `store` (`"keychain"|"enclave"`), `extraction` (`"none"|"human"|"agent"`; enclave MUST be `"none"`), `usages` (non-empty canonical subset of `["sign","verify","wrap","encrypt","decrypt","attest"]`), `format` (`{public?, signature?, envelope?}`), `created` (RFC3339 UTC), `origin` (`{user, host, tool, source: "generated"|"imported:<64hex>"}`), `issuer` (`*{dn, fingerprint}`, null on non-certs), `validity` (`{not_before, not_after}`, `not_before` null on non-certs), `meta` (open map rejecting 23 `ReservedMetaNames`, scalar JSON values preserving exact `json.Number`), `user_presence` (`bool, omitempty`).
**Derived View Fields:** `label`, `fingerprint`, `exposure` (`"never"|"process"|"unknown"`), `operations`, `findings` (`"validity_expired"`, `"record_unreadable"`, `"unsupported_primitive"`, `"record_invalid:<code>"`).

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### Error Contract Registry (`internal/keyvault/signerclient/codes.go` — 39 codes, 21 stream codes)
- **Exit 2 (Usage) [1 code, stream]:** `usage`.
- **Exit 1 (Operational Failure) [6 codes, all stream]:** `failure`, `not_found`, `missing_entitlement` (OSStatus `-34018`), `security`, `unsupported_primitive`, `signature_invalid`.
- **Exit 3 (Policy Refusal) [32 codes]:**
  - *Stream (14):* `foreign_label`, `invalid_service`, `invalid_purpose`, `invalid_kind`, `metadata_unknown`, `invalid_digest`, `invalid_signature`, `high_s_refused`, `usage_refused`, `expired`, `invalid_public_key`, `bad_request`, `missing_id`, `unknown_op`.
  - *Non-stream (18):* `duplicate`, `confirmation_required`, `unsupported_store`, `invalid_schema`, `invalid_version`, `invalid_created`, `invalid_origin`, `unsupported_kind`, `invalid_algorithm`, `unsupported_algorithm`, `invalid_usages`, `invalid_format`, `invalid_extraction`, `invalid_generate`, `invalid_meta`, `invalid_title`, `invalid_issuer`, `invalid_validity`.
- **CLI atomic lock:** `~/Library/Application Support/mac-infra/keyvault/init.lock` (`0700`/`0600`, `flock(LOCK_EX)`).

### Signer Serve Contract 1 (`mac-keyvault signer serve --address <S>/<P> [--kind key] [--version N]`)
- **Hello (stdout line 1):**
  - OK: `{"contract":1,"ok":true,"result":{"tool":"mac-keyvault","tool_version":S,"address":"S/P","kind":K,"version":N,"label":L,"fingerprint":FP,"ops":["describe","pub","sign","verify"]}}`.
  - Startup refusal: `{"contract":1,"ok":false,"error":{"code":C,"message":M,"hint":H,"os_status"?:int}}` + CLI exit `1|2|3`.
- **Requests (`{"id":<string|number>,"op":...}`):**
  - Allowed extra members (presence checked before decode): `describe` (none); `pub` (`format`: `"spki-der"` default | `"spki-pem"`); `sign` (`digest` 64-hex, `format`: `"ecdsa-der-low-s"` | `"ecdsa-raw"`); `verify` (`digest` 64-hex, `signature` hex, `format`, `allow_high_s` bool).
  - Responses: `{"id":<echo>,"ok":true,"result":{...}}` or `{"id":<echo>,"ok":false,"error":{code,message,hint,os_status?}}`. ONLY `verify` MAY include `result` with `ok:false`, and ONLY for `signature_invalid` (`verified:false`) and `high_s_refused` (checked before vault read).

### Secure Enclave Helper, SSH Agent Bridge & Confirm Dialog
- **Enclave blob file:** `~/Library/Application Support/mac-infra/keyvault/enclave/<label>.json` (`0600` in owned `0700` dir, `<= 64 KiB`, `format: "mac-keyvault-enclave/1"`, `{format, label, tag, point, blob}`). Helper binary `mac-keyvault-enclave` resolved strictly sibling to `os.Executable()` (never `PATH`, regular non-symlink, uid/root-owned, `mode & 0022 == 0`, timeouts `15s` silent / `60s` interactive).
- **`ssh-agent` flags:** `--socket ABS` (owned `0700` dir, creates `0600` socket, refuses existing path), `--key S/P@V` (`1..32`, explicit positive version), `--confirm-exec ABS` (clean `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `Setpgid:true`, stdin JSON `SSHConfirmation{purpose:"sign"|"unlock", address, version, fingerprint, sha256?, until?}`), `--confirm-arg`, `--confirm-timeout` (`15s`, `(0, 1m]`), `--confirm-when` (`"sign"|"unlock"|"both"`), `--unlock-for` (`(0, 24h]`), `--sign-namespace` (`^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$`), `--audit-log ABS` (`O_NOFOLLOW`, `0600`, `Nlink==1`, `flock(LOCK_EX|LOCK_NB)`). OpenSSH wire cap `256 KiB`, `flags == 0`, only ops `11`/`13`.
- **`confirm-dialog`:** `--wait` `[1s, 55s]` (default `12s`), max `4096 B` strict JSON stdin, `/usr/bin/osascript` argv-only, exit `0` ONLY on `"Sign|false\n"` or `"Unlock|false\n"`.

### KEK Broker Contract `kek-1` (`cmd/mac-keyvault-kek`, `pkg/kekclient`)
- **Subcommands (exit `0`/`1`/`2`):** `create`, `pub`, `unwrap --address S/P --socket PATH`, `rebind --address S/P --socket PATH`, `audit-verify`.
- **Envelope (`mac-keyvault-kek-envelope`, `v: 1`, `<= 16 KiB`):** `{format, v:1, address, generation, fingerprint, kcv, ecies}` (`kcv = HMAC-SHA256(kek, "mac-keyvault-kek kcv 1")`, `KEKLen = 32`, ECIES `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). Inner `Payload{v:1, address, generation, fingerprint, requirement, install_path, kcv, kek}` MUST match outer header.
- **Closed 2 requirement grammars:** `^cdhash H"([0-9a-f]{40})"$` OR `^certificate leaf = H"([0-9a-f]{40})" and identifier "([A-Za-z0-9][A-Za-z0-9._-]{0,254})"$`. `rebind` refuses cert-bound envelopes and identical cdhash.
- **Wire (`<= 64 KiB`, socket path `<= 103 B`):** `Request{contract:"kek-1", op:"unwrap"|"rebind", address, envelope}` -> `Response{contract:"kek-1", ok, result?, error?}`. Closed 10 error codes: `bad_request`, `caller_refused`, `envelope_invalid`, `not_found`, `expired`, `usage_refused`, `metadata_unknown`, `rebind_refused`, `unsupported_primitive`, `security`.
- **Audit log:** `~/Library/Application Support/mac-keyvault-kek/audit.jsonl` (`0700`/`0600`, `O_NOFOLLOW`, `flock(LOCK_EX)`), `AuditEntry{time, op, address, generation?, caller?, verdict:"answered"|"refused", code?, requirement?, prev}` (`genesis` = 64 `'0'`, `prev = sha256(prevLine)`).

## 5. Honest Threat Model, Security & Access Control Invariants

- **Non-Extractability vs Authorized Misuse:** Keychain and Secure Enclave keys are non-extractable (`kSecAttrIsExtractable=false` at top level), preventing key exfiltration, but cannot prevent an already-compromised admitted caller from requesting authorized signatures while unlocked.
- **ACL Custody Boundary:** Rebuilding `bin/mac-keyvault` or `bin/mac-keyvault-kek` invalidates macOS legacy Keychain ACL trust on existing items; rebuilds are strictly attended owner actions (`scripts/keyvault-build-guard.sh`).
- **Pre-Init Test Confinement:** `scripts/keyvault-test-confined.sh` + `scripts/keyvault-no-keychain.sb` wrap `go test` in `sandbox-exec` denying mach-lookup to 11 Apple security/keychain daemons and writes to `~/Library/Keychains`, paired with `MAC_KEYVAULT_SKIP_KEYCHAIN=1` and `GuardedStore` (`TestLabelPrefix = "works.relux.mac-keyvault.key.test."`).
- **KEK Buffer Zeroing:** `MarshalWithSecret` avoids `encoding/json` pooled buffers and `clear()` zeroes plaintext KEK/response slices before returning.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-005` (`internal/keyvault/testdata/signer-v1/` 93 golden files + `internal/keyvault/signerclient/*_test.go`, `internal/keyvault/*_test.go`, `cmd/mac-keyvault/*_test.go`, `internal/keyvault/kek/*_test.go`, `pkg/kekclient/*_test.go`, `cmd/mac-keyvault-kek/main_test.go`).
- **Runner Tools:** `TOOL-005` (`mac-keyvault` / `signerclient` golden-wire runner + `scripts/keyvault-test-confined.sh`) and `TOOL-006` (`mac-keyvault-kek` / `pkg/kekclient` `-race` suite).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Registry & Record Invariants | `TestErrorContractRegistryComplete`, `TestValidateRecordPerKind`, `TestRunRecordRoundTrip` | `TestRecordInvariantsCoverEveryField`, `TestForgedStoredRecordRefusedEverywhere`, `TestParseSignatureStrictness`, `TestDecodeObject`, `TestCheckDocument` | `-race`, `go vet` |
| Signer Contract 1 Golden Wire | `TestSignerServeGoldenWire` (92 fixtures / 15 sessions), `TestSignerGoldenCoversStreamErrorCodes` (21/21), `TestSignerStreamCodesEmittedByProduction`, `TestSignerServePinsGenerationAcrossRotate` | `TestStartRefusesForeignContractAndSurfacesStartupErrors`, `TestStartRefusesHelloBoundToAnotherIdentity`, `TestClientFailsClosedOnUndeclaredErrorCode`, `TestClientRefusesMalformedEnvelopeBeforeReadingOK`, `TestClientRefusesDuplicateMembers`, `TestClientRefusesResultNotBoundToRequestOrHello` | `-race`, `go vet` |
| Enclave & SSH Agent | `TestSSHAgentOpenSSHGolden`, `TestRunSSHAgentLifecycle`, `TestConfirmDialogGrantsOnlyExplicitButton` | `TestEnclaveInitRefusesWrongPresenceAndNeverFallsBack`, `TestEnclaveSignBindsTheAuthorizedRecord`, `TestSSHAgentClosedProtocol`, `TestSSHAgentWithholdsSignatureWhenAuditFails`, `TestRunSSHAgentUnlockExpires`, `TestConfirmDialogRefusesEverythingElse` | `-race`, `go vet` |
| KEK Broker (`kek-1`) | `TestUnwrapAnswersTheBoundCaller`, `TestCertificateUnwrapConformance`, `TestWrapOpensWithTheKeyAndBindsTheHeader` | `TestUnwrapRefusesOtherOrInjectableCallers`, `TestPeerRevalidationBeforeAnswer`, `TestCertificateRebindNeverConverts`, `TestUnwrapAnswersNothingWhenTheAuditSyncFails`, `TestAuditChainDetectsEdits`, `TestRefusedAnswersAreCleared`, `TestPreflightSocketBudgetAndSideEffects` | `-race`, `go vet` |
| Live Hardware Custody | Attended GUI Keychain/Enclave tests only | Headless SSH skipped via `MAC_KEYVAULT_SKIP_KEYCHAIN=1` (`errSecInteractionNotAllowed -25308`) | Attended only |

---

### SPEC-006: Operational diagnostics, profiling and workspace hygiene

- **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_pixlcbqxt3mzfxgpee4kaea2ey`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-006`

# SPEC-006: Operational Diagnostics, Profiling, and Workspace Hygiene

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room contract for the Mac Bastion read-only operational diagnostics, resource profiling, cleanup planning, and metadata-only policy observation CLI suite: `mac-load-profile` (`internal/loadprofile`, `internal/anyconnect`, `internal/fsevents`), `mac-video-profile` (`internal/videoprofile`), `mac-disk-profile` (`internal/diskprofile`), `mac-cleanup` (`internal/cleanup`, `internal/simcleanup`), and `mac-policy-journal` (`cmd/mac-policy-journal`, `internal/policyjournal`).

- **Maturity:** `vectors` (unit and `-race` tests verify read-only command inventories, symlink/hard-link/dangerous-root refusals, plan hash preflight, and metadata-only policy journaling; default `.temp/` artifact paths on legacy profilers remain a documented migration item tracked for `/tmp` convergence).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External Tunnel / VPN Provider (out of scope):** Live VPN/TUN start, stop, or routing mutation is strictly out of scope. `mac-load-profile tunnel` and `anyconnect` perform read-only process/extension status queries only and MUST NOT execute live tunnel tests on an interactive primary workstation.
- **External Agent Runtime / Seat Provider (out of scope):** Process scheduling, killing runaway sessions, or modifying external agent runtime state (for example, Haligward Sanctuary or IDE agent binaries) is out of scope. `mac-policy-journal` observes ONLY filesystem metadata (`Lstat`/`ReadDir`/`EVFILT_VNODE`) of policy files and MUST NEVER read file contents or mutate external runtime configs.
- **External Host Sysadmin Plane (out of scope):** Fleet-wide `prio-audit`/`suite-audit` orchestration and unattended LaunchAgent installation belong to the external host-ops layer; `mac-cleanup` ships NO general file-deletion subcommand (`clean`) in v1.
- **External SSO / Identity & Grant Provider (out of scope):** Credential discovery, token inspection, and remote auth flows are excluded from all diagnostic collectors.

## 2. Terminology & Numbered Rule Inventory

- **Dangerous Root:** Any protected OS or top-level volume path (`/` , `$HOME`, `/Users`, `/Volumes`, `/Volumes/<vol>`, or exact/descendant under `/System`, `/Library`, `/Applications`, `/bin`, `/sbin`, `/usr`, `/private`, `/var`) that `mac-cleanup` MUST unconditionally refuse.
- **Metadata-Only Observation:** File monitoring restricted strictly to `Lstat`, `ReadDir`, and `O_EVTONLY` `kqueue` vnode events without opening or reading file payload bytes.
- **Plan Hash (`planHash`):** `sha256:<64hex>` commitment over the 12 canonical `hashInputs` fields of a `mac-cleanup` plan used for stale/tamper preflight refusal.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-OPS-001` | `decided` | `mac-load-profile`, `mac-video-profile`, and `mac-disk-profile` MUST execute strictly read-only absolute OS binaries (no `sudo`, `kill`, `killall`, `launchctl` mutations, or `osascript`) with bounded per-command timeouts (`5s–30s`), MUST exclude self/parent PIDs from hot-process reports, MUST never follow symlinks during disk scans, and MUST deduplicate hard links by `(device, inode)`. |
| `MB-OPS-002` | `decided` | `mac-cleanup` `scan`, `xcode`, and `target` MUST operate strictly as read-only planners with NO `clean` deletion CLI subcommand in v1, MUST refuse all 12 DangerousRoots and mount-root `/Volumes/<vol>` targets, MUST enforce realpath containment and user ownership, MUST downgrade symlink candidates to `review_only` (`selected: false`), and MUST write plan JSON with `0700`/`0600` permissions. |
| `MB-OPS-003` | `decided` | `mac-cleanup xcode-runtimes` MUST default to dry-run and, with `--delete`, MUST delete ONLY simulator runtimes reported as BOTH `unavailable` AND `deletable: true`. `mac-cleanup permissions --open` MUST refuse with `errFullDiskAccessRunnerNotImplemented` (exit `1`) to discourage granting broad Full Disk Access to terminals. |
| `MB-OPS-004` | `decided` | `mac-policy-journal` MUST monitor ONLY exact filenames `remote-settings.json` and `policy-limits.json` via `MetadataFS` (`Lstat` and `ReadDir` only, never reading file bodies), MUST reject symlinked ancestors, MUST enforce `0700`/`0600` private journal files with `flock(LOCK_EX|LOCK_NB)` and `Nlink == 1`, and MUST refuse or stop if the journal directory `(dev, ino)` equals any monitored home. |
| `MB-OPS-005` | `decided` | Operators and automated invocations MUST pass an explicit `/tmp` or `TMPDIR` path for `--artifact-dir` / `--json` captures so repository worktrees remain clean; scratch caches MUST live under `/tmp`. |
| `MB-OPS-006` | `open` | Migrating legacy default `.temp/mac-*` artifact roots to `/tmp` (tracked by `HFAIL-003`) and any future v2 `mac-cleanup` apply executor remain open; implementations MUST fail closed (`direct_category_apply_unsupported`, `unsupported_v1`) rather than deleting files implicitly. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Clean absolute paths, validated flags/thresholds, safe root containment, and valid private output target; read-only capture, plan, or metadata observation proceeds.
  - `Refuse`: Bad flags/thresholds (`exit 2`); dangerous root, symlink escape, ownership mismatch, non-existent/existing-exclusive plist conflict, or `permissions --open` (`exit 1`).
  - `Close`: Enforce per-command timeouts (`5s–30s`), disk retention cap (`DefaultMaxRetainedEntries = 10000`, `MaxRetainedEntriesLimit = 50000`, `10m` timeout), `--sample` cap (`<= 30s`, `<= 5` processes), and `mac-policy-journal` clean stop (`observer_stop` + `fsync`) or fail-closed stop when a monitored home collides with the journal directory.

### Tool Workflows & Core Data Models
| Tool | Pipeline | Primary Schema / Artifact |
| --- | --- | --- |
| `mac-load-profile` | Run 15 fixed read-only Apple commands (+ optional `20m` compact logs) / `fsevents` / `anyconnect` / `tunnel` | `capture-<YYYYMMDDTHHMMSSZ>/summary.txt` + per-command `.txt`; `fsevents` JSON thresholds (`256 MiB` warn, `512 MiB` crit, `50%` CPU, `2 GiB` temp) |
| `mac-video-profile` | Run 11 display/GPU/power/ps commands across 5 process groups (`compositor`, `display-services`, `gpu-media`, `docker-virtualization`, `browser-electron-video`) | `capture-<YYYYMMDDTHHMMSSZ>/` read-only bundle |
| `mac-disk-profile` | `Lstat`-only walk, `14` default excludes, `(dev, ino)` hard-link dedupe, bounded retained tree (`<= 50000`) | `SchemaVersion = 1` JSON (`0700`/`0600`) with 9 `ScanErrorKind` values & APFS `ExplainNote` codes |
| `mac-cleanup` | `validateCleanupRoot` -> walk -> classify (`safe_generated` / `review_only` / `out_of_scope`) -> compute `planHash` | `Plan` (`schemaVersion: 1`, `cleanup-policy-v1`, `staleAfterSeconds: 86400`, `23` preflight `RefusalCode` values) |
| `mac-policy-journal` | `OpenJournal` (`flock`, `0600`, basename regex) -> `Discover` -> `kqueue`/`O_EVTONLY` + periodic `--rescan` -> emit JSONL | `{"at","kind","home"?,"file"?,"state"?,"size"?,"mtime"?,"inode"?}` (8 `kind` values, 4 `state` values) |

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Contracts & Exit Codes (`0` ok, `1` runtime/refusal, `2` usage)
- **`mac-load-profile`:**
  - `capture [--top 20] [--query ""] [--logs=false] [--artifact-dir PATH]`, `snapshot [--top 15] [--query ""]`, `inspect [--children=true] [--sample 0] [--artifact-dir PATH] <PID_OR_QUERY>`, `tunnel [--hot-cpu 50] [--sample 0] [--artifact-dir PATH]`, `anyconnect [--logs=false]`, `fsevents [--json=false] [--rss-warn-gb 0.25] [--rss-critical-gb 0.5] [--cpu-warn 50.0] [--temp-dir PATH]`, `version`, `help`.
  - Refuses `fsevents` thresholds `<= 0` or `critical < warn` (exit `2`); `--sample` capped at `30s` and `<= 5` matched PIDs.
- **`mac-video-profile`:**
  - `snapshot [--top 15] [--hot-cpu 0] [--query ""]`, `capture [--top 20] [--hot-cpu 0] [--query ""] [--logs=false] [--artifact-dir PATH]`, `version`, `help`.
  - 5 process groups (`HotCPU` defaults): `compositor` (`20`), `display-services` (`10`), `gpu-media` (`25`), `docker-virtualization` (`40`), `browser-electron-video` (`35`).
- **`mac-disk-profile`:**
  - `scan [flags] [path]`, `explain [flags] [path]`, `top [flags] [path]` (`--depth -1`, `--limit 20`, `--max-retained-entries 10000` [max `50000`], `--json PATH`, `--one-file-system`, `--no-default-excludes`, repeatable `--exclude`; `top` adds `--files`/`--dirs`).
  - `DefaultExcludes` (14): `.git`, `.hg`, `.svn`, `.temp`, `.build`, `build`, `dist`, `node_modules`, `.dart_tool`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `coverage`, `DerivedData`.
  - `ScanErrorKind` (9): `permission_denied`, `excluded`, `max_depth`, `symlink_skipped`, `one_file_system`, `lstat_error`, `readdir_error`, `canceled`, `retention_limit`.
- **`mac-cleanup`:**
  - `scan`, `xcode`, `target <PATH>` (`--category`, `--json [PATH]`, `--home`, `--large-file-bytes 524288000`, `--old-file-days 180`), `xcode-runtimes [--delete] [--json [PATH]] [--xcrun "/usr/bin/xcrun"]`, `permissions [--open]`, `version`, `help`.
  - Risk tiers: `safe_generated` (`defaultSelected: true`: `xcode-derived-data`, `target-generated-data`, `rotated-user-logs` `>= 14d`), `review_only` (`defaultSelected: false`: `downloads`, `large-files`, `old-files`, `app-caches`, `ios-device-backups`, `xcode-archives`, `xcode-device-support`, `xcode-simulators`), `out_of_scope` (9 categories).
  - 12 DangerousRoots: exact `/` , `$HOME`, `/Users`, `/Volumes`, `/Volumes/<vol>`; exact+descendants `/System`, `/Library`, `/Applications`, `/bin`, `/sbin`, `/usr`, `/private`, `/var`.
  - Closed 23 `RefusalCode` values: `apply_flag_missing`, `plan_path_missing`, `direct_category_apply_unsupported`, `schema_version_mismatch`, `category_policy_version_mismatch`, `generated_at_missing`, `plan_hash_missing`, `plan_hash_mismatch`, `plan_stale`, `root_lstat_failed`, `root_symlink`, `root_realpath_failed`, `root_realpath_changed`, `root_ownership_mismatch`, `root_identity_changed`, `candidate_lstat_failed`, `candidate_symlink`, `candidate_realpath_failed`, `candidate_realpath_changed`, `candidate_out_of_root`, `candidate_ownership_mismatch`, `candidate_identity_changed`, `selected_out_of_scope_candidate`.
- **`mac-policy-journal`:**
  - `run --user-root ABS --journal ABS --rescan DUR [--duration DUR] [--home ABS ...]`, `enable [--home ABS ...]`, `status`, `disable`, `help`.
  - Monitored filenames: `remote-settings.json`, `policy-limits.json`.
  - Journal admission: clean abs path, basename `^[a-z0-9][a-z0-9._-]{0,200}\.(jsonl|log)$`, non-symlink ancestors, owned `0700` parent dir whose `(dev, ino)` != any monitored home, `O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK` `0600`, `Nlink == 1`, `flock(LOCK_EX|LOCK_NB)`.
  - JSONL `kind` (8): `"observer_start"`, `"observer_stop"`, `"baseline"`, `"metadata_change"`, `"file_event"`, `"home_absent"`, `"home_unavailable"`, `"coverage_gap"`. `state` (4): `"present"`, `"absent"`, `"unavailable"`, `"unsupported"`.
  - LaunchAgent (`enable`): label `works.relux.mac-infra-claude-policy-journal`, plist `~/Library/LaunchAgents/works.relux.mac-infra-claude-policy-journal.plist` (`O_CREAT|O_EXCL` `0600`, refuses overwrite), state dir `~/Library/Application Support/mac-infra/claude-policy-journal/` (`0700`).

## 5. Honest Threat Model, Security & Access Control Invariants

- **Read-Only Observation Guarantee:** Load, video, and disk profilers never terminate processes or modify system settings; `mac-cleanup` has no general deletion command and refuses system/symlink/out-of-root targets.
- **Metadata-Only Limit (`mac-policy-journal`):** Source-level test (`TestInputOperationVocabulary`) restricts `MetadataFS` to `Lstat` and `ReadDir`. `O_EVTONLY` is NOT OS read isolation; kernel coalescing and startup/rearm races can drop intermediate rapid writes, which are explicitly documented as coverage bounds.
- **Full Disk Access Guard:** `mac-cleanup permissions --open` refuses intentionally so terminals/IDEs are not granted inherited Full Disk Access.
- **No Credential Leakage:** Process captures exclude `env` and secret files; JSON artifacts write with `0700`/`0600` permissions.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-006` (`internal/loadprofile/*_test.go`, `internal/videoprofile/profile_test.go`, `internal/diskprofile/scan_test.go`, `cmd/mac-disk-profile/main_test.go`, `internal/cleanup/*_test.go`, `cmd/mac-cleanup/main_test.go`, `internal/policyjournal/*_test.go`, `cmd/mac-policy-journal/main_test.go`).
- **Runner Tool:** `TOOL-008` (`go vet ./... && go test -race -count=1 ./internal/loadprofile ./internal/videoprofile ./internal/diskprofile ./cmd/mac-disk-profile ./internal/cleanup ./cmd/mac-cleanup ./internal/policyjournal ./cmd/mac-policy-journal` under a non-`/private` workspace dir on Secondary Verification Host so `mac-cleanup` root-safety tests exercise non-private paths).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Load & Video Profilers | `TestDefaultCaptureCommandsAreAbsoluteAndReadOnly`, `TestParsePS`, `TestTopByCPUAndRSS`, `TestSummarizeGroupsFindsHotCompositorAndDockerProcesses` | `TestDefaultCaptureCommandsAreAbsoluteReadOnlyAndIncludeLogsOnlyWhenRequested` (forbids `sudo`/`kill`/`killall`/`launchctl`/`osascript`) | `-race`, `go vet` |
| Disk Profiler | `TestRunReadOnlyCommandsDoNotMutateScannedFiles`, `TestScanDedupesHardLinksByDeviceAndInode`, `TestScanRetainsBoundedTreeAndTopLists`, `TestWriteJSONArtifactUsesRestrictivePermissionsAndSchemaVersion` | `TestScanSkipsSymlinksWithoutFollowingTargets` | `-race`, `go vet` |
| Cleanup Planner | `TestBuildTargetPlanFindsGeneratedAndReviewOnlyCandidates`, `TestBuildPlanIsDeterministicForFixtures`, `TestRunTargetWritesDefaultPlanJSONAndTable` | `TestRunHasNoCleanDeletionCommand`, `TestRunTargetRefusesDangerousRootAndDoesNotWriteJSON`, `TestRunPermissionsOpenReturnsNotImplemented`, `TestBuildTargetPlanMarksSymlinkGeneratedCandidateReviewOnly` | `-race`, `go vet` |
| Policy Journal | `TestVnodeWriteAndReplacement`, `TestPrivateJournalAdmission`, `TestInputOperationVocabulary` | `TestEventOnlyIsNotReadIsolation`, `TestJournalNameForms`, `TestJournalSeparatedFromPolicyInputs`, `TestRunStopsWhenJournalDirIsHome` | `-race`, `go vet` |

---

### SPEC-007: Retained netfilter digest wire contract and aggregate-only rendering

- **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_uq6p3hrrncefau2cv6qrsyy7oq`)
- **Grounded On:** `SPEC-001`, `SPEC-002`
- **Supports:** `CONF-007`

# SPEC-007: Retained Netfilter Digest Wire Contract and Aggregate-Only Rendering

## 1. Abstract, Scope & Non-Goals

This specification defines the normative clean-room wire contract for the additive retained netfilter section emitted by `mac-firewall watch digest --json --split` (`internal/security/firewallwatch/netfilter_digest*.go`, schema `mac-infra.netfilter-digest/v1`) and the aggregate-only rendering contract enforced by downstream digest consumers.

- **Maturity:** `vectors` (41-case cross-repository contract fixture corpus in `internal/security/firewallwatch/testdata/netfilter-digest-wire-v1.json`, contract revision 3, verified under `-race` and `go vet`; live scheduled delivery remains outside scope).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External Digest Consumer & Room Messaging Plane (out of scope):** Downstream aggregate renderers and external chat/room dispatchers (for example, `fw-digest` in an external host-ops repository or an external messaging CLI) are external subsystems. This specification defines ONLY the closed wire grammar (`mac-infra.netfilter-digest/v1`) and mandatory aggregate-only redaction boundary they MUST obey; live message delivery is out of scope.
- **External Tunnel / VPN Provider, Seat Provider & SSO Provider (out of scope):** Tunnel routing, agent session control, and federated identity are out of scope; generating or rendering a digest MUST NEVER trigger enforcement, service restarts, or network mutations.
- **Unclaimed Metrics (non-goals):** Full window flow counts, full code-signing identity across all flows, destination novelty claims, and complete destination enumeration are explicitly unavailable in v1 (`capabilities` MUST advertise `"unavailable"` / `"retained_tuples_only"`).

## 2. Terminology & Numbered Rule Inventory

- **Retained Event Row:** A single event entry retained in `firewallwatch` state with `Source == "netfilter"` whose timestamp falls in the inclusive window `[since, as_of]`. Each row counts `1` regardless of `Event.Counts`.
- **Three-State Consumer Classification:** Downstream consumers MUST classify a `netfilter` section into exactly one of: `supported` (known schema+basis and all invariants hold), `unsupported` (absent section, unknown `schema`, or unknown `basis`), or `invalid` (known `schema` and `basis`, but any structural, type, count, sum, enum, duplicate-key, or coverage invariant fails — NEVER coerced to verified-empty).

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-DIG-001` | `decided` | Producer (`Store.SplitWithNetfilter`) MUST count retained `Source == "netfilter"` rows in the inclusive validated UTC window `[since, as_of]` (`since < as_of`), MUST separate `outbound_event_rows` and `unknown_direction_event_rows`, MUST count each row as `1` (never `Event.Counts`), and MUST emit `basis: "retained_events"`. |
| `MB-DIG-002` | `decided` | Additive wire section `"netfilter"` MUST NOT alter the 5 legacy `DigestSplit` fields (`window`, `health`, `real_deny`, `known_fp`, `needs_review`), which MUST remain byte-identical to `Store.Split(since, asOf)`. Non-split `watch digest --json` MUST omit `"netfilter"`. |
| `MB-DIG-003` | `decided` | Producer MUST be strictly read-only: MUST NOT mutate `Store.State`, create/touch/repair `NetfilterJournalDir` or `journal.ndjson`, or emit partial JSON on stdout when state or window validation fails (`exit 1`, zero bytes on stdout). |
| `MB-DIG-004` | `decided` | Coverage availability (`status: "available"|"unavailable"`, `reason: "none"|"history_absent"`) and incident journal verification (`alarms.status: "verified"|"unavailable"|"invalid"`) MUST remain independent of event counts and `collection_status` (`"enabled"|"disabled"`). Unavailable or invalid `alarms` MUST emit `counts: null` and `truncated: true`, never fabricated zero counts. |
| `MB-DIG-005` | `decided` | All counts, sums, enums, strict JSON integers, required non-null arrays, bytewise tuple sort orders, and empty `known_fp: {}` MUST reconcile exactly. Duplicate decoded JSON keys, trailing data, unknown members, negative/float counts, `port: 0`, or invalid UTF-8 MUST invalidate known-schema sections. |
| `MB-DIG-006` | `decided` | Room-facing or external aggregate renderers MUST drop all private row tables (`per_app`, `destinations`, `unsigned_or_adhoc_outbound.rows`, `odd_ports.rows`, `seq_refs`), MUST emit ONLY validated scalar aggregates and fixed enums (zero app paths, hosts, ports, signers, incident payloads, or raw error text), and MUST NEVER render unavailable/partial/truncated history as healthy zero flows (`healthy_flow_zero_allowed: false`). |
| `MB-DIG-007` | `open` | True flow-window counters, full code identity, destination novelty, and v2 schema evolution remain open; v1 producers MUST hard-code those capability fields to `"unavailable"` and consumers MUST treat unknown schema versions as `unsupported`. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Valid window (`!since.IsZero() && !asOf.IsZero() && wallBefore(since, asOf)`), valid retained state shape and netfilter text/class enums, and marshallable RFC3339 timestamps -> emit full `DigestSplit` JSON.
  - `Refuse`: Invalid window (`"netfilter digest: invalid window"`) or corrupt retained state/config/timestamp (`"netfilter digest: invalid retained state"`) -> emit error to stderr, zero bytes to stdout, exit `1`. Consumer refuses malformed known-schema input as `invalid`.
  - `Close`: Record absent netfilter history as `status: "unavailable", reason: "history_absent"`; record absent/tampered journal via closed `alarms.status` + `alarms.reason` with `counts: null, truncated: true`.

### Producer & Availability State Transitions
| Condition | `status` | `reason` | `coverage.status` | `coverage.truncated` |
| --- | --- | --- | --- | --- |
| No positive netfilter span overlap AND `event_rows == 0` | `"unavailable"` | `"history_absent"` | `"unavailable"` | `true` |
| Positive overlap, zero gaps, `coalesced_short_stalls.count == 0`, no coverage eviction after `since`, and no `event_evicted_through >= since` | `"available"` | `"none"` | `"covered"` | `false` |
| Positive overlap with `event_evicted_through >= since` (incl. `== since`) | `"available"` | `"none"` | `"covered"` (if no span gap) | `true` |
| Positive overlap with any gap, short stall, or `coverage_evicted_through > since` | `"available"` | `"none"` | `"partial"` | `true` |
| `event_rows > 0` with zero span overlap | `"available"` | `"none"` | `"unavailable"` | `true` |

**Coverage Gap Precedence (zero tail grace; netfilter spans ONLY):**
`coverage_evicted` > `stall` > `covered` > `legacy_unknown` > `not_running`.
Positive overlap requires `wallBefore(span.Start, span.End) && wallBefore(span.Start, asOf) && wallBefore(since, span.End)`.
Loaded span bound: `MaxEntries + journalMaxTailSpans` (`100000 + 256 = 100256`); finite gap limit `300770`.

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Invocation
- `mac-firewall watch digest --config PATH --since DURATION --json --split` invokes `Store.SplitWithNetfilter(now.Add(-period), now)`.
- `--split` without `--json` or non-positive `--since` -> exit `2`.
- Invalid window (`"netfilter digest: invalid window"`) or invalid retained state (`"netfilter digest: invalid retained state"`) -> exit `1`, zero stdout bytes.

### Closed 13-Member Wire Schema (`mac-infra.netfilter-digest/v1`)
1. `schema`: `"mac-infra.netfilter-digest/v1"` (unknown -> consumer `unsupported`).
2. `basis`: `"retained_events"` (unknown -> consumer `unsupported`).
3. `status`: `"available" | "unavailable"`.
4. `reason`: `"none"` (when `available`) | `"history_absent"` (when `unavailable`).
5. `collection_status`: `"enabled" | "disabled"` (from `*Config.NetfilterSource` only).
6. `capabilities` (closed 4 members, fixed v1 literals): `{flow_window_counts: "unavailable", full_code_identity: "unavailable", destination_novelty: "unavailable", destination_completeness: "retained_tuples_only"}`.
7. `window` (closed 9 members): `{since, as_of, event_rows, outbound_event_rows, unknown_direction_event_rows, first_ts (RFC3339|null), last_ts (RFC3339|null), event_evicted_through (RFC3339|null), coverage}`.
   - `coverage` (closed 5 members): `{status: "covered"|"partial"|"unavailable", gaps: []{from, to, kind}, coalesced_short_stalls: {count: uint64, stalled_ns: int64}, evicted_through: RFC3339|null, truncated: bool}`.
   - `gaps[].kind` closed 4 values: `"coverage_evicted"`, `"stall"`, `"legacy_unknown"`, `"not_running"` (NO `detail` member).
8. `per_app`: non-null array of `{app, signer, event_rows, outbound_event_rows, unknown_direction_event_rows, distinct_retained_destinations}`, sorted bytewise by `(app, signer)`.
9. `destinations`: non-null array of `{app, signer, direction ("inbound"|"outbound"|"unknown"), host (string|null), remote_class ("loopback"|"tailnet"|"lan"|"internet"|"internet-raw-ip"|"unknown"), bucket, port (int 1..65535 | null), event_rows}`, sorted bytewise by `(app, signer, direction, host [null < non-null], remote_class, bucket, port [null < non-null])`.
10. `unsigned_or_adhoc_outbound`: `{event_rows, rows: []{app, signer, event_rows}}` (selects `direction=="outbound"` AND `signer in {"unsigned","ad-hoc"}` AND `remote_class in {"internet","internet-raw-ip"}`; sorted bytewise `(app, signer)`).
11. `odd_ports`: `{policy: "policy_unusual_port", event_rows, rows: []{app, signer, port, event_rows}}` (selects `direction=="outbound"` AND `label=="decide"` AND `reasonKind(reason)=="policy_unusual_port"` AND `port in {1337, 4444, 6667, 9001, 9050, 31337}`; sorted bytewise `(app, signer, port)`).
12. `known_fp`: `{}` (MUST be empty object; any member invalidates section).
13. `alarms` (closed 5 members, backed by `journal.ReadExisting`):
    - `status`: `"verified" | "unavailable" | "invalid"`
    - `reason`: `"none"` (`verified`), `"not_found" | "unreadable" | "unsafe_path"` (`unavailable`), `"malformed" | "chain_invalid"` (`invalid`)
    - `counts`: `{warning, alarm, reconcile_mismatch}` when `verified`, else `null`
    - `seq_refs`: non-null `[]uint64` (matching `Seq` in `[since, as_of]`; `[]` when not `verified`)
    - `truncated`: `len(entries) > 0 && entries[0].Seq > 1` when `verified`; ALWAYS `true` when `unavailable` or `invalid`.

### Reconciliation Invariants & Aggregate-Only Room Projection
- `window.event_rows == sum(per_app[].event_rows) == sum(destinations[].event_rows)`.
- `window.outbound_event_rows == sum(per_app[].outbound_event_rows)`; `window.unknown_direction_event_rows == sum(per_app[].unknown_direction_event_rows)`.
- `unsigned_or_adhoc_outbound.event_rows == sum(rows[].event_rows)`; `odd_ports.event_rows == sum(rows[].event_rows)`.
- Strict JSON integer counts `>= 0` (rejects booleans/floats/negatives), `port` null or `1..65535`, non-null arrays, zero unknown/duplicate keys.
- Reference room-safe aggregate format:
  `"netfilter: retained=<N> outbound=<M> coverage=<status> collection=<enabled|disabled> alarms=<status>/<total>; flow counts, identity, novelty unavailable"`

## 5. Honest Threat Model, Security & Access Control Invariants

- **Private Evidence Boundary:** `per_app`, `destinations`, category row tables, and `seq_refs` are local private diagnostic evidence ONLY; downstream renderers MUST drop them before emitting any room/chat summary.
- **No Raw Error Reflection:** Journal and validation refusals map strictly to closed reason enums (`not_found`, `unreadable`, `unsafe_path`, `malformed`, `chain_invalid`) without reflecting source payloads, file paths, or OS error strings.
- **Read-Only Integrity:** Generating a digest never creates, locks, repairs, or mutates incident journal or watcher state; same-UID tampering and historical collection gaps remain explicit limitations.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-007` (`internal/security/firewallwatch/testdata/netfilter-digest-wire-v1.json` — 41 contract cases, revision 3 — executed by `internal/security/firewallwatch/netfilter_digest*_test.go` and `cmd/mac-firewall/watch_netfilter_digest_test.go`).
- **Runner Tool:** `TOOL-004` (`go vet ./... && go test -race -count=1 ./internal/security/firewallwatch ./cmd/mac-firewall` offloaded to Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Wire & Legacy Stability | `TestNetfilterDigestAdditiveLegacyProjection`, `TestNetfilterDigestLiteralEventWitnesses` (12 cases), `TestNetfilterRowsWindow`, `TestNetfilterRowsGrouping`, `TestNetfilterRowsCategories` | `TestNetfilterDigestRefusals`, `TestWatchNetfilterDigestReadOnlyAndRefusal`, `TestNetfilterRowsWireMembers` (16 negative/wire-control cases in fixture corpus) | `-race`, `go vet` |
| Coverage & Eviction Precedence | `TestNetfilterCoverageSourceAndTail`, `TestNetfilterCoveragePrecedence`, `TestNetfilterCoverageLegacyUnion`, `TestNetfilterCoverageCompactedCounters`, `TestNetfilterDigestLiteralCoverageWitnesses` (4 cases) | `TestNetfilterDigestLoadedCoverageBound`, `TestNetfilterDigestCoverageEvictionBoundary`, `TestNetfilterCoverageFiniteRecipes` | `-race`, `go vet` |
| Alarms & Availability | `TestNetfilterAlarmsWindowAndShape`, `TestNetfilterAlarmsCompactedHistory`, `TestNetfilterDigestLiteralJournalWitness`, `TestNetfilterDigestLiteralAvailabilityAndJournalWitnesses` (8 cases) | `TestNetfilterAlarmsMissingAndTamperedHistory`, `TestNetfilterAlarmsClosedRefusals`, `TestNetfilterDigestAvailabilityNeighbors` | `-race`, `go vet` |

---

### SPEC-008: Local Camera Capture, Retention, and Bounded Frame-Event Hook Contract

- **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r8` (`rev_n6mgdjs5p6smvlsgobzm4y5acu`)
- **Grounded On:** `AXIOM-001`
- **Supports:** `CONF-008`

# SPEC-008: Local Camera Capture, Retention, and Bounded Frame-Event Hook Contract

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room normative contract for local macOS camera enumeration, single-shot snapshot capture, bounded periodic series capture, mandatory explicit static-diff control with bounding-box geometry and optional diff-overlay rendering, private disk retention, supervisor control lifecycle, and zero-shell frame-event hook delivery implemented by `mac-camera-capture` (`cmd/mac-camera-capture`, `internal/cameracapture`, and installation/removal alignment in `scripts/setup.sh` and `scripts/deinit.sh`).

- **Maturity:** `vectors` (unit, fake-ffmpeg subprocess, pixel-exact overlay, lock/stop race, retention, hook-timeout, and `-race` conformance coverage in `CONF-008`, plus isolated scoped setup verification and live hardware camera smoke).
- **Normative Keywords:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
1. **External Event Consumer / Watcher Runtime (out of scope):** Downstream consumers that ingest `latest.json`, `series.json`, or `--on-frame` events (such as external agent runtimes, inference pipelines, or orchestration queues) are strictly out of scope. `mac-camera-capture` MUST have zero imports, CLI flags, environment reads, sockets, or protocol logic specific to any agent runtime, queue daemon, or LLM provider.
2. **External OS Media Privacy & Driver Stack (out of scope):** macOS Transparency, Consent, and Control (TCC) authorization grants, UVC camera firmware, and AVFoundation hardware drivers are external OS subsystems. `mac-camera-capture` MUST NOT attempt to bypass, synthesize, or silently escalate TCC camera permissions and MUST fail closed on denial. Ad-hoc code signing (`works.relux.mac-camera-capture`) provides an explicit identifier for local inspection only and does NOT guarantee persistent TCC grants across rebuilds (FFmpeg executes the AVFoundation device open under the host's responsible process chain).
3. **External Host Sysadmin & Live Cutover Plane (out of scope):** Unattended replacement of live operator binaries, LaunchDaemon/LaunchAgent fleet deployment, live `launchctl` mutation, or cross-UID file-sharing ACLs are out of scope. This contract declares local same-UID operation only.
4. **Screen Capture, Audio Recording & Video Streaming (out of scope):** Desktop screen recording, microphone/audio capture, continuous RTP/RTMP streaming, and cloud uploads are strictly out of scope and MUST be refused fail-closed.

## 2. Terminology & Numbered Rule Inventory

- **Canonical Output Root (`--out-dir`):** A validated, absolute, user-owned `0700` directory holding `frames/`, `.tmp/`, `series.lock`, `control.sock` (while running), `series.json`, and `latest.json`.
- **Owned Directory Descriptor (`dirFD`):** A kernel directory file descriptor opened via component-wise `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` traversal from pinned root `/` and verified via `fstat` (`S_IFDIR`, owner `uid == getuid()`, exact mode `0700`) through which all child opens, creations, unlinks, and exclusive links execute via `*at` syscalls.
- **Immutable Frame Set:** Two required `0600` JPEG artifacts uniquely keyed to one series and monotonic sequence number — `frames/<series_id>-<seq>-full.jpg` and `frames/<series_id>-<seq>-preview.jpg` — plus an optional sibling `0600` diff overlay `frames/<series_id>-<seq>-diff.jpg` published exclusively (never overwritten or reused across series).
- **Series Supervisor:** The detached background process (`_supervise`) that exclusively owns `series.lock`, `control.sock`, capture scheduling, child process-group cancellation/reaping, diff/overlay evaluation, retention pruning, and terminal `series.json` publication.
- **Uncertain Cleanup (`uncertain_cleanup`):** An explicit terminal/diagnostic condition emitted by `series stop` (exit `1`) and surfaced by `series status` (`uncertain_cleanup: true`) when `series.lock` is free yet `series.json` remains non-terminal, indicating abnormal supervisor termination where orphaned child groups cannot be verified killed.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-CAM-001` | `decided` | `mac-camera-capture` MUST remain 100% decoupled from external agent runtimes, schedulers, and LLM providers (zero imports, CLI flags, env reads, or wire fields referencing them) and MUST preserve Mac Bastion CLI conventions: injectable `run(args, stdout, stderr)`, `flag.ContinueOnError`, `version` and `help` subcommands, JSON `invalid_args` serialization when `--json` is supplied, explicit non-positive timeout refusal, output I/O error propagation, exit `2` for usage/validation/policy refusals, and exit `1` for runtime/I/O failures. |
| `MB-CAM-002` | `decided` | Operation MUST remain strictly under non-root local same-UID custody without `sudo` or elevated privileges; invocations with `uid == 0`, `euid == 0`, `uid != euid`, or `gid != egid` MUST fail closed (`unsafe_permissions`, exit `2`). Every created or target directory under `--out-dir` MUST be user-owned exact mode `0700` checking all permission and special bits (`st.Mode&0o7777 == 0o700`), and pre-existing directories MUST NOT be silently `chmod`ed when `Mkdirat` returns `EEXIST`. Every regular artifact (`frames/*-{full,preview,diff}.jpg`, `.tmp/*`, `latest.json`, `series.json`, `series.lock`) and `control.sock` MUST be user-owned exact mode `0600` (`st.Mode&0o7777 == 0o600`, with `Nlink == 1` for regular files). Manifest reads MUST inspect leaves via `Fstatat(AT_SYMLINK_NOFOLLOW)` before non-blocking `O_RDONLY\|O_NOFOLLOW\|O_CLOEXEC\|O_NONBLOCK` open, re-verify `(Dev, Ino)` custody with bounded retry for corroborated concurrent atomic rename replacements (including `Nlink == 0` when replaced by a newer inode), and enforce shared read/write JSON size bounds (`4 MiB`). |
| `MB-CAM-003` | `decided` | `devices [--json]` MUST enumerate AVFoundation devices via an explicit clean absolute regular FFmpeg executable path (`-hide_banner -f avfoundation -list_devices true -i ""`, default `/opt/homebrew/bin/ffmpeg`, never `PATH` lookup or shell) with incremental line-by-line stderr scanning rejecting truncated diagnostic lines and abnormal signaled termination, accepting expected normal non-zero exit only when the `AVFoundation video devices:` header is cleanly parsed, and exposing video cameras ONLY while retaining forbidden screen/audio entries internally. Selection MUST prioritize explicit TCC denial (`camera_permission_denied`), then audio-only refusal (`audio_device_forbidden`), screen-capture refusal (`screen_capture_forbidden`), ambiguity (`device_ambiguous`), and absence (`device_not_found`). Duplicate localized video device names MUST fail closed (`device_ambiguous`, exit `2`) even on numeric selection. Subsequent ticks of a running series MUST re-resolve strictly by exact verbatim localized name (`SelectCameraExact`, never substring matching). Every capture invocation MUST pass `-loglevel debug`, place input options (`-framerate`, `-video_size`, `-pixel_format`) before `-i`, pass explicit video-only `<target>:none`, scan diagnostics incrementally, match device-open lines anchored strictly at line start (`^`) across legacy `[AVFoundation indev @ 0x<hex>]` and FFmpeg 7/8 `[in#0 @ 0x<hex>]` / `[in#0/avfoundation @ 0x<hex>]` prefixes ONLY (rejecting `[in#1 ...]`, `[out#0 ...]`, non-hex pointers, and mid-line spoofs), require ALL reported `'<name>' opened` video records (preserving apostrophes and spaces verbatim) to agree with the selected camera and zero `audio device '...' opened`, and parse `Input #0` `Stream #0:0` separately from `Output #0` requiring one consistent input stream record carrying every explicitly requested `--size` and `--pixel-format` (`format_mismatch` on substitution, split partial records, or mismatch). |
| `MB-CAM-004` | `decided` | `--name` MUST validate as a single component `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and normalize to canonical `OutDir` (clearing `Name`) before supervisor config serialization. `--out-dir` MUST refuse dangerous OS roots and reject `--out-dir` itself being a symlink. Only root-owned macOS system prefix aliases (`/tmp` -> `/private/tmp`, `/var` -> `/private/var`, verified via `Lstat` `Uid==0` + `Readlink`) MAY be expanded before revalidating dangerous-root exclusions; every remaining component from pinned `/` MUST be traversed via `Openat(O_RDONLY\|O_DIRECTORY\|O_NOFOLLOW\|O_CLOEXEC)` and `fstat` (zero `EvalSymlinks`-then-reopen race). Only `--out-dir` and `series.lock` MAY be bootstrapped before `LOCK_EX\|LOCK_NB` admission; `frames/`, `.tmp/`, recovery, pruning, and manifest writes MUST occur strictly after lock admission. FFmpeg MUST emit JPEG frames over `pipe:1`; Go MUST write and exclusively publish (`Linkat` + `Unlinkat`) through owned FDs. |
| `MB-CAM-005` | `decided` | Single-shot captures MUST default to `--warmup-frames 15` (configurable integer in `0..300`). Because FFmpeg `-frames:v` counts post-filter output frames, readiness tail-pair captures (`warmup >= 1`) MUST use `-vf select=gte(n\,<warmup-1>) -fps_mode passthrough -frames:v 2`, and steady-state or `warmup == 0` captures MUST use `-frames:v 1` (with `-vf select=eq(n\,<warmup>) -fps_mode passthrough` when `warmup >= 1`) with NO output-side scaling filter. Go MUST reject pipe read errors, truncated stderr diagnostic lines, and truncated/overflowing FFmpeg stdout (`stdoutTruncated` -> `frame_decode_failed`), split `pipe:1` bytes using marker-aware JPEG framing for the exact expected frame count, validate dimensions and exact pixel bounds (`<= 8192x8192`, `<= 32,000,000` pixels) via `DecodeConfig` before full decode, verify explicit `--size`/`--pixel-format` negotiation (`format_mismatch` on substitution), verify exposure stability across BOTH tail warmup frames (rejecting all-zero black frames or tail luma swing `> 0.15` unless `--allow-dark`), generate clean `preview` in Go (NEVER overwriting or tinting `preview.jpg`), publish immutable `frames/<series_id>-<seq>-{full,preview}.jpg` (plus optional sibling `-diff.jpg` when rendered) verifying final `Nlink == 1`, `fsync(frames/)`, and publish `latest.json` LAST. Before `series start` exits `0`, the detached supervisor MUST pass a complete correlated LF-terminated readiness envelope (`ok:true`, `series_id`, `state:"running"`, matching `pid` and `out_dir`, valid `latest` at `seq==1`, valid `series` with `schema` and `last_seq==1`) joined with config delivery under one shared deadline; EVERY unsuccessful readiness path MUST terminate and reap the supervisor using non-reaping kqueue (recomputing remaining timeout on `EINTR` and retaining signaling errors) + `-pgid` termination strictly before sole `cmd.Wait()`. If readiness pipe delivery fails, the supervisor MUST treat it as launcher abandonment and stop cleanly. `snap` and `series` MUST serialize via `series.lock`. |
| `MB-CAM-006` | `decided` | Retention MUST default to `--max-frames 400`, `--max-bytes 2147483648` (2 GiB), and `--min-retain 10` (`--min-retain >= 1`, `--max-frames >= --min-retain` else `retention_policy_conflict`, `--max-bytes >= 4096`). Publication MUST use strictly ordered atomic writes WITHOUT an application-level WAL: stage `0600` temp files in `.tmp/` (`fsync`) -> exclusive `Linkat` into `frames/` (`full`, `preview`, and optional `diff`) + unlink `.tmp/` aliases + verify `Nlink == 1` on all published files -> `fsync(frames/)` -> recheck deadline strictly before atomic `Renameat` of `latest.json` LAST (tracking pre-rename expiry independently of temp-manifest cleanup errors so rollback ALWAYS unlinks `full`, `preview`, AND optional `diff` + `fsync(frames/)` before returning prioritized storage errors; recording `Committed = true` immediately upon successful `Renameat`, independent of subsequent `outFD` `fsync`) -> ordered, idempotent sibling pruning of oldest excess frame sets in `PlanAndPublishFramePair` (unlinking `full.jpg`, `preview.jpg`, and sibling `diff.jpg` + `fsync(frames/)`, counting only completed evictions, with 0 orphans after successful pruning or `Reconcile`). Under `series.lock`, `Reconcile` MUST be strictly non-destructive on complete frame sets (`hasFull && hasPreview`): fail closed on ANY non-`ENOENT` read, custody, schema, state, canonical-path (including tampered `diff_overlay_path`), or overflow-safe out-of-bounds `diff_bbox` (`1 <= preview_width, preview_height <= 8192`, `0 <= x < preview_width`, `0 < w <= preview_width - x`, `0 <= y < preview_height`, `0 < h <= preview_height - y`) error on `latest.json` or `series.json` (NEVER destroying committed history); remove ONLY proven `.tmp/` staging files (`^\.(full\|prev\|diff\|manifest)-[0-9a-f]{16}$`, dropping crashed `Linkat` `Nlink == 2` aliases back to `1`) while preserving unrecognized files in both `.tmp/` and `frames/`; strictly verify `0600`/UID/`Nlink == 1` custody on all recognized `frames/*-{full,preview,diff}.jpg`; remove ONLY incomplete frame sets (`!(hasFull && hasPreview)`, including orphan `-diff.jpg` files) not referenced by `latest.json`; and defer all retention pruning to `PlanAndPublishFramePair`. One unified retention planner MUST order complete frame sets chronologically across series using a single strictly transitive total tuple `(id_utc_timestamp, series_id, seq)` with microsecond UTC ID precision, include `diff_overlay_bytes` in `totalBytes` (`full + preview + diff`), protect the explicit union `{incoming set} ∪ {newest global min_retain sets}` (even under clock rollback), refuse `--strict-max-bytes` overflow (`max_bytes_exceeded`) BEFORE commit, embed projected `retained_min_seq`, `retained_count`, `retained_bytes`, and `retention_warning` in `latest.json`, and account only for completed deletions. |
| `MB-CAM-007` | `decided` | `series start` MUST enforce `--interval >= 1s` (default `20s`) and `0 < --duration <= 24h` (default `30m`, never unbounded). The supervisor lifetime context MUST derive from the absolute monotonic deadline (`context.WithDeadline`), scheduling MUST use monotonic absolute ticks (`start + k*interval`), skip missed ticks without burst catch-up (`ticks_missed`), cap every capture and hook child timeout by remaining series lifetime, and revalidate expiry at the serialized readiness, publication, pre-`Renameat`, and hook admission boundaries so no frame is published after expiry. |
| `MB-CAM-008` | `decided` | The supervisor MUST hold ONE stable, non-inherited (`O_CLOEXEC`, never in `ExtraFiles`), never-unlinked `series.lock` inode (`flock(LOCK_EX\|LOCK_NB)`) for its lifetime, initialize `hookWorker` strictly BEFORE exposing `control.sock` or signal handlers, and bind `0600` `control.sock` relative to a working directory pinned via `Fchdir(outFD)` (`len(canonical_path) < 104`, `SetUnlinkOnClose(false)`, `Fchmodat(..., 0o600, AT_SYMLINK_NOFOLLOW)`, verified `S_IFSOCK` + `Uid==getuid()` + exact `st.Mode&0o7777==0o600`, `LOCAL_PEERCRED` same-UID check, and one shared inode-checked descriptor-relative cleanup helper propagating close and unlink errors). Every child (`ffmpeg` and `--on-frame`) MUST execute via direct `exec.Command` (NOT `CommandContext`) with `Setpgid: true`, explicit bounded concurrent stdout/stderr drains propagating read/stdin errors, `kqueue(EVFILT_PROC, NOTE_EXIT)` + wakeup pipe (recomputing remaining timeout on `EINTR` and routing post-start setup errors through bounded group termination, single reap, and worker joins), and single-owner `-pgid` termination (`SIGTERM` -> grace -> `SIGKILL` on cancellation AND final `-pgid` `SIGKILL` on normal exit) strictly BEFORE the single `cmd.Wait()` reap. Under one serialized lifecycle owner (`pubMu`), shutdown and fatal errors (including `recordHookStats` manifest commit errors) MUST close hook admission (`StopAccepting`), serialize against readiness/publication/enqueue, preserve `StateError` priority over `StateStopped`/`StateCompleted`, drain/kill capture, hook, control handlers, and signal handlers, unlink `control.sock`, atomically publish terminal `series.json` BEFORE releasing `series.lock`, and propagate terminal/storage errors via non-zero exit. `series status` MUST reconcile `series.json` across `ProbeLock` and report `capture_busy: true, running: false` when `series.lock` is held without an active series. `series stop` MUST carry ONE shared absolute deadline across dialing (`net.Dialer{Deadline}`), RPC (`SetDeadline` errors propagated, never masked as transient socket loss), and clamped polling (checking deadline on every release path), resolve `target_series_id` once, ALWAYS wait for observed `series.lock` release before returning success, revalidate `series_id` (`series_id_mismatch` on successor), treat matching terminal state with free lock as idempotent exit `0`, and return `uncertain_cleanup` (exit `1`) if `series.lock` is free while `series.json` is non-terminal. |
| `MB-CAM-009` | `decided` | `--on-frame` MUST execute directly with literal repeatable `--on-frame-arg` arguments (ZERO `sh -c` or shell parsing), an explicitly non-nil sanitized environment allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL` ONLY), bounded concurrent stdout/stderr drains (`64 KiB` stored cap, draining to EOF and propagating non-EOF read errors), bounded stdin write of exactly one compact LF-terminated `mac-camera-frame/v1` JSON line counting incomplete stdin delivery (`StdinErr != nil`) as a hook failure even if the child exits `0`, and concurrency capped at 1 hook in flight plus 1 coalesced latest pending event (`hook_invocations`, `hook_overruns`, `hook_failures`). |
| `MB-CAM-010` | `decided` | On `series start`, `--min-diff` MUST be explicitly provided (`MinDiffSet == true`, detected via `flag.FlagSet.Visit`, NEVER inferred from `0.0`), serialized through `_supervise` JSON config, and enforced in shared `ValidateSeriesConfig` across both launcher and supervisor; omitting `--min-diff` MUST refuse with `exit 2` (`invalid_args`). `--min-diff` MUST be finite in `[0.0, 1.0]`. Explicit `--min-diff 0` disables diff filtering (emits every frame and omits `diff_bbox` and `diff_overlay_path`). Optional `--diff-overlay` defaults to `false`; `--diff-overlay=true` with `--min-diff == 0` MUST refuse in shared `ValidateSeriesConfig` with `exit 2` (`invalid_args`). When `--min-diff > 0`, `--duration >= --interval` is REQUIRED, `--max-skip-interval` defaults to `min(120s, duration)`, and `--max-skip-interval` MUST satisfy `interval <= max_skip_interval <= duration` (when `--min-diff == 0`, `--max-skip-interval` is inactive so short `--duration < 120s` is valid). Diff evaluation MUST validate `curr` (`curr != nil && curr.W > 0 && curr.H > 0`) BEFORE baseline access; every valid frame `seq >= 2` with an existing baseline MUST be scored against the last emitted baseline even on forced emissions, accumulating exact integer (`uint64`) RGB and `1000x` Rec.601 luma deltas per tile and normalizing once across an exact integer-partitioned `min(8,W) x min(8,H)` tile grid (`x0 = tc*W/cols`, `x1 = (tc+1)*W/cols`, `y0 = tr*H/rows`, `y1 = (tr+1)*H/rows`), enforcing `global_mad <= max_tile_delta` and `diff_score = max_tile_delta` so floating-point accumulation can never satisfy `global_mad >= min_diff` with zero changed tiles. A tile is changed iff `tile_delta >= min_diff`. When `--min-diff > 0`, valid same-dimension baseline exists, and `>= 1` tile changed, `diff_bbox: {x, y, w, h}` (integer preview-pixel coordinates `0 <= x < preview_width`, `0 < w <= preview_width - x`, `0 <= y < preview_height`, `0 < h <= preview_height - y`) spanning the exact bounding union of all changed tiles MUST be emitted in both `mac-camera-frame/v1` and `latest.json`; `diff_bbox` MUST be omitted (`omitempty`) when `--min-diff == 0`, on first frame (`seq == 1`) or baseline reacquisition (`baseline == nil`), on dimension-mismatch or eval-error fallback, or when `0` tiles crossed `min_diff` (`forced_max_skip` or clean static `forced_confirm`). When `--diff-overlay=true`, valid baseline diff exists, and `>= 1` tile changed (`diff_bbox != nil`), Go MUST render a deterministic overlay directly from the already-decoded `preview` `image.Image` (zero external libraries or subprocesses, leaving clean `preview.jpg` strictly untouched): static tiles MUST be dimmed to `85/256` (`33.2%`, strictly inside `30%–35%`, via `uint8((uint16(c)*85 + 128) >> 8)`, never blacked out to `0%`), and changed tiles MUST preserve `100%` bit-exact unmodified RGB with zero color tinting or drawn bounding boxes. After diff/overlay evaluation, the supervisor MUST acquire `pubMu` and recheck BOTH `isStopping()` AND `now < deadline` before any disk publication, tracker commit, or hook enqueue (discarding rejected decisions with zero side effects). `diff_overlay_path` MUST be emitted in `mac-camera-frame/v1` and `latest.json` ONLY when `frames/<series_id>-<seq>-diff.jpg` is actually published before `latest.json`, and omitted otherwise. On diff evaluation errors (dimension mismatch `diff_dimension_mismatch`, nil/invalid preview image `diff_eval_failed` even when `--min-diff == 0`) or overlay render/encode failure (`diff_overlay_render_failed`), the supervisor MUST NOT crash the series: it MUST emit a non-fatal structured warning (`diff_warning` in `mac-camera-frame/v1` and `latest.json`, incrementing `diff_warnings` and setting `last_diff_warning` in `series.json` exactly once per committed warning, plus writing a structured warning line to supervisor `stderr` when attached — noting detached `_supervise` redirects `stderr` to `/dev/null` per `MB-CAM-008` so manifests and hook events carry durable observability), fail-open by publishing `full.jpg` + `preview.jpg` (omitting `diff_bbox` on diff fallback while preserving `diff_bbox` on `diff_overlay_render_failed`, and omitting `diff_overlay_path`), and on commit reset baseline cleanly to the new valid preview image (or `nil` if `curr` was invalid, preserving `forced_confirm` on the next baseline-reacquisition frame). Every committed emitted frame with `changed == true` MUST rearm 1 forced confirmation capture (`N+1`, `forced_confirm: true`) when `--min-diff > 0`; if `N+1` also has `changed == true`, confirmation MUST rearm again for `N+2`. Maximum skip elapsed time MUST measure from the last emitted frame. |
| `MB-CAM-011` | `open` | Cross-UID image access delegation and continuous persistent-stream capture mode remain out of scope and MUST fail closed if requested rather than loosening `0700`/`0600` custody or bypassing readiness guarantees. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

### Three-Valued Verdict Semantics
- **`Admit`:** Validated CLI flags/bounds (including explicit `--min-diff` on `series start` and valid `--diff-overlay` combination), non-root same-UID credentials, eligible video camera verified on open, canonical user-owned `0700` output directory, acquired `series.lock`, valid JPEG/exposure readiness, and same-UID `control.sock` peer credential.
- **`Refuse` (exit `2`):** Invalid flags/bounds (including omitted `--min-diff` on `series start` or `--diff-overlay` with `--min-diff 0`), elevated credentials, screen/audio/missing/ambiguous device, TCC permission denial, camera identity mismatch on open, symlink/permission/dangerous-root violation, `series_already_running`, `series_not_found`, `series_id_mismatch`, `hook_invalid`, `retention_policy_conflict`, `control_socket_path_too_long`, or `format_mismatch`.
- **`Close` (exit `0` on clean terminal stop/completion; exit `1` on runtime fault or `uncertain_cleanup`):** Bounded duration expiry, graceful `control.sock`/signal stop with group-kill-before-reap and terminal `series.json` before `series.lock` release, strict-cap overflow refusal before publish (`max_bytes_exceeded`), or `uncertain_cleanup` on abnormal supervisor loss.

### Series Lifecycle, Crash & Recovery Transition Table

| Current State | Lock (`series.lock`) | Event / Trigger | Guard | Next State | Side Effects & Guarantee |
| --- | --- | --- | --- | --- | --- |
| `(absent/terminal)` | Free | `series start` | Non-root UID, explicit `--min-diff`, valid flags/root, `LOCK_EX\|LOCK_NB` acquired BEFORE child-dir setup | `starting` | Create/verify `frames/` & `.tmp/`; run strictly non-destructive `Reconcile` (proven `.tmp/` + incomplete sets/orphan `-diff.jpg` only, fail closed on corrupt/tampered manifests); initialize `hookWorker`; write `series.json(starting)`; bind `0600` `control.sock` |
| `(any)` | Held | `series start` or `snap` | `LOCK_EX\|LOCK_NB` returns `EWOULDBLOCK` | Unchanged | Refuse immediately (`series_already_running`, exit `2`); zero child-dir or file mutation |
| `starting` | Held | Readiness capture succeeds | Verified `'<name>' opened` (anchored legacy/FFmpeg 7/8 `in#0`), zero audio open, single consistent `Input #0` record, valid JPEG pair, exposure ok, `now < deadline`, not stopping, strict-cap ok | `running` | Under `pubMu`: stage `.tmp/` (`full`, `prev`; no `diff` on seq 1) -> exclusive `Linkat` -> verify `Nlink==1` -> `fsync(frames/)` -> recheck deadline before `Renameat` -> atomic `latest.json` LAST (`Committed=true` on `Renameat`, `diff_bbox`/`diff_overlay_path` omitted) -> idempotent oldest-set prune -> `series.json(running)` -> readiness pipe `ok:true` (if pipe fails: launcher abandonment -> stop cleanly) -> enqueue hook |
| `starting` | Held | Readiness fails OR stop during `starting` | TCC / identity mismatch / decode / exposure / strict-cap / timeout / signal / stop RPC | `error` or `stopped` | Group-kill+reap child -> inode-checked unlink `control.sock` -> write terminal `series.json` -> readiness pipe `ok:false,code` -> release `series.lock` |
| `running` | Held | Monotonic tick `k` | `now < deadline` and not stopping | `running` | Skip missed ticks; re-resolve camera via exact `SelectCameraExact`; capture bounded by `min(captureTimeout, remaining)`; verify opened camera; evaluate diff & optional pure-Go diff overlay; under `pubMu` revalidate stopping & expiry -> ordered atomic publish (`full`, `preview`, optional `diff` before `latest.json` LAST) -> idempotent prune (removing all 3 sibling files) -> `series.json` -> enqueue hook |
| `running` | Held | `control.sock` `stop(id)` or `SIGINT`/`SIGTERM` | `id == active.series_id` and same-UID `LOCAL_PEERCRED` | `stopping` -> `stopped` | Under `pubMu`: `hookWorker.StopAccepting()` -> `series.json(stopping)` -> cancel `lifeCtx` -> group-kill (`-pgid` BEFORE `wait4`) & join capture, hook, control handlers, signal goroutine -> inode-checked unlink `control.sock` -> atomic `series.json(stopped)` + `fsync(outFD)` -> release `series.lock` |
| `running` | Held | `control.sock` `stop(other_id)` | `other_id != active.series_id` | `running` | Reply `series_id_mismatch`; zero mutation to active series |
| `running` | Held | `now >= deadline` | Duration exhausted | `stopping` -> `completed` | Same quiescence + group-kill + unlink -> atomic `series.json(completed)` -> release `series.lock` |
| `running` | Held | Fatal storage or `--strict-max-bytes` | Unrecoverable I/O or projected `min_retain` (`full+preview+diff`) `> max_bytes` | `stopping` -> `error` | Do NOT commit overflowing set; preserve `StateError` priority -> same quiescence + unlink -> atomic `series.json(error)` (propagate finalization error via exit `1`) -> release `series.lock` |
| `starting`/`running`/`stopping` | Free (crash) | Supervisor died (`SIGKILL`) | `series stop`/`status` probes free `series.lock` with non-terminal `series.json` | Unchanged (NOT overwritten) | `series stop` returns `uncertain_cleanup` (exit `1`), leaving `series.json` intact; `series status` reports `running:false, capture_busy:false, uncertain_cleanup:true` |
| `stopped`/`completed`/`error` | Free | `series stop` (matching `target_id`) | `series.json.series_id == target_id` | Unchanged | Idempotent exit `0` (`already_stopped: true`) |
| `(successor)` | Held/Free | Stale `series stop(old_id)` | `series.json.series_id != old_id` or `control.sock` rejects | Unchanged | Refuse `series_id_mismatch` (exit `2`); NEVER mutate or stop successor |

### Diff, Overlay & Option B Crash-Recovery Transition Table

| Frame / Recovery Scenario | Guard / Condition | Emit? | `changed` / Forced Flags | `diff_bbox` | `diff_overlay_path` / `-diff.jpg` | `diff_warning` | Baseline & Storage Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| First frame (`seq == 1`) | Valid `curr`, `!hasEmitted`, `baseline == nil` | Yes | `changed:true`, `forced_confirm:false` | Omitted | Omitted / not written | Omitted | Set `baseline = curr`, `hasEmitted = true`; if `min_diff > 0`, arm `pendingConfirm = true` |
| Baseline reacquisition (`seq >= 2`) | Valid `curr`, `hasEmitted`, `baseline == nil` (after prior `diff_eval_failed`) | Yes | `changed:true`, `forced_confirm:wasPending` | Omitted | Omitted / not written | Omitted | Set `baseline = curr`; if `min_diff > 0`, rearm `pendingConfirm = true` |
| Explicit `--min-diff 0` (`seq >= 2`) | Valid same-dim comparable `baseline` | Yes | `changed:true` | Omitted | Omitted (`--diff-overlay` refused in `ValidateSeriesConfig`) | Omitted | Update `baseline = curr`; `pendingConfirm` inactive |
| Changed frame (`min_diff > 0`) | Valid same-dim `baseline`, `score == max_tile_delta >= min_diff` (`global_mad <= max_tile_delta`), `>= 1` changed tile | Yes | `changed:true`, `forced_confirm:wasPending` | `{x,y,w,h}` union of changed tiles | Published & emitted iff `--diff-overlay=true` | Omitted | Recheck `isStopping()` & deadline under `pubMu`; stage/link `full`,`preview`,opt `diff` -> `fsync(frames/)` -> `latest.json` LAST; update `baseline = curr`; rearm `pendingConfirm = true` |
| Unchanged-skipped (`min_diff > 0`) | Valid same-dim `baseline`, `score < min_diff`, `!pendingConfirm`, `elapsed < max_skip` | No | — | — | Not written | Omitted | Increment `frames_skipped_static`; `baseline` & `lastEmittedAt` unchanged |
| `forced_confirm` (static) | Valid same-dim `baseline`, `score < min_diff`, `pendingConfirm == true` | Yes | `changed:false`, `forced_confirm:true` | Omitted (`0` changed tiles) | Omitted / not written | Omitted | Publish `full+preview`; update `baseline = curr`; disarm `pendingConfirm = false` |
| `forced_confirm` (still changing) | Valid same-dim `baseline`, `score >= min_diff`, `pendingConfirm == true`, `>= 1` changed tile | Yes | `changed:true`, `forced_confirm:true` | `{x,y,w,h}` | Published & emitted iff `--diff-overlay=true` | Omitted | Publish `full+preview`(+opt `diff`); update `baseline = curr`; **rearm `pendingConfirm = true` for `N+2`** |
| `forced_max_skip` (heartbeat) | Valid same-dim `baseline`, `score < min_diff`, `!pendingConfirm`, `elapsed >= max_skip` | Yes | `changed:false`, `forced_max_skip:true` | Omitted (`0` changed tiles) | Omitted / not written | Omitted | Publish `full+preview`; update `baseline = curr` & `lastEmittedAt`; `pendingConfirm = false` |
| Dimension-change fallback | Valid `curr`, `baseline != nil`, `prev.W != curr.W` or `prev.H != curr.H` | Yes (fail-open) | `changed:true`, `diff_score:1.0`, `forced_confirm:wasPending` | Omitted | Omitted / not written | `diff_dimension_mismatch` (manifest/hook/stderr) | Emit `full+preview`; **reset `baseline = curr` to new dims**; if `min_diff > 0`, arm `pendingConfirm = true` |
| Diff eval error fallback | `curr == nil` or `curr.W <= 0` or `curr.H <= 0` (checked BEFORE baseline; applies for both `min_diff == 0` and `min_diff > 0`) | Yes (fail-open) | `changed:true`, `diff_score:1.0`, `forced_confirm:wasPending` | Omitted | Omitted / not written | `diff_eval_failed` (manifest/hook/stderr) | Emit `full+preview`; **reset `baseline = nil`**; if `min_diff > 0`, arm `pendingConfirm = true` |
| Overlay render/encode error | `--diff-overlay=true`, valid `diff_bbox`, render/encode returns error | Yes (fail-open) | Preserves diff decision | `{x,y,w,h}` preserved | Omitted / not written | `diff_overlay_render_failed` (manifest/hook/stderr) | Publish `full+preview` without `-diff.jpg`; update `baseline = curr`; rearm per `dec.Changed` |
| Retention pruning | Complete sets exceed `max_frames` or `max_bytes` (`full+preview+diff`) | — | — | — | Ordered, idempotent unlink of `full.jpg`, `preview.jpg`, and sibling `-diff.jpg` | — | `fsync(frames/)`; count only completed evictions; 0 orphans after successful prune or `Reconcile` |
| Pre-rename expiry or crash before `latest.json` `Renameat` | Deadline expired (tracked independently of temp unlink error) or crash after `Linkat` | — | — | — | Pre-rename expiry rolls back `full`, `preview`, AND `-diff.jpg` + `fsync(frames/)` (prioritizing storage error); on crash restart, `Reconcile` cleans proven `.tmp/` and incomplete sets (`!(hasFull&&hasPreview)`, incl. orphan `-diff.jpg`) | — | Complete sets preserved non-destructively; `latest.json` remains at prior committed frame; `Committed=true` preserved after successful `Renameat` |
| Crash mid-prune | `full.jpg`+`preview.jpg` unlinked, sibling `-diff.jpg` left behind | — | — | — | On restart, `Reconcile` sees `!(hasFull&&hasPreview)` and unlinks orphan `-diff.jpg` | — | 0 orphan leaks |

### Core Data Models & Schemas
- **`DiffBBox` Object (integer preview-pixel coordinates):**
  `{"x": 160, "y": 90, "w": 320, "h": 180}` (`0 <= x`, `0 <= y`, `w > 0`, `h > 0`, `x+w <= preview_width`, `y+h <= preview_height`).
- **Closed Non-Fatal Diff Warning Codes (`diff_warning` / `last_diff_warning`):**
  `diff_dimension_mismatch`, `diff_eval_failed`, `diff_overlay_render_failed`.
- **Hook Stdin Payload (`mac-camera-frame/v1`, single compact LF-terminated JSON line):**
  `{"schema":"mac-camera-frame/v1","series_id":"...","seq":2,"ts":"...","full_path":"...","preview_path":"...","diff_overlay_path":"...","device":"...","changed":true,"diff_score":0.42,"diff_bbox":{"x":160,"y":90,"w":320,"h":180},"diff_warning":"...","width":3840,"height":2160,"preview_width":1280,"preview_height":720}` (`diff_overlay_path`, `diff_bbox`, and `diff_warning` carry `omitempty`).
- **Latest Manifest (`latest.json`, schema `mac-camera-latest/v1`):**
  `schema`, `series_id`, `seq`, `ts`, `full_path`, `preview_path`, `diff_overlay_path` (omitempty), `full_bytes`, `preview_bytes`, `diff_overlay_bytes` (omitempty), `device`, `device_index`, `width`, `height`, `preview_width`, `preview_height`, `pixel_format` (omitempty), `changed`, `diff_score`, `global_mad`, `max_tile_delta`, `diff_bbox` (omitempty), `diff_warning` (omitempty), `forced_confirm`, `forced_max_skip`, `retained_min_seq`, `retained_count`, `retained_bytes` (complete frame sets `full + preview + diff`), `retention_warning` (omitempty).
- **Series Manifest (`series.json`, schema `mac-camera-series/v1`):**
  `schema`, `series_id`, `state`, `pid`, `device` (`index`, `name`), `started_at`, `updated_at`, `deadline_at`, `ended_at` (omitempty), configured bounds (`interval_ms`, `duration_ms`, `warmup_frames`, `min_diff`, `max_skip_interval_ms`, `diff_overlay`, `max_frames`, `max_bytes`, `min_retain`, `strict_max_bytes`), counters (`frames_captured`, `frames_emitted`, `frames_skipped_static`, `ticks_missed`, `capture_errors`, `hook_invocations`, `hook_overruns`, `hook_failures`, `retention_pruned`, `retention_warnings`, `diff_warnings`), and always-present `last_seq`, `last_retention_warning`, `last_diff_warning`, `last_error_code`, `last_error`.
- **Status Report (`series status --json`):**
  `ok`, `out_dir`, `running`, `capture_busy`, `uncertain_cleanup`, `series` (optional), `latest` (optional).

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Subcommands & Flags
- `mac-camera-capture devices [--json] [--ffmpeg PATH] [--timeout DUR]`
- `mac-camera-capture snap [--device ID_OR_NAME] [--name NAME | --out-dir DIR] [--size WxH] [--fps N] [--pixel-format FMT] [--warmup-frames 15] [--preview-width 1280] [--jpeg-quality 85] [--capture-timeout 20s] [--max-frames 400] [--max-bytes 2147483648] [--min-retain 10] [--strict-max-bytes] [--allow-dark] [--ffmpeg PATH] [--json]`
- `mac-camera-capture series start --min-diff FLOAT [--diff-overlay] [--device ID_OR_NAME] [--name NAME | --out-dir DIR] [--interval 20s] [--duration 30m] [--size WxH] [--fps N] [--pixel-format FMT] [--warmup-frames 15] [--preview-width 1280] [--jpeg-quality 85] [--capture-timeout 20s] [--max-skip-interval 120s] [--max-frames 400] [--max-bytes 2147483648] [--min-retain 10] [--strict-max-bytes] [--allow-dark] [--on-frame ABS_PATH] [--on-frame-arg ARG]... [--hook-timeout 10s] [--ffmpeg PATH] [--json]`
- `mac-camera-capture series status [--name NAME | --out-dir DIR] [--json]`
- `mac-camera-capture series stop [--name NAME | --out-dir DIR] [--series-id ID] [--timeout 15s] [--json]`
- `mac-camera-capture version` -> `mac-camera-capture <Version> <Commit> <BuildDate>`
- `mac-camera-capture help` / `-h` / `--help`

### Control Socket Wire Contract (`control.sock`, `0600`, same-UID `LOCAL_PEERCRED`, 4 KiB line limit, shared absolute deadline)
- `{"op":"status"}` -> `{"ok":true,"series_id":"...","state":"...","pid":123,"last_seq":0}` (`last_seq` always present)
- `{"op":"stop","series_id":"<id>"}` -> `{"ok":true,"series_id":"...","state":"stopping","pid":123,"last_seq":4}` or `{"ok":false,"code":"series_id_mismatch","error":"..."}`

### Closed Refusal & Error Code Registry

| Code | Exit | Category | Meaning |
| --- | --- | --- | --- |
| `invalid_args` | `2` | Refusal | Unknown command/flag, missing `--min-diff` on `series start`, `--diff-overlay` with `--min-diff 0`, non-positive timeout, NaN/Inf/out-of-range duration/interval/warmup/min-diff/max-skip/size/fps/name/bounds |
| `invalid_out_dir` | `2` | Refusal | Non-absolute, non-clean, or dangerous-root `--out-dir` (before or after `/tmp`, `/var` alias expansion) |
| `unsafe_path` | `2` | Refusal | Symlink at `--out-dir`, non-root symlink ancestor, symlink/FIFO/non-regular leaf, or `Nlink != 1` |
| `unsafe_permissions` | `2` | Refusal | Elevated/mismatched UID/GID, foreign owner, dir mode != `0700`, or file/socket mode != `0600` |
| `control_socket_path_too_long` | `2` | Refusal | Canonical `control.sock` path exceeds Darwin `sun_path` limit (`>= 104` bytes) |
| `ffmpeg_invalid` | `2` | Refusal | `--ffmpeg` path is not a clean absolute regular executable file |
| `hook_invalid` | `2` | Refusal | `--on-frame` path is not a clean absolute regular executable file |
| `screen_capture_forbidden` | `2` | Refusal | Selected or opened device is a screen-capture input (`Capture screen ...`) |
| `audio_device_forbidden` | `2` | Refusal | Selected or opened device is an audio-only input or audio-capture syntax was supplied |
| `device_not_found` | `2` | Refusal | Requested camera index, name, or pinned exact camera name does not match any eligible video camera |
| `device_ambiguous` | `2` | Refusal | Requested camera name matches more than one eligible video camera |
| `device_identity_mismatch` | `2` | Refusal | AVFoundation opened device log missing, spoofed, contradictory, truncated, or does not match selected camera name verbatim |
| `camera_permission_denied` | `2` | Refusal | macOS TCC denied camera authorization |
| `format_mismatch` | `2` | Refusal | Camera substituted or produced dimensions/pixel format not matching explicit `--size`/`--pixel-format` |
| `retention_policy_conflict` | `2` | Refusal | `--max-frames < --min-retain` or invalid retention combination |
| `series_already_running` | `2` | Refusal | `series.lock` is held by an active supervisor or concurrent capture |
| `series_not_found` | `2` | Refusal | No `series.json` exists in `--out-dir` for `series stop` |
| `series_id_mismatch` | `2` | Refusal | Target `series_id` does not match active/recorded series (protects successor) |
| `max_bytes_exceeded` | `1` | Runtime | `--strict-max-bytes` tripped before commit because projected `min_retain` frame sets (`full+preview+diff`) exceed `--max-bytes` |
| `ffmpeg_failed` | `1` | Runtime | FFmpeg exited abnormally, truncated diagnostics, or pipe read failed for non-TCC runtime reason |
| `capture_timeout` | `1` | Runtime | FFmpeg exceeded capture timeout or remaining series deadline |
| `frame_decode_failed` | `1` | Runtime | Captured stdout stream overflowed or did not contain exact expected valid bounded JPEG frame(s) |
| `exposure_unstable` | `1` | Runtime | All-zero black sensor frame in warmup tail or tail luma swing exceeded stability bound |
| `storage_error` | `1` | Runtime | Filesystem open/write/fsync/link/rename/socket/manifest-corruption error |
| `supervisor_start_failed` | `1` | Runtime | Detached supervisor exited, closed pipe, sent malformed/incomplete readiness, or timed out before readiness |
| `stop_timeout` | `1` | Runtime | Live supervisor did not release `series.lock` within shared `--timeout` deadline |
| `uncertain_cleanup` | `1` | Runtime | `series.lock` is free while `series.json` is non-terminal; supervisor died abnormally |

## 5. Honest Threat Model, Security & Access Control Invariants

- **Same-UID Privacy Boundary:** Exact `0700` directories and `0600` files/sockets (including optional `-diff.jpg` overlays) protect captured bench frames from other local OS users; elevated `uid==0`/`euid==0` or mismatched real/effective credentials are refused. Intra-UID isolation is explicitly out of scope.
- **Zero-Shell & Non-Nil Env Scrubbing:** Direct `exec.Command` with literal args and an explicitly non-nil 5-variable allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`) prevents command injection and prevents ambient secrets, auth tokens, `DYLD_*` loader overrides, or external runtime variables from leaking into `--on-frame` hooks.
- **No TOCTOU via FFmpeg or Ancestors:** Piping JPEG output over stdout (`pipe:1`) ensures FFmpeg never opens paths inside `--out-dir`; Go traverses from pinned `/` with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` (expanding only root-owned `/tmp`/`/var` system aliases), refuses non-regular leaves (including FIFOs) via `Fstatat` before non-blocking open, and publishes frames (`full`, `preview`, optional `diff`) via strictly ordered atomic writes (`Linkat` + `fsync(frames/)` + atomic `Renameat` `latest.json` LAST + idempotent pruning, zero app-level WAL).
- **Pure-Go Deterministic Overlay Boundary:** Diff overlay rendering operates exclusively in-memory on the already-decoded `preview` `image.Image` with bounded dimensions (`<= 8192x8192`, `<= 32 MP`), zero external image libraries or subprocesses, and fail-open degradation on unexpected render errors so diff/overlay logic cannot starve or crash capture.
- **PID-Reuse-Free Child & Supervisor Termination:** Direct `exec.Command` (no `CommandContext` race), `Setpgid: true` (or `Setsid: true` for supervisor), `kqueue(EVFILT_PROC, NOTE_EXIT)` + wakeup pipe (recomputing remaining timeout on `EINTR`), and single-owner `-pgid` `SIGTERM -> grace -> SIGKILL` (plus final `-pgid` `SIGKILL` on normal exit) strictly BEFORE the single `cmd.Wait()` reap guarantees zero PID-reuse race and cleans up lingering group members.
- **Capture-Time Identity Honesty:** Because AVFoundation indices can shift between enumeration and open, `mac-camera-capture` parses FFmpeg's line-anchored `'<name>' opened` log lines incrementally under `-loglevel debug` (supporting legacy `[AVFoundation indev @ 0x<hex>]` and FFmpeg 7/8 `[in#0 @ 0x<hex>]` / `[in#0/avfoundation @ 0x<hex>]` while rejecting `[in#1 ...]`, `[out#0 ...]`, and mid-line spoofs), requires all open records to match the selected camera verbatim, re-resolves subsequent ticks strictly by exact localized name (`SelectCameraExact`), and fails closed (`device_identity_mismatch` / `screen_capture_forbidden` / `audio_device_forbidden`) before publishing on mismatch.
- **Abnormal Supervisor Death Honesty:** If the supervisor itself receives `SIGKILL` while running, `series.lock` is released by the kernel without a terminal `series.json`. `series stop` refuses to signal stale PIDs or fabricate `"stopped"` and reports `uncertain_cleanup`.
- **Release Provenance & Safe Staging:** Deliverable binaries are built from a clean standalone Git checkout verified by `scripts/provenance-guard.sh`, ad-hoc signed with `works.relux.mac-camera-capture`, and staged separately without mutating live `~/.local/bin/mac-*` binaries.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-008` (`internal/cameracapture/*_test.go`, `cmd/mac-camera-capture/*_test.go`, plus `scripts/setup_test.go` and `scripts/deinit_test.go` camera installation/removal coverage).
- **Runner Tool:** `TOOL-009` (`go vet ./internal/cameracapture ./cmd/mac-camera-capture ./scripts && go test -race -count=1 -v ./internal/cameracapture ./cmd/mac-camera-capture` + isolated `TestSetupScopedInstallCameraCapture` / `TestSetupAndDeinitIncludeCameraCapture` offloaded to Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Device Enumeration & Privacy | `TestParseAVFoundationDevicesVideoCamerasOnly`, `TestSelectCameraByIndexAndUniqueName`, `TestDevicesJSONCommand`, `TestVerifyOpenedDeviceNameMatchesSelected`, `TestVerifyOpenedDeviceFFmpeg8PrefixesAndSpoofRejection` | `TestRefuseScreenCaptureDevice`, `TestRefuseAudioOnlyDevice`, `TestRefuseAmbiguousAndMissingDevice`, `TestRefuseCameraPermissionDeniedTCC`, `TestRefuseOpenedDeviceIdentityMismatchOrScreenSwap`, `TestVerifyOpenedDeviceApostropheWhitespaceAndConflicts`, `TestSelectCameraExactRefusesSubstringSwap` | `-race`, `go vet` |
| Owned FDs, Custody & Atomic Publication | `TestCanonicalTempParentAndOwnedFDs`, `TestAtomicFramePairAndLatestLast`, `TestSnapSerializesWithSeriesLock`, `TestImmutableExclusiveCrossSeriesFilenames`, `TestReconcileOrphansAndHalfPairsUnderLock`, `TestReconcileNonDestructiveAcrossSeriesAndIdempotentPrune`, `TestCompareFramePairsTransitiveEqualSecondAndReorderedMtime`, `TestDiffOverlayAtomicPublishRetentionPruningAndReconcile` | `TestRefuseOutDirSymlinkAndUserSymlinkAncestor`, `TestRefuseDangerousRootAndLooseModes`, `TestRefuseControlSocketPathTooLong`, `TestRefuseLockContentionBeforeSubdirMutation`, `TestRefuseUnsafeExistingManifestLeaf`, `TestReconcilePreservesFramesOnCorruptLatestJSON`, `TestReadOwnedJSONRefusesFIFOWithoutBlockingAndFrameModeCustody`, `TestRefuseTamperedDiffOverlayOrBBoxInLatestManifest` | `-race`, `go vet` |
| Capture Readiness, Diff, `diff_bbox` & Overlay Policy | `TestSeriesStartVerifiesFirstDetachedCapture`, `TestSeriesStartAndStopByName`, `TestExposureStabilityPassesSettledPair`, `TestMarkerAwareJPEGSplitterAndBounds`, `TestStaticDiffExplicitZeroDisablesFiltering`, `TestStaticDiffGlobalAndTileRearmAndMaxSkip`, `TestDiffBBoxGeometryExactAndNonMultipleOf8`, `TestDiffOverlayPixelExactAndCleanPreviewPreserved`, `TestDiffFailOpenDimensionChangeAndEvalFallback`, `TestSeriesDiffOverlayEndToEndWireAndCleanup` | `TestRefuseAllBlackOrUnstableExposure`, `TestRefuseFormatMismatch`, `TestCaptureSteadyStateArgsOverflowAndSilentPixFmt`, `TestRefuseCorruptOrExcessJPEGStream`, `TestRefuseInvalidMinDiffAndMaxSkipBounds`, `TestRefuseMissingMinDiffAndDiffOverlayWithZeroMinDiff`, `TestSeriesStartAbandonmentTimeoutKillsSupervisor`, `TestSeriesStartMalformedIncompleteAndRefusalReadiness`, `TestSeriesSupervisorAbandonmentOnClosedReadyPipe`, `TestSeriesTickRefusesSubstringCameraSwap` | `-race`, `go vet` |
| Retention & Stale Readers | `TestRetentionPrunesOldestChronologicallyAcrossSeries`, `TestRetentionMinRetainPrecedenceWarns`, `TestReaderDetectsStalePrunedFrameRelativeToSeries` | `TestRefuseMaxFramesLessThanMinRetain`, `TestStrictMaxBytesRefusesBeforePublish` | `-race`, `go vet` |
| Cadence, Process-Group Reaping & Control | `TestMonotonicTicksSkipMissedAndCapByDuration`, `TestProcessGroupKillBeforeReapTerminatesGrandchild`, `TestProcessGroupFinalizesDetachedMemberOnNormalExit`, `TestProcessGroupExactKillBeforeReapOrderingAndKqueueFailure`, `TestSeriesStopGracefulTerminalBeforeLockRelease`, `TestSeriesStopDuringStarting`, `TestSeriesStopIdempotentOnTerminal`, `TestSeriesGoldenWireJSONFields` | `TestSeriesLockNotInheritedByChildren`, `TestSeriesStopRefusesSuccessorMismatch`, `TestSeriesStopDisappearingSocketInFlightSuccessionAndTimeout`, `TestSeriesStopReportsUncertainCleanupOnAbruptDeath`, `TestRefuseUnboundedOrInvalidDurationAndInterval` | `-race`, `go vet` |
| Hook Isolation, CLI, Coalescing & Scripts | `TestHookNonNilSanitizedEnvAllowlistAndJSONPayload`, `TestHookCoalesceMaxOneInFlightOnePending`, `TestHookTimeoutKillsProcessGroupAndDrainsOverCapOutput`, `TestSetupAndDeinitIncludeCameraCapture`, `TestSetupScopedInstallCameraCapture` | `TestHookRefusesRelativeOrMissingExecutable`, `TestHookNoShellMetacharInterpretation`, `TestHookIncompleteStdinWriteCountsAsFailure`, `TestCLIFlagErrorsJSONNonPositiveTimeoutsAndWriteFailure`, `TestZeroExternalRuntimeSurface` | `-race`, `go vet` |

---

## 7. Executable Conformance Suites

### CONF-001: Declarative Firewall & Shadow Watch Conformance Suite

- **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_gcnmdbao7npxmmsdhz5ktteomu`)
- **Grounded On:** `SPEC-001`

# CONF-001: Declarative Firewall & Shadow Watch Conformance Suite

- **Governing Specification:** `SPEC-001` (`MB-FW-001`..`MB-FW-006`)
- **Runner Tool:** `TOOL-001` (`go vet ./... && MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -race -count=1 ./cmd/mac-firewall ./internal/security/firewall ./internal/security/firewallwatch ./internal/maccore` on Secondary Verification Host)
- **Vector & Fixture Paths:**
  - `internal/security/firewall/testdata/listapps-host-261017.txt`
  - `internal/security/firewallwatch/testdata/{LABEL_POLICY.md,alf-log-shapes.md,fixtures-v1.jsonl,fixtures-v2-heldout.jsonl,fixtures-v3-pool.jsonl,fixtures-v4-netfilter-heldout.jsonl,nettop.csv,state-before-coverage-kinds.json}`
- **Positive Suites:** `TestApplyThenIdempotent`, `TestSeedConfigRoundTrip`, `TestEnforceOn`, `TestStatusParsesRealLsofOutput`, `TestTrustedFirewallStoreWrites`, `TestFirewallEnforcementOnlyWhenManaged`, `TestSplit`, `TestJournal`, `TestRepair`.
- **Negative & Refusal Suites:** `TestApplyRequiresExplicitFlag`, `TestGroupWritableConfigRefused`, `TestMidApplyFailureRollsBack`, `TestReadbackMismatchRollsBack`, `TestRollbackFailureReportsDrift`, `TestBeforeMutationFailureRefuses`, `TestPlanRefusesMissingAndSymlinkPaths`, `TestAllowedAppReverifiedAfterApply`, `TestFirewallApplyFailsClosedWithoutAudit`, `TestFirewallBusyRefusesInsteadOfQueueing`, `TestClock`, `TestRefusal`, `TestWriteFailed`, `TestShutdown`, `TestHealthSamplesPrivacy`, `TestUTF8Boundary`.
- **Explicit Bounds:** Live PF/ALF mutation on Interactive Primary Workstation is forbidden (`AXIOM-001`); real local LLM embedding test (`TestWatchRealModel`) is opt-in (`MAC_FIREWALL_REAL_MODEL=1`).

---

### CONF-002: Netfilter Identity, Protect-List & Incident Journal Conformance Suite

- **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_eagivdp6d3f3x7h6ikhfo2vuty`)
- **Grounded On:** `SPEC-002`

# CONF-002: Netfilter Identity, Protect-List & Incident Journal Conformance Suite

- **Governing Specification:** `SPEC-002` (`MB-NF-001`..`MB-NF-007`)
- **Runner Tool:** `TOOL-002` (`go vet ./... && go test -race -count=1 ./internal/security/netfilterctl ./internal/security/journal ./internal/security/firewallwatch ./cmd/mac-firewall` + `swift test --package-path apps/netfilter --scratch-path /tmp/netfilter-build` on Secondary Verification Host)
- **Vector & Suite Paths:**
  - `apps/netfilter/Tests/NetFilterIdentityTests/{AppIdentityTests,EnforcementTests,ProtectListFileTests}.swift`
  - `internal/security/netfilterctl/ctl_test.go`
  - `internal/security/journal/{journal_test,readonly_test}.go`
  - `internal/security/firewallwatch/{netfilter_test,reconcile_test,netfilter_corpus_test}.go`
  - `cmd/mac-firewall/netfilter_test.go`
- **Positive Suites:** `ownAuditTokenResolves`, `pidFallbackResolvesSignedPlatformBinary`, `protectListDecoding`, `protectListMatching`, `killDropsWatchedFlows`, `blocksExpireAndAreBounded`, `TestRingBounded`, `TestConcurrentAppends`, `TestKillJournalsAndReports`, `TestBlockAndUnblock`, `TestReported`, `TestReconcileAction`.
- **Negative & Refusal Suites:** `unsignedAndUnreadablePaths`, `goneOrReusedPidsAreUnresolved`, `noProtectListMeansNoEnforcement`, `protectedFlowsAreNeverKilled`, `fileTrustCases`, `TestProtectListFileTrust`, `TestRefusedProtectListNeverExecutes`, `TestNoKillWithoutJournal`, `TestTamperDetected`, `TestReplacedRecordBreaksChain`, `TestReadExistingUnsafePaths`, `TestReadExistingMalformed`, `TestReadExistingChainBeforeSelection`.
- **Explicit Bounds:** Live System Extension activation and third-party VPN coexistence require attended owner authorization and are outside automated unit gates.

---

### CONF-003: Host Health Watchdog & Exec-Degraded Flag Conformance Suite

- **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_5xi7hcwbiys3ttr6nv53nrcg7i`)
- **Grounded On:** `SPEC-003`

# CONF-003: Host Health Watchdog & Exec-Degraded Flag Conformance Suite

- **Governing Specification:** `SPEC-003` (`MB-HOST-001`..`MB-HOST-007`)
- **Runner Tool:** `TOOL-007` (`cd sysadmin && go vet ./... && go test -race -count=1 ./...` on Secondary Verification Host)
- **Vector & Suite Path:** `sysadmin/cmd/host-watch/main_test.go` (65 deterministic unit/race/security tests)
- **Positive Suites:** `TestParseLaunchctl`, `TestCountStuckExecs`, `TestParseSwapAndEtime`, `TestHealthyIsQuiet`, `TestCrashDegradesQueuesThenRecovers`, `TestFlagWriteRetriedDuringIncident`, `TestJudgeProbe`, `TestBacklogDrainsInBoundedPosts`, `TestDeliveryInvariantRestartAtEachStep`, `TestReportSourcesIndependent`, `TestRetiredMoveIsNotANewReport`, `TestReportThrottle`, `TestFlagFileSafety`, `TestValidate`, `TestValidateAddressingIntent`.
- **Negative & Refusal Suites:** `TestUnknownEvidenceNeverClears`, `TestHungProbeNotStacked`, `TestDryRunStateDoesNotSuppressLiveFlag`, `TestDryRunLeavesLiveIncident`, `TestOnceIsReadOnly`, `TestFlagPathExactAndNoSymlinks`, `TestFlagSymlinkAfterStartup`, `TestFlagSwapBetweenCheckAndUse`, `TestFlagSameInodeSwap`, `TestFlagLeafSymlink`, `TestStateDirModes`, `TestRunnerBoundsLaunchStage`, `TestProbeBeforeIncidentIsNotEvidence`, `TestObservationGapResetsWindow`, `TestStalledObservationResetsWindow`, `TestEventsFileNoFollow`, `TestEventLogFIFODoesNotBlock`, `TestStateFormatStrict`, `TestStateTrailingContentRefused`, `TestReportScanDeadline`, `TestPathsMustBeClean`.

---

### CONF-004: Read-Only Security Posture, Baselines & Drift Conformance Suite

- **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_ahenflxmjvaipnudbztg3mbu5u`)
- **Grounded On:** `SPEC-004`

# CONF-004: Read-Only Security Posture, Baselines & Drift Conformance Suite

- **Governing Specification:** `SPEC-004` (`MB-SEC-001`..`MB-SEC-007`)
- **Runner Tool:** `TOOL-003` (`go vet ./... && go test -race -count=1 ./cmd/mac-security ./internal/security` on Secondary Verification Host)
- **Vector & Fixture Paths:**
  - `internal/security/testdata/lsof-listen-host-261018.txt`
  - `cmd/mac-security/main_test.go`
  - `internal/security/{security,posture,persistence,exposure,ssh,ioc}_test.go`
- **Positive Suites:** `TestObserveEvidence`, `TestPostureStrictProtectionStates`, `TestPostureXProtectVersionIsLimitedEvidence`, `TestExposureListenerParserRealLsof`, `TestExposureListenerParserQueueFields`, `TestExposureFirewallStrictStates`, `TestSSHHygieneDeclarationsAndSecretSuppression`, `TestPersistenceDriftAndLostCoverage`, `TestIOCPlantedAndHarmlessControl`, `TestMergeIOCRules`.
- **Negative & Refusal Suites:** `TestCommandValidation`, `TestRunnerClosedVocabularyAndOutputBound`, `TestPostureUpdatePreferencesDoNotInventDefaults`, `TestSecurityCollectorsFixedCommandsAndAbsentEvidence`, `TestExposureListenerParser`, `TestExposureListenerEmptyAndFailure`, `TestExposurePacketFilterStrictState`, `TestExposureSharingCoverage`, `TestSSHDoesNotExpandPrivateKeyInclude`, `TestSSHUnsafeConfigDirectoryPartial`, `TestBaselinePrivateNoOverwriteAndValidation`, `TestPersistenceSymlinkAndCancellation`, `TestBaselineRejectsAmbiguousMembers`, `TestBaselineRejectsCaseAliases`, `TestMissingSourceUnsafeAncestor`, `TestPersistenceEntryBound`, `TestIOCPluginClosedTarget`.

---

### CONF-005: Keyvault Golden Signer Contract 1, SSH Agent & KEK-1 Conformance Suite

- **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_6yymcy2k2ozy4yvn4lgzn6wody`)
- **Grounded On:** `SPEC-005`

# CONF-005: Keyvault Golden Signer Contract 1, SSH Agent & KEK-1 Conformance Suite

- **Governing Specification:** `SPEC-005` (`MB-KV-001`..`MB-KV-007`)
- **Runner Tools:** `TOOL-005` (`scripts/keyvault-test-confined.sh`, `MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -race -count=1 ./cmd/mac-keyvault ./internal/keyvault/...`) and `TOOL-006` (`MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -race -count=1 ./cmd/mac-keyvault-kek ./internal/keyvault/kek ./pkg/kekclient`)
- **Golden Wire Corpus:** `internal/keyvault/testdata/signer-v1/` (93 files: `fixture-key.json` + 92 golden request/response fixtures across 15 sessions covering 21/21 declared `StreamErrorCodes` in both directions via `TestSignerGoldenCoversStreamErrorCodes` and `TestSignerStreamCodesEmittedByProduction`).
- **Positive Suites:** `TestErrorContractRegistryComplete`, `TestValidateRecordPerKind`, `TestRunRecordRoundTrip`, `TestSignerServeGoldenWire`, `TestSignerServePinsGenerationAcrossRotate`, `TestSSHAgentOpenSSHGolden`, `TestRunSSHAgentLifecycle`, `TestConfirmDialogGrantsOnlyExplicitButton`, `TestUnwrapAnswersTheBoundCaller`, `TestCertificateUnwrapConformance`, `TestWrapOpensWithTheKeyAndBindsTheHeader`.
- **Negative & Refusal Suites:** `TestRecordInvariantsCoverEveryField`, `TestForgedStoredRecordRefusedEverywhere`, `TestParseSignatureStrictness`, `TestStartRefusesForeignContractAndSurfacesStartupErrors`, `TestStartRefusesUnpinnedOrMismatchedGeneration`, `TestStartRefusesHelloBoundToAnotherIdentity`, `TestClientFailsClosedOnUndeclaredErrorCode`, `TestClientRefusesMalformedEnvelopeBeforeReadingOK`, `TestClientRefusesDuplicateMembers`, `TestClientRefusesResultNotBoundToRequestOrHello`, `TestEnclaveInitRefusesWrongPresenceAndNeverFallsBack`, `TestEnclaveSignBindsTheAuthorizedRecord`, `TestSSHAgentClosedProtocol`, `TestSSHAgentWithholdsSignatureWhenAuditFails`, `TestUnwrapRefusesOtherOrInjectableCallers`, `TestPeerRevalidationBeforeAnswer`, `TestCertificateRebindNeverConverts`, `TestUnwrapAnswersNothingWhenTheAuditSyncFails`, `TestAuditChainDetectsEdits`, `TestRefusedAnswersAreCleared`, `TestPreflightSocketBudgetAndSideEffects`.
- **Explicit Bounds:** Live login-Keychain / Secure Enclave / Touch ID integration tests require an attended GUI session (`MAC_KEYVAULT_SKIP_KEYCHAIN=1` skips them over headless SSH due to `errSecInteractionNotAllowed -25308`).

---

### CONF-006: Diagnostics, Profiling, Cleanup Planning & Policy Journal Conformance Suite

- **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_hah44nkvnf4devna5vwelneq44`)
- **Grounded On:** `SPEC-006`

# CONF-006: Diagnostics, Profiling, Cleanup Planning & Policy Journal Conformance Suite

- **Governing Specification:** `SPEC-006` (`MB-OPS-001`..`MB-OPS-006`)
- **Runner Tool:** `TOOL-008` (`go vet ./... && go test -race -count=1 ./internal/loadprofile ./internal/videoprofile ./internal/diskprofile ./cmd/mac-disk-profile ./internal/cleanup ./cmd/mac-cleanup ./internal/policyjournal ./cmd/mac-policy-journal` executed under a non-`/private` directory on Secondary Verification Host)
- **Vector & Suite Paths:**
  - `internal/loadprofile/{capture_test,process_test}.go`
  - `internal/videoprofile/profile_test.go`
  - `cmd/mac-disk-profile/main_test.go`, `internal/diskprofile/scan_test.go`
  - `cmd/mac-cleanup/main_test.go`, `internal/cleanup/{policy_test,plan_test,planner_test}.go`
  - `cmd/mac-policy-journal/main_test.go`, `internal/policyjournal/{journal_test,darwin_test,source_test}.go`
- **Positive Suites:** `TestDefaultCaptureCommandsAreAbsoluteAndReadOnly`, `TestParsePS`, `TestTopByCPUAndRSS`, `TestSummarizeGroupsFindsHotCompositorAndDockerProcesses`, `TestRunReadOnlyCommandsDoNotMutateScannedFiles`, `TestScanDedupesHardLinksByDeviceAndInode`, `TestBuildTargetPlanFindsGeneratedAndReviewOnlyCandidates`, `TestBuildPlanIsDeterministicForFixtures`, `TestVnodeWriteAndReplacement`, `TestPrivateJournalAdmission`, `TestInputOperationVocabulary`.
- **Negative & Refusal Suites:** `TestDefaultCaptureCommandsAreAbsoluteReadOnlyAndIncludeLogsOnlyWhenRequested`, `TestScanSkipsSymlinksWithoutFollowingTargets`, `TestRunHasNoCleanDeletionCommand`, `TestRunTargetRefusesDangerousRootAndDoesNotWriteJSON`, `TestRunPermissionsOpenReturnsNotImplemented`, `TestBuildTargetPlanMarksSymlinkGeneratedCandidateReviewOnly`, `TestEventOnlyIsNotReadIsolation`, `TestJournalNameForms`, `TestJournalSeparatedFromPolicyInputs`, `TestRunStopsWhenJournalDirIsHome`.

---

### CONF-007: Retained Netfilter Digest Wire v1 Conformance Vector Suite

- **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r1` (`rev_26yj4jgypfrbwge735u3yogimi`)
- **Grounded On:** `SPEC-007`

# CONF-007: Retained Netfilter Digest Wire v1 Conformance Vector Suite

- **Governing Specification:** `SPEC-007` (`MB-DIG-001`..`MB-DIG-007`)
- **Runner Tool:** `TOOL-004` (`go vet ./... && go test -race -count=1 ./internal/security/firewallwatch ./cmd/mac-firewall` on Secondary Verification Host)
- **Canonical Vector Corpus:** `internal/security/firewallwatch/testdata/netfilter-digest-wire-v1.json` (`schema: "mac-infra.netfilter-digest-contract-fixtures/v1"`, `contract_revision: 3`, **41 cases**: 12 event witnesses, 4 coverage witnesses, 1 journal witness, 8 availability/journal/stall cases, and 16 negative/wire-control refusal cases enforcing `healthy_flow_zero_allowed: false` across all 41 cases).
- **Executing Test Suites:**
  - `internal/security/firewallwatch/netfilter_digest_test.go`
  - `internal/security/firewallwatch/netfilter_digest_rows_test.go`
  - `internal/security/firewallwatch/netfilter_digest_coverage_test.go`
  - `internal/security/firewallwatch/netfilter_digest_alarms_test.go`
  - `internal/security/firewallwatch/netfilter_digest_fixtures_test.go`
  - `internal/security/firewallwatch/netfilter_digest_availability_fixtures_test.go`
  - `cmd/mac-firewall/watch_netfilter_digest_test.go`
- **Coverage & Refusal Assertions:** Additive legacy split identity (`TestNetfilterDigestAdditiveLegacyProjection`), exact inclusive windows & sum reconciliation, bytewise tuple ordering, coverage eviction precedence (`coverage_evicted > stall > covered > legacy_unknown > not_running`), read-only journal chain verification, closed alarm reasons (`not_found|unreadable|unsafe_path|malformed|chain_invalid`), and room-safe aggregate projection (`room-safe-aggregate`, `room-sensitive-plant`).

---

### CONF-008: Local camera capture, retention & frame-event hook conformance suite

- **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Depth:** `2` · **Revision:** `r7` (`rev_tl6e225musirt5hwwqppsdzcea`)
- **Grounded On:** `SPEC-008`

# CONF-008: Local Camera Capture, Retention & Frame-Event Hook Conformance Suite

- **Governing Specification:** `SPEC-008` (`MB-CAM-001`..`MB-CAM-011`)
- **Runner Tool:** `TOOL-009` (`go vet ./internal/cameracapture ./cmd/mac-camera-capture ./scripts && go test -race -count=1 -v ./internal/cameracapture ./cmd/mac-camera-capture` + isolated `TestSetupScopedInstallCameraCapture` and `TestSetupAndDeinitIncludeCameraCapture` on Secondary Verification Host, excluding live `launchctl`)
- **Vector & Suite Paths:**
  - `internal/cameracapture/devices_test.go`
  - `internal/cameracapture/storage_test.go`
  - `internal/cameracapture/procgroup_test.go`
  - `internal/cameracapture/capture_test.go`
  - `internal/cameracapture/diff_test.go`
  - `internal/cameracapture/hook_test.go`
  - `internal/cameracapture/series_test.go`
  - `cmd/mac-camera-capture/main_test.go`
  - `scripts/setup_test.go`, `scripts/deinit_test.go` (isolated camera-scoped install and static deinit checks)
- **Positive Suites:** `TestParseAVFoundationDevicesVideoCamerasOnly`, `TestSelectCameraByIndexAndUniqueName`, `TestDevicesJSONCommand`, `TestVerifyOpenedDeviceNameMatchesSelected`, `TestVerifyOpenedDeviceFFmpeg8PrefixesAndSpoofRejection`, `TestCanonicalTempParentAndOwnedFDs`, `TestAtomicFramePairAndLatestLast`, `TestSnapSerializesWithSeriesLock`, `TestImmutableExclusiveCrossSeriesFilenames`, `TestReconcileOrphansAndHalfPairsUnderLock`, `TestReconcileNonDestructiveAcrossSeriesAndIdempotentPrune`, `TestCompareFramePairsTransitiveEqualSecondAndReorderedMtime`, `TestDiffOverlayAtomicPublishRetentionPruningAndReconcile`, `TestSeriesStartVerifiesFirstDetachedCapture`, `TestSeriesStartAndStopByName`, `TestExposureStabilityPassesSettledPair`, `TestMarkerAwareJPEGSplitterAndBounds`, `TestStaticDiffExplicitZeroDisablesFiltering`, `TestStaticDiffGlobalAndTileRearmAndMaxSkip`, `TestDiffBBoxGeometryExactAndNonMultipleOf8`, `TestDiffOverlayPixelExactAndCleanPreviewPreserved`, `TestDiffFailOpenDimensionChangeAndEvalFallback`, `TestSeriesDiffOverlayEndToEndWireAndCleanup`, `TestRetentionPrunesOldestChronologicallyAcrossSeries`, `TestRetentionMinRetainPrecedenceWarns`, `TestReaderDetectsStalePrunedFrameRelativeToSeries`, `TestMonotonicTicksSkipMissedAndCapByDuration`, `TestProcessGroupKillBeforeReapTerminatesGrandchild`, `TestProcessGroupFinalizesDetachedMemberOnNormalExit`, `TestProcessGroupExactKillBeforeReapOrderingAndKqueueFailure`, `TestSeriesStopGracefulTerminalBeforeLockRelease`, `TestSeriesStopDuringStarting`, `TestSeriesStopIdempotentOnTerminal`, `TestSeriesGoldenWireJSONFields`, `TestHookNonNilSanitizedEnvAllowlistAndJSONPayload`, `TestHookCoalesceMaxOneInFlightOnePending`, `TestHookTimeoutKillsProcessGroupAndDrainsOverCapOutput`, `TestSetupAndDeinitIncludeCameraCapture`, `TestSetupScopedInstallCameraCapture`.
- **Negative & Refusal Suites:** `TestRefuseScreenCaptureDevice`, `TestRefuseAudioOnlyDevice`, `TestRefuseAmbiguousAndMissingDevice`, `TestRefuseCameraPermissionDeniedTCC`, `TestRefuseOpenedDeviceIdentityMismatchOrScreenSwap`, `TestVerifyOpenedDeviceApostropheWhitespaceAndConflicts`, `TestSelectCameraExactRefusesSubstringSwap`, `TestRefuseOutDirSymlinkAndUserSymlinkAncestor`, `TestRefuseDangerousRootAndLooseModes`, `TestRefuseControlSocketPathTooLong`, `TestRefuseLockContentionBeforeSubdirMutation`, `TestRefuseUnsafeExistingManifestLeaf`, `TestReconcilePreservesFramesOnCorruptLatestJSON`, `TestReadOwnedJSONRefusesFIFOWithoutBlockingAndFrameModeCustody`, `TestRefuseTamperedDiffOverlayOrBBoxInLatestManifest`, `TestRefuseAllBlackOrUnstableExposure`, `TestRefuseFormatMismatch`, `TestCaptureSteadyStateArgsOverflowAndSilentPixFmt`, `TestRefuseCorruptOrExcessJPEGStream`, `TestRefuseInvalidMinDiffAndMaxSkipBounds`, `TestRefuseMissingMinDiffAndDiffOverlayWithZeroMinDiff`, `TestSeriesStartAbandonmentTimeoutKillsSupervisor`, `TestSeriesStartMalformedIncompleteAndRefusalReadiness`, `TestSeriesSupervisorAbandonmentOnClosedReadyPipe`, `TestSeriesTickRefusesSubstringCameraSwap`, `TestRefuseMaxFramesLessThanMinRetain`, `TestStrictMaxBytesRefusesBeforePublish`, `TestSeriesLockNotInheritedByChildren`, `TestSeriesStopRefusesSuccessorMismatch`, `TestSeriesStopDisappearingSocketInFlightSuccessionAndTimeout`, `TestSeriesStopReportsUncertainCleanupOnAbruptDeath`, `TestRefuseUnboundedOrInvalidDurationAndInterval`, `TestHookRefusesRelativeOrMissingExecutable`, `TestHookNoShellMetacharInterpretation`, `TestHookIncompleteStdinWriteCountsAsFailure`, `TestCLIFlagErrorsJSONNonPositiveTimeoutsAndWriteFailure`, `TestZeroExternalRuntimeSurface`.

---

