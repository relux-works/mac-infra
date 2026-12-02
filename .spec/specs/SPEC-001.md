<!-- axiloom-spec-sync: key=SPEC-001 type=spec state=accepted rev_no=3 rev_id=rev_wztuvqlwxv3o4pl7npjjoxjvcy -->

> **Key:** `SPEC-001` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_wztuvqlwxv3o4pl7npjjoxjvcy`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-001](./CONF-001.md), [SPEC-007](./SPEC-007.md)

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
