<!-- axiloom-spec-sync: key=SPEC-003 type=spec state=accepted rev_no=3 rev_id=rev_y4th3keu4gi6acspxlfjeadmu4 -->

> **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_y4th3keu4gi6acspxlfjeadmu4`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-003](./CONF-003.md)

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
