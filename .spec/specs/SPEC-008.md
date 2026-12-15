<!-- axiloom-spec-sync: key=SPEC-008 type=spec state=accepted rev_no=1 rev_id=rev_xtxngwgqlvji7dcouzwprcizle -->

> **Key:** `SPEC-008` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_xtxngwgqlvji7dcouzwprcizle`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-008](./CONF-008.md)

# SPEC-008: Local Camera Capture, Retention, and Bounded Frame-Event Hook Contract

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room normative contract for local macOS camera enumeration, single-shot snapshot capture, bounded periodic series capture, private disk retention, supervisor control lifecycle, and zero-shell frame-event hook delivery implemented by `mac-camera-capture` (`cmd/mac-camera-capture`, `internal/cameracapture`, and installation/removal alignment in `scripts/setup.sh` and `scripts/deinit.sh`).

- **Maturity:** `vectors` (unit, fake-ffmpeg subprocess, lock/stop race, retention, hook-timeout, and `-race` conformance coverage in `CONF-008`, plus isolated real-binary smoke against local FFmpeg device enumeration).
- **Normative Keywords:** The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
1. **External Event Consumer / Watcher Runtime (out of scope):** Downstream consumers that ingest `latest.json`, `series.json`, or `--on-frame` events (such as external agent runtimes, inference pipelines, or orchestration queues) are strictly out of scope. `mac-camera-capture` MUST have zero imports, CLI flags, environment reads, sockets, or protocol logic specific to any agent runtime, queue daemon, or LLM provider.
2. **External OS Media Privacy & Driver Stack (out of scope):** macOS Transparency, Consent, and Control (TCC) authorization grants, UVC camera firmware, and AVFoundation hardware drivers are external OS subsystems. `mac-camera-capture` MUST NOT attempt to bypass, synthesize, or silently escalate TCC camera permissions and MUST fail closed on denial.
3. **External Host Sysadmin & Live Cutover Plane (out of scope):** Unattended replacement of live operator binaries, LaunchDaemon/LaunchAgent fleet deployment, or cross-UID file-sharing ACLs are out of scope for v1. v1 declares local same-UID operation only.
4. **Screen Capture, Audio Recording & Video Streaming (out of scope):** Desktop screen recording, microphone/audio capture, continuous RTP/RTMP streaming, and cloud uploads are strictly out of scope and MUST be refused fail-closed.

## 2. Terminology & Numbered Rule Inventory

- **Canonical Output Root (`--out-dir`):** A validated, absolute, user-owned `0700` directory holding `frames/`, `.tmp/`, `series.lock`, `control.sock` (while running), `series.json`, and `latest.json`.
- **Owned Directory Descriptor (`dirFD`):** A kernel directory file descriptor opened with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` and verified via `fstat` (`S_IFDIR`, owner `uid == getuid()`, mode `perm & 0077 == 0`) through which all child opens, creations, unlinks, and atomic renames execute via `*at` syscalls.
- **Immutable Frame Pair:** Two `0600` JPEG artifacts uniquely keyed to one series and monotonic sequence number — `frames/<series_id>-<seq>-full.jpg` and `frames/<series_id>-<seq>-preview.jpg` — never overwritten or reused across series.
- **Series Supervisor:** The detached background process (`_supervise`) that exclusively owns `series.lock`, `control.sock`, capture scheduling, child process-group cancellation/reaping, retention pruning, and terminal `series.json` publication.
- **Uncertain Cleanup (`uncertain_cleanup`):** An explicit terminal/diagnostic condition emitted by `series stop` when `series.lock` is free yet `series.json` remains non-terminal, indicating abnormal supervisor termination where orphaned child groups cannot be verified killed.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-CAM-001` | `decided` | `mac-camera-capture` MUST remain 100% decoupled from external agent runtimes, schedulers, and LLM providers (zero imports, flags, env reads, or wire fields referencing them) and MUST preserve Mac Bastion CLI conventions: injectable `run(args, stdout, stderr)`, `flag.ContinueOnError`, `version` and `help` subcommands, exit `2` for usage/validation/policy refusals, and exit `1` for runtime/I/O failures. |
| `MB-CAM-002` | `decided` | v1 MUST operate strictly under local same-UID custody without `sudo` or elevated privileges. Every directory created or used under `--out-dir` MUST be user-owned `0700`, and every artifact (`frames/*.jpg`, `.tmp/*`, `latest.json`, `series.json`, `series.lock`, `control.sock`) MUST be user-owned `0600`. Existing directories/files with group/other permission bits, non-owner UID, symlinks, or `Nlink != 1` (for lock/state files) MUST be refused fail-closed. |
| `MB-CAM-003` | `decided` | `devices [--json]` MUST enumerate AVFoundation video devices via an explicit clean absolute FFmpeg executable path (default `/opt/homebrew/bin/ffmpeg`, never `PATH` lookup or shell) and expose video camera devices ONLY. `devices`, `snap`, and `series start` MUST fail-closed refuse screen-capture devices (`screen_capture_forbidden`), audio-only selections (`audio_device_forbidden`), ambiguous names (`device_ambiguous`), missing devices (`device_not_found`), and macOS TCC camera permission denials (`camera_permission_denied`). Every capture invocation MUST pass explicit video-only input `<index>:none`. |
| `MB-CAM-004` | `decided` | Before owned-FD traversal, `--out-dir` MUST refuse dangerous OS roots and reject `--out-dir` itself being a symlink; existing root-owned system symlink prefixes on parent ancestors (such as `/tmp -> /private/tmp` and `/var -> /private/var`) MUST be canonicalized cleanly while rejecting user-owned symlink ancestors. All staging, locking, manifest writes, and frame renames MUST execute through owned `dirFD`s (`O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`). FFmpeg MUST emit captured JPEG frames over `pipe:1` (never opening paths inside `--out-dir`), and Go MUST decode, verify, downscale preview, `fsync`, and `renameat` exclusively through owned FDs. |
| `MB-CAM-005` | `decided` | Single-shot captures MUST default to `--warmup-frames 15` (configurable `>= 0`). Before `series start` exits `0`, the detached supervisor MUST acquire `series.lock`, bind `control.sock`, verify actual camera identity, capture the first detached frame, verify JPEG decode, non-zero dimensions (and exact `--size` match when explicitly requested), exposure stability (rejecting all-zero black frames and excessive tail-frame luma swing unless `--allow-dark` is set), atomically publish `frames/<series_id>-000001-{full,preview}.jpg`, `fsync` `frames/`, and publish `latest.json` LAST. `snap` and `series` MUST serialize publication via `series.lock` (`LOCK_EX|LOCK_NB`). |
| `MB-CAM-006` | `decided` | Retention MUST default to `--max-frames 400`, `--max-bytes 2147483648` (2 GiB), and `--min-retain 10` (`--min-retain >= 1`, `--max-frames >= --min-retain`, `--max-bytes >= 4096`; violating `--max-frames < --min-retain` MUST fail closed with `retention_policy_conflict`). Pruning MUST delete oldest pairs first and MUST NEVER delete the newest `min_retain` pairs or the pair referenced by `latest.json`. When `min_retain` pairs alone exceed `--max-bytes`, `min_retain` takes precedence for rolling retention with an explicit `min_retain_exceeds_max_bytes` warning recorded in `series.json` and `latest.json` (or fail-closed `max_bytes_exceeded` when `--strict-max-bytes` is set). Slower readers observing pruned immutable paths detect staleness cleanly via `ENOENT` and `latest.json.retained_min_seq`. |
| `MB-CAM-007` | `decided` | `series start` MUST enforce `--interval >= 1s` (default `20s`) and `0 < --duration <= 24h` (default `30m`, never unbounded). Scheduling MUST use monotonic absolute ticks (`start + k*interval`), skipping missed ticks without burst catch-up (`ticks_missed`), and MUST cap every capture and hook child timeout by remaining series lifetime. |
| `MB-CAM-008` | `decided` | The supervisor MUST hold ONE stable, non-inherited (`O_CLOEXEC`), never-unlinked `series.lock` inode (`flock(LOCK_EX|LOCK_NB)`) for its entire lifetime and bind `0600` `control.sock` keyed to `series_id` verifying `LOCAL_PEERCRED` same-UID peers. Every child (`ffmpeg` and `--on-frame`) MUST execute in its own process group (`Setpgid: true`) with explicit `-pgid` `SIGTERM` -> grace -> `SIGKILL` cancellation completed BEFORE `wait4` reaps the leader (zero PID-reuse window). Under ONE lifecycle lock, the supervisor MUST drain/kill active children, unlink `control.sock`, and atomically publish terminal `series.json` (`stopped`/`completed`/`error`) BEFORE releasing `series.lock`. `series stop` MUST verify matching `series_id`, wait for `series.lock` release, NEVER overwrite a successor series, and explicitly return `uncertain_cleanup` (exit `1`) if `series.lock` is free while `series.json` is non-terminal. |
| `MB-CAM-009` | `decided` | `--on-frame` MUST execute directly via `exec.CommandContext` with explicit `--on-frame-arg` arguments (ZERO `sh -c` or shell parsing), an explicit sanitized environment allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL` ONLY), bounded stdout/stderr drain (`<= 64 KiB` each), and a single compact LF-terminated `mac-camera-frame/v1` JSON line on stdin. Concurrency MUST be bounded to at most 1 hook in flight plus 1 latest pending event (coalescing newer events into the single pending slot and tracking `hook_overruns` and `hook_failures`). |
| `MB-CAM-010` | `decided` | `--min-diff` MUST default to `0.0` (OFF). When `--min-diff > 0` (`<= 1.0`), `--max-skip-interval` is REQUIRED (`>= --interval`, `<= --duration`, default `120s`), the diff metric MUST combine global MAD and maximum `8x8` tile RGB/luma delta (`max(global_mad, max_tile_delta)`), and every changed frame (`N`) MUST force emission of 1 confirmation frame (`N+1`, `forced_confirm: true`) on the next captured sample even if static. |
| `MB-CAM-011` | `open` | Cross-UID image access delegation and continuous persistent-stream capture mode (as an alternative to single-shot per-interval capture) remain out of scope for v1 and MUST fail closed if requested rather than loosening `0700`/`0600` custody or bypassing readiness guarantees. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

### Three-Valued Verdict Semantics
- **`Admit`:** Validated CLI flags/bounds, eligible video camera device, canonical user-owned `0700` output directory, acquired `series.lock`, valid JPEG/exposure readiness, and same-UID `control.sock` peer credential; capture, publication, and hook dispatch proceed.
- **`Refuse` (exit `2`):** Invalid flags/bounds, screen/audio/missing/ambiguous device, TCC permission denial, symlink/permission/dangerous-root violation, `series_already_running`, `series_not_found`, `series_id_mismatch`, `hook_invalid`, `retention_policy_conflict`, `control_socket_path_too_long`, or `format_mismatch`.
- **`Close` (exit `0` on clean terminal stop/completion; exit `1` on runtime fault or `uncertain_cleanup`):** Bounded duration expiry, graceful `control.sock`/signal stop with group-kill-before-reap and terminal `series.json` before `series.lock` release, or fail-closed error/uncertain-cleanup reporting on abnormal supervisor loss.

### Series Lifecycle, Crash & Recovery Transition Table

| Current State | Lock (`series.lock`) | Event / Trigger | Guard | Next State | Side Effects & Guarantee |
| --- | --- | --- | --- | --- | --- |
| `(absent/terminal)` | Free | `series start` | Valid flags, dir, device; `flock(LOCK_EX\|LOCK_NB)` acquired | `starting` | Write `series.json(starting)`; bind `0600` `control.sock` |
| `(any)` | Held | `series start` or `snap` | `flock(LOCK_EX\|LOCK_NB)` returns `EWOULDBLOCK` | Unchanged | Refuse immediately (`series_already_running`, exit `2`); zero mutation |
| `starting` | Held | Readiness capture succeeds | Valid decode, dimensions, exposure, TCC ok | `running` | Stage+fsync `full`/`preview` -> `renameat` -> `fsync(frames/)` -> atomic `latest.json` -> `series.json(running)` -> readiness pipe `ok:true` -> enqueue hook |
| `starting` | Held | Readiness capture fails | TCC denied / decode / exposure / timeout / format mismatch | `error` | Group-kill+reap child -> unlink `control.sock` -> write `series.json(error)` -> readiness pipe `ok:false,code` -> release `series.lock` |
| `running` | Held | Monotonic tick `k` | `now < deadline` | `running` | Skip missed ticks (`ticks_missed`); capture bounded by `min(captureTimeout, remaining)`; apply diff policy; publish pair + `latest.json` LAST; prune retention; submit to 1-inflight+1-pending hook worker |
| `running` | Held | `control.sock` `stop(series_id)` or `SIGINT`/`SIGTERM` | `req.series_id == active.series_id` and peer UID matches | `stopping` -> `stopped` | Write `series.json(stopping)` -> cancel `lifeCtx` -> group-kill (`SIGTERM` -> grace -> `SIGKILL` on `-pgid` BEFORE `wait4`) active capture & hook -> unlink `control.sock` -> write `series.json(stopped)` -> release `series.lock` |
| `running` | Held | `control.sock` `stop(other_id)` | `req.series_id != active.series_id` | `running` | Reply `series_id_mismatch`; zero mutation to active series |
| `running` | Held | `now >= deadline` | Duration exhausted | `stopping` -> `completed` | Cancel/reap active children -> unlink `control.sock` -> write `series.json(completed)` -> release `series.lock` |
| `running` | Held | Fatal storage/strict-cap error | Unrecoverable I/O or `--strict-max-bytes` exceeded | `stopping` -> `error` | Cancel/reap active children -> unlink `control.sock` -> write `series.json(error)` -> release `series.lock` |
| `starting`/`running`/`stopping` | Free (crash) | Supervisor killed (`SIGKILL`) | `series.lock` acquired by `series stop` while `series.json` non-terminal | Unchanged (NOT overwritten) | `series stop` immediately releases lock, leaves `series.json` intact, returns `uncertain_cleanup` (exit `1`); `series status` reports `running: false, uncertain_cleanup: true` |
| `stopped`/`completed`/`error` | Free | `series stop` (matching `series_id`) | `series.json.series_id == target_id` | Unchanged | Idempotent exit `0` (`already_stopped: true`) |
| `(successor running)` | Held | Stale `series stop(old_id)` | `series.json.series_id != old_id` or `control.sock` rejects | Unchanged | Refuse `series_id_mismatch` (exit `2`); NEVER overwrite successor `series.json` |

### Core Data Models & Schemas
- **Hook Stdin Payload (`mac-camera-frame/v1`, single compact LF-terminated JSON line):**
  `{"schema":"mac-camera-frame/v1","series_id":"...","seq":1,"ts":"...","full_path":"...","preview_path":"...","device":"...","changed":true,"diff_score":1.0,"width":3840,"height":2160,"preview_width":1280,"preview_height":720}`
- **Latest Manifest (`latest.json`, schema `mac-camera-latest/v1`):**
  Contains `schema`, `series_id`, `seq`, `ts`, `full_path`, `preview_path`, `full_bytes`, `preview_bytes`, `device`, `device_index`, `width`, `height`, `preview_width`, `preview_height`, `pixel_format` (optional), `changed`, `diff_score`, `global_mad`, `max_tile_delta`, `forced_confirm`, `forced_max_skip`, `retained_min_seq`, `retained_count`, `retained_bytes`, and `retention_warning` (optional).
- **Series Manifest (`series.json`, schema `mac-camera-series/v1`):**
  Contains `schema`, `series_id`, `state`, `pid`, `device` (`index`, `name`), `started_at`, `updated_at`, `deadline_at`, `ended_at` (optional), configured bounds (`interval_ms`, `duration_ms`, `warmup_frames`, `min_diff`, `max_skip_interval_ms`, `max_frames`, `max_bytes`, `min_retain`, `strict_max_bytes`), counters (`frames_captured`, `frames_emitted`, `frames_skipped_static`, `ticks_missed`, `capture_errors`, `hook_invocations`, `hook_overruns`, `hook_failures`, `retention_pruned`, `retention_warnings`), `last_seq`, `last_retention_warning`, `last_error_code`, and `last_error`.

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Subcommands & Flags
- `mac-camera-capture devices [--json] [--ffmpeg PATH] [--timeout DUR]`
- `mac-camera-capture snap [--device ID_OR_NAME] [--name NAME | --out-dir DIR] [--size WxH] [--fps N] [--pixel-format FMT] [--warmup-frames 15] [--preview-width 1280] [--jpeg-quality 85] [--capture-timeout 20s] [--max-frames 400] [--max-bytes 2147483648] [--min-retain 10] [--strict-max-bytes] [--allow-dark] [--ffmpeg PATH] [--json]`
- `mac-camera-capture series start [--device ID_OR_NAME] [--name NAME | --out-dir DIR] [--interval 20s] [--duration 30m] [--size WxH] [--fps N] [--pixel-format FMT] [--warmup-frames 15] [--preview-width 1280] [--jpeg-quality 85] [--capture-timeout 20s] [--min-diff 0.0] [--max-skip-interval 120s] [--max-frames 400] [--max-bytes 2147483648] [--min-retain 10] [--strict-max-bytes] [--allow-dark] [--on-frame ABS_PATH] [--on-frame-arg ARG]... [--hook-timeout 10s] [--ffmpeg PATH] [--json]`
- `mac-camera-capture series status [--name NAME | --out-dir DIR] [--json]`
- `mac-camera-capture series stop [--name NAME | --out-dir DIR] [--series-id ID] [--timeout 15s] [--json]`
- `mac-camera-capture version` -> `mac-camera-capture <Version> <Commit> <BuildDate>`
- `mac-camera-capture help` / `-h` / `--help`

### Control Socket Wire Contract (`control.sock`, `0600`, same-UID `LOCAL_PEERCRED`, 4 KiB line limit, 5s I/O deadline)
- `{"op":"status"}` -> `{"ok":true,"series_id":"...","state":"...","pid":123,"last_seq":4}`
- `{"op":"stop","series_id":"<id>"}` -> `{"ok":true,"series_id":"...","state":"stopping"}` or `{"ok":false,"code":"series_id_mismatch","error":"..."}`

### Closed Refusal & Error Code Registry

| Code | Exit | Category | Meaning |
| --- | --- | --- | --- |
| `invalid_args` | `2` | Refusal | Unknown command/flag, invalid duration/interval/min-diff/size/fps/name/bounds |
| `invalid_out_dir` | `2` | Refusal | Non-absolute, non-clean, or dangerous-root `--out-dir` |
| `unsafe_path` | `2` | Refusal | Symlink at `--out-dir`, user-owned symlink ancestor, symlink leaf, or `Nlink != 1` |
| `unsafe_permissions` | `2` | Refusal | Directory/file not owned by current UID or exposes group/other bits (`& 0077 != 0`) |
| `control_socket_path_too_long` | `2` | Refusal | Canonical `control.sock` path exceeds Darwin `sun_path` limit (`>= 104` bytes) |
| `ffmpeg_invalid` | `2` | Refusal | `--ffmpeg` path is not a clean absolute regular executable file |
| `hook_invalid` | `2` | Refusal | `--on-frame` path is not a clean absolute regular executable file |
| `screen_capture_forbidden` | `2` | Refusal | Selected device is a screen-capture input (`Capture screen ...`) |
| `audio_device_forbidden` | `2` | Refusal | Selected device is an audio-only input or audio-capture syntax was supplied |
| `device_not_found` | `2` | Refusal | Requested camera index or name does not match any eligible video camera |
| `device_ambiguous` | `2` | Refusal | Requested camera name matches more than one eligible video camera |
| `camera_permission_denied` | `2` | Refusal | macOS TCC denied camera authorization |
| `format_mismatch` | `2` | Refusal | Camera negotiated dimensions do not match explicitly requested `--size` |
| `retention_policy_conflict` | `2` | Refusal | `--max-frames < --min-retain` or invalid retention combination |
| `series_already_running` | `2` | Refusal | `series.lock` is held by an active supervisor or concurrent capture |
| `series_not_found` | `2` | Refusal | No `series.json` exists in `--out-dir` for `series stop` |
| `series_id_mismatch` | `2` | Refusal | Target `series_id` does not match active/recorded series (protects successor) |
| `max_bytes_exceeded` | `1` | Runtime | `--strict-max-bytes` tripped because `min_retain` pairs exceed `--max-bytes` |
| `ffmpeg_failed` | `1` | Runtime | FFmpeg exited non-zero for non-TCC runtime reason |
| `capture_timeout` | `1` | Runtime | FFmpeg exceeded capture timeout or remaining series deadline |
| `frame_decode_failed` | `1` | Runtime | Captured stdout stream did not contain a valid non-empty JPEG |
| `exposure_unstable` | `1` | Runtime | All-black sensor frame or tail warmup luma swing exceeded stability bound |
| `storage_error` | `1` | Runtime | Filesystem open/write/fsync/rename/socket error |
| `supervisor_start_failed` | `1` | Runtime | Detached supervisor exited or timed out before completing readiness handshake |
| `stop_timeout` | `1` | Runtime | Live supervisor did not release `series.lock` within `--timeout` |
| `uncertain_cleanup` | `1` | Runtime | `series.lock` is free while `series.json` is non-terminal; supervisor died abnormally |

## 5. Honest Threat Model, Security & Access Control Invariants

- **Same-UID Privacy Boundary:** `0700` directories and `0600` files/sockets protect captured bench frames from other local OS users on the same host. Any process running as the same UID can read `0600` frames; v1 explicitly declares same-UID operation without claiming intra-UID isolation.
- **Zero-Shell & Env Scrubbing:** Direct `exec.CommandContext` with an explicit 5-variable allowlist (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`) prevents command injection through camera names/paths and prevents ambient secrets, auth tokens, `DYLD_*` loader overrides, or external runtime variables from leaking into `--on-frame` hooks.
- **No TOCTOU via FFmpeg:** Piping JPEG output over stdout (`pipe:1`) ensures FFmpeg never opens or creates paths inside `--out-dir`; Go writes solely through verified `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` directory FDs.
- **PID-Reuse-Free Child Termination:** Using `Setpgid: true` and signaling `-pgid` (`SIGTERM` -> grace -> `SIGKILL`) while the child leader remains unreaped via `kqueue(EVFILT_PROC, NOTE_EXIT)` guarantees child process groups are terminated before the kernel can recycle the leader PID.
- **Abnormal Supervisor Death Honesty:** If the supervisor itself receives `SIGKILL` (or crashes) while a child group is running, `series.lock` is released by the kernel without a terminal `series.json` write. `series stop` refuses to signal stale PIDs or fabricate a `"stopped"` state and instead reports `uncertain_cleanup` candidly.
- **No Unattended Live Cutover:** Staging an ad-hoc codesigned binary (`works.relux.mac-camera-capture`) under a `.staged-*` path preserves live host binaries until an Attended Owner Decision promotes it.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-008` (`internal/cameracapture/*_test.go`, `cmd/mac-camera-capture/*_test.go`).
- **Runner Tool:** `TOOL-009` (`go vet ./internal/cameracapture ./cmd/mac-camera-capture && go test -race -count=1 -v ./internal/cameracapture ./cmd/mac-camera-capture` offloaded via tracked-only `git archive` to Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Device Enumeration & Privacy | `TestParseAVFoundationDevicesVideoCamerasOnly`, `TestSelectCameraByIndexAndUniqueName`, `TestDevicesJSONCommand` | `TestRefuseScreenCaptureDevice`, `TestRefuseAudioOnlyDevice`, `TestRefuseAmbiguousAndMissingDevice`, `TestRefuseCameraPermissionDeniedTCC` | `-race`, `go vet` |
| Owned FDs & Atomic Publication | `TestCanonicalTempParentAndOwnedFDs`, `TestAtomicFramePairAndLatestLast`, `TestSnapSerializesWithSeriesLock`, `TestImmutableCrossSeriesFilenames` | `TestRefuseOutDirSymlinkAndUserSymlinkAncestor`, `TestRefuseDangerousRootAndLoosePermissions`, `TestRefuseControlSocketPathTooLong` | `-race`, `go vet` |
| Capture Readiness & Diff Policy | `TestSeriesStartVerifiesFirstDetachedCapture`, `TestExposureStabilityPassesSettledPair`, `TestStaticDiffOffByDefault`, `TestStaticDiffGlobalAndTileForcedConfirmAndMaxSkip` | `TestRefuseAllBlackOrUnstableExposure`, `TestRefuseFormatMismatch`, `TestRefuseInvalidMinDiffAndMaxSkipBounds` | `-race`, `go vet` |
| Retention & Stale Readers | `TestRetentionPrunesOldestPreservingMinRetainAndLatest`, `TestRetentionMinRetainPrecedenceWarns`, `TestReaderDetectsStalePrunedFrame` | `TestRefuseMaxFramesLessThanMinRetain`, `TestStrictMaxBytesRefusesOverflow` | `-race`, `go vet` |
| Cadence, Process-Group Reaping & Control | `TestMonotonicTicksSkipMissedAndCapByDuration`, `TestProcessGroupKillBeforeReapTerminatesGrandchild`, `TestSeriesStopGracefulTerminalBeforeLockRelease`, `TestSeriesStopIdempotentOnTerminal` | `TestSeriesLockNotInheritedByChildren`, `TestSeriesStopRefusesSuccessorMismatch`, `TestSeriesStopReportsUncertainCleanupOnAbruptDeath`, `TestRefuseUnboundedOrInvalidDurationAndInterval` | `-race`, `go vet` |
| Hook Isolation & Coalescing | `TestHookSanitizedEnvAllowlistAndJSONPayload`, `TestHookCoalesceMaxOneInFlightOnePending`, `TestHookTimeoutKillsProcessGroupAndBoundsDrain` | `TestHookRefusesRelativeOrMissingExecutable`, `TestHookNoShellMetacharInterpretation`, `TestZeroExternalRuntimeImports` | `-race`, `go vet` |
