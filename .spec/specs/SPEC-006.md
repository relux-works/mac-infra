<!-- axiloom-spec-sync: key=SPEC-006 type=spec state=accepted rev_no=3 rev_id=rev_pixlcbqxt3mzfxgpee4kaea2ey -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_pixlcbqxt3mzfxgpee4kaea2ey`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-006](./CONF-006.md)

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
