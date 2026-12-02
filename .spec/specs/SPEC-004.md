<!-- axiloom-spec-sync: key=SPEC-004 type=spec state=accepted rev_no=3 rev_id=rev_l5iy4lqv46ngvwidxgeddkalrm -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_l5iy4lqv46ngvwidxgeddkalrm`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-004](./CONF-004.md)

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
