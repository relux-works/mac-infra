---
name: mac-infra
description: >
  macOS workstation infrastructure tooling for diagnosing and fixing local Mac
  audio crackling, CoreAudio daemon glitches, Simulator audio issues, Apple
  Music distortion, USB DAC output problems, Bluetooth output problems, macOS
  video/display smoothness loss, WindowServer/GPU stutter, Docker/VM slideshow
  symptoms, broad CPU, memory, thermal, and process load, authenticated Safari
  and Google Chrome browser-session inspection/harvesting, privacy-safe document
  intake, PII redaction, fseventsd memory/CPU bloat from slow FSEvents
  consumers or high file-event volume, non-extractable P-256 key pairs in the
  login keychain via mac-keyvault, and related maintenance tasks.
triggers:
  - mac load
  - load profile
  - fseventsd
  - fsevents
  - FSEvents bloat
  - fseventsd memory
  - fseventsd CPU
  - mac slow
  - mac sluggish
  - мак тормозит
  - мак подтормаживает
  - CPU profile
  - memory profile
  - disk profile
  - disk usage
  - disk space
  - storage profile
  - cleanup plan
  - keyvault
  - key vault
  - keychain key
  - secure enclave
  - P-256 key
  - signing key
  - mac cleanup
  - cleanup mac
  - high CPU
  - high memory
  - hot mac
  - overheating mac
  - process load
  - top processes
  - activity monitor
  - Mac is hot
  - mac video
  - macOS video
  - video stutter
  - display stutter
  - WindowServer
  - GPU stutter
  - slideshow
  - Docker slideshow
  - video smoothness
  - плавность видео
  - видео лагает
  - слайдшоу на маке
  - дискретность видео
  - дергается видео
  - WindowServer жрет
  - mac audio
  - macOS audio
  - audio crackle
  - crackling audio
  - distorted audio
  - CoreAudio
  - coreaudiod
  - usbaudiod
  - Apple Music crackle
  - TA-22
  - USB DAC
  - AirPods crackle
  - Simulator audio
  - reset audio
  - clean audio
  - звук трещит
  - трещит звук
  - звук хрипит
  - хрипит звук
  - дребезг
  - дребезжит
  - перезапусти звук
  - почисть звук
  - сбрось аудио
  - аудио на маке
  - кор аудио
  - кореаудио
  - audio sweep
  - frequency sweep
  - hearing test
  - local audio test
  - sine sweep
  - 44 kHz audio
  - sleep prevention
  - prevent Mac sleep
  - disable system sleep
  - pmset disablesleep
  - prevent display sleep
  - disable display sleep
  - caffeinate background activity
  - caffeinate can run in the background
  - prevent screen lock
  - prevent idle lock
  - prevent screen saver
  - частотный тест
  - аудиотест
  - тест слуха
  - свип частоты
  - синус свип
  - 44 кГц
  - запретить сон мака
  - не давать маку спать
  - отключить сон macOS
  - не гасить экран
  - не выключать монитор
  - caffeinate работает в фоне
  - не блокировать экран
  - запретить локскрин
  - что жрет проц
  - жрет процессор
  - жрет память
  - греется мак
  - мак греется
  - профайли нагрузку
  - нагрузка на маке
  - мониторинг компа
  - что жрет диск
  - жрет диск
  - место на диске
  - профайли диск
  - почистить мак
  - чистка мака
  - клинап мака
  - safari automation
  - Safari Apple Events
  - Chrome automation
  - Slack browser read
  - Slack sealed read
  - browser heartbeat
  - Chrome heartbeat
  - Safari heartbeat
  - browser automation
  - browser harvest
  - authenticated browser
  - authenticated Safari
  - Safari cookies
  - reuse browser cookies
  - read browser page
  - harvest browser page
  - document sanitizer
  - sanitize document
  - redact PII
  - PII redaction
  - privacy-safe document
  - clean personal data
  - обезличить документ
  - почистить персональные данные
  - убрать персданные
  - персуха в документе
  - анонимизировать документ
  - сафари
  - браузер
  - автоматизация сафари
  - автоматизация хрома
  - кукисы
  - вычитать браузер
  - потрошить браузер
  - харвестить браузер
---

# mac-infra

Use this skill for macOS local maintenance workflows backed by the `mac-infra`
Go tools.

## Network-Denied JVM Tests

Use `mac-netnone prep`, then `run`, for JVM/Gradle tests in a dedicated
network-denied Colima profile. Read the [workflow reference](references/netnone.md)
for toolchain pinning, offline caches, qualification, load limits and state paths.

## Project-Scoped Java Truststores

Use `mac-java-truststore` when one Java/Gradle project needs a public CA root
from `/Library/Keychains/System.keychain`. Supply the root's SHA-256 certificate
fingerprint; the tool accepts exactly one matching self-signed CA root that is
currently valid. It reads public certificate data only and does not change
keychain trust settings.

Choose a new output directory under the project with an existing, non-symlink
parent. The directory and truststore are private (`0700` and `0600`). For
example, from a repository where `.temp/` is ignored:

```bash
mkdir -p .temp
mac-java-truststore build --project "$PWD" --java-home "$JAVA_HOME" --fingerprint "$ROOT_SHA256" --out .temp/java-trust
mac-java-truststore verify --project "$PWD" --java-home "$JAVA_HOME" --fingerprint "$ROOT_SHA256" --out .temp/java-trust
mac-java-truststore gradle --project "$PWD" --java-home "$JAVA_HOME" --fingerprint "$ROOT_SHA256" --out .temp/java-trust -- assemble
```

`build` copies the selected JDK's `lib/security/cacerts`, adds the pinned
certificate to that copy, and writes `manifest.json`. `verify` rechecks the
pinned public root and current JDK/store hashes without rebuilding. `gradle` verifies
first and runs only the project's `./gradlew`. It sets `JAVA_HOME`,
`JAVA_TOOL_OPTIONS` and `GRADLE_USER_HOME` for that process tree, and passes the
selected user home and JDK explicitly; this covers the Gradle client, its daemon,
and toolchain JVMs while keeping the daemon registry
and caches under the chosen output directory. It refuses conflicting project or
isolated-home Gradle properties, and arguments that change the project or Gradle
user home, replace the pinned truststore, or select a different daemon JDK. No shell profile, global Gradle
configuration, JDK file or keychain setting is changed. Use `verify` before a
later build; a changed pin, JDK cacerts or store is refused until rebuilt into a
new output directory. The Gradle route searches upward from the selected
directory for Gradle's regular settings file and refuses when that build root
contains `gradle/gradle-daemon-jvm.properties`, since its daemon criteria can
override the selected JDK. Custom settings-file arguments are refused so they
cannot redirect that root check.

## Exec-Gate Stall Watch

When Apple binaries answer but every non-Apple exec hangs, check
`/bin/launchctl print system/com.apple.security.syspolicy` and new
`/Library/Logs/DiagnosticReports/syspolicyd-*.ips` first, using `/usr/bin/grep`.
`host-watch` (`sysadmin/README.md`) watches for this and writes the exec-degraded
flag; heavy test lanes must not start while it exists. Never weaken Gatekeeper,
kill foreign processes or restart syspolicyd yourself; the recovery command is
the owner's.

## Security Evidence Workflow

For read-only host security checks, private persistence baselines, and drift,
read [security.md](references/security.md). Start with `mac-security scan --json`.
Unknown/partial coverage never establishes a clean host. Never run sudo or
change host policy as part of an audit.

## Tool-Owned Secret ACLs

Read [tool-secret.md](references/tool-secret.md) for `mac-tool-secret inventory`,
`bind --dry-run`, attended `bind --owner-sitting`, strict `verify`, and the
separately signed three-outcome probe. All plaintext-release ACL authorizations
(decrypt, clear/wrapped export and any) are covered. Inventory also reports
item modification/deletion and ACL
writers; verify fails on any `foreign_writer`. Inventory, verify and the probe
are implemented and tested; bind's gated real mutation is not yet exercised.
Owners need a leaf/root (or equivalent anchor) certificate hash pin. Team OU
alone is `team_ou_forgeable`: every developer key of that team signs silently
on this host, including with the owner's chosen identifier. Bind refuses it,
inventory flags it, and verify fails. Default inventory covers known
services; full `--all --owner-sitting --out FILE` output stays in a local 0600
file. `verify-audit` checks the append-only hash chain and checkpoint. The
metadata tool never reads or outputs secret values. UI is off except one
bounded bind authorization requiring the flag, both TTYs, and no TMUX/STY.
Passwords go only into system dialogs. Never use it to migrate a real item
before its owner reader and consumers are deployed and independently accepted.
The trust-time requirement SPI was verified on macOS 26.5.1 (25F80); unknown
requirements are refused without falling back to a binary's current signature.

## Firewall Management

Use `mac-firewall` (never `socketfilterfw` with sudo) to manage the macOS
application firewall: `status`, `init-config`, `plan`, `apply --apply`. It
goes through the installed `mac-infra-core` helper, so no change needs sudo.
Plan first and read the `LOOSENS` lines; allowing an app needs an
Apple-anchored signature, and the firewall can never be turned off through it.
`services.disable` accepts only allowlisted names (v1: `apache`). Read
[firewall.md](references/firewall.md) for the config
schema, rollback semantics and limits. A `rollback_failed` outcome is an
incident: report it with the printed drift.

For passive observation, use `mac-firewall watch run|digest|status|classify`
with an explicit watch config. See [Watch (shadow mode)](references/firewall.md#watch-shadow-mode):
proposed labels only, child-authenticated UNIX-socket embeddings, sanitized private events, fail-to-decide.
It never changes firewall state or uses the privileged helper.

## Privileged Daemon Installation Trust

Run `mac-infra-core install-digest`, review the printed sha256, then
`mac-infra-core install --expect-sha256 <sha256>` as the intended normal user.
Install prints the digest again before its one sudo prompt and refuses before
sudo if the bytes changed. It copies a pre-elevation byte snapshot into
`/Library/PrivilegedHelperTools/works.relux.mac-infra/mac-infra-core`
(`root:wheel`, `0755`) and installs a `root:wheel`, `0644` LaunchDaemon plist.
The root daemon must never execute a binary in a user checkout or user bin
directory. All installed ancestors must be root-owned and deny group/world
writes and ACL modification grants; harmless deny/read-only ACLs are allowed.
Unsafe existing paths stop installation rather than changing shared permissions.

The protected socket directory is the same helper directory; `core.sock` stays
`0600`, owned by the intended user. Kernel peer credentials admit that user or
root, and clients require a root daemon peer. Source-built clients using this
path need an explicit reviewed reinstall to migrate the older `/var/run`
socket. `scripts/setup.sh` updates user tools and the skill without restarting
or migrating an existing privileged daemon.

Startup rejects symlinks, writable/replaced executable or configuration files,
unsafe ancestors, changed executable digest, and any drift from the complete
pinned plist. Native ACL verification requires macOS with cgo and otherwise
fails closed. Root-private staging and same-filesystem renames avoid reopening
user-controlled source paths with privilege. Installation retains original
files until verification/activation succeeds and attempts file rollback on
failure; failed rollback reports a protected recovery directory. This does not
make the two-file/launchd update crash-atomic or restore a stopped service.

Userspace self-checks cannot authenticate the initial build or attest already
mapped root code, and cannot defend against a root adversary. Do not claim a
source-only fix or fixture tests remediated an already running daemon. Privileged
reinstallation and host verification remain separate, explicitly authorized work.

## Sleep Prevention Workflow

Start with the read-only system-wide status:

```bash
mac-infra-core sleep-prevention status
```

The command reads `SleepDisabled` from `/usr/bin/pmset -g` and reports one
`enabled`, `disabled`, or `unavailable` state with `applies_to: AC,battery`.
`disablesleep` is global; do not infer separate values from AC/battery `sleep`
timers in `pmset -g custom`.

Enable or disable only when the user explicitly requests the mutation:

```bash
mac-infra-core sleep-prevention enable
mac-infra-core sleep-prevention disable
```

- Mutations go through the root daemon and expose only the fixed actions backed
  by `/usr/bin/pmset -a disablesleep 1` and
  `/usr/bin/pmset -a disablesleep 0`.
- The setting persists after the command exits until explicitly changed. It is
  not a process-scoped `caffeinate` assertion.
- The policy covers AC and battery but does not change `sleep` timers, standby,
  `hibernatemode`, or `displaysleep`. The display may still turn off.
- `scripts/setup.sh` updates the user binary and installed skill but does not
  restart an existing privileged daemon. Run `mac-infra-core install` after the
  first setup and after core binary updates before using `enable` or `disable`.

## Separate Display And Idle-Lock Prevention Workflow

Do not collapse system sleep, display sleep, and idle Lock Screen behavior into
one mutation. Inspect and control the independent policies separately:

```bash
mac-infra-core sleep-prevention status
mac-infra-core display-sleep-prevention status
mac-infra-core idle-lock-prevention status
```

When the user explicitly requests that the monitor stay on, use:

```bash
mac-infra-core display-sleep-prevention enable
```

This installs a current-user LaunchAgent that keeps one fixed
`/usr/bin/caffeinate -d` assertion alive. It applies on AC and battery while the
user is logged in, does not rewrite `pmset` timers, and does not need the root
daemon. Disable boots out the assertion and removes the LaunchAgent plist:

```bash
mac-infra-core display-sleep-prevention disable
```

macOS may show an App Background Activity notification saying that
`“caffeinate” can run in the background`. Recognize it as this managed
`works.relux.mac-infra-display-sleep-prevention` LaunchAgent, not an unknown
third-party process. Keep the `caffeinate` name; do not rename or disable it
solely because of the notification. Turning it off in Login Items & Extensions
defeats persistent display-sleep prevention. If ownership is uncertain, verify
the LaunchAgent label, `/usr/bin/caffeinate -d` arguments, and
`PreventUserIdleDisplaySleep` assertion before changing anything.

When the user explicitly requests prevention of automatic idle Lock Screen,
use the current-user command:

```bash
mac-infra-core idle-lock-prevention enable
mac-infra-core idle-lock-prevention disable
```

The command prevents the automatic screen-saver lock trigger by capturing and
restoring the current host's `com.apple.screensaver idleTime` value. Enable both
display sleep and idle-lock prevention to prevent the two idle triggers that
lead to Lock Screen. Status reports that display sleep remains a separate policy.

Never use `sysadminctl -screenLock off` for this workflow. Manual Lock Screen
and the existing password-after-lock policy must remain intact. Idle-lock
disable refuses to invent an `idleTime` restore value when no saved snapshot
exists.

## Audio Frequency Sweep Workflow

For local frequency/hearing/output-chain tests, read
[audio-frequency-sweep.md](references/audio-frequency-sweep.md) before running
the sweep tools. Start with:

```bash
mac-audio-sweep device
mac-audio-sweep tui
```

## Authenticated Browser Session Workflows

Read [Safari](references/safari-session.md) or [Chrome](references/chrome-session.md) before page-context work; those references own the exact `run-js`, output, focus, trusted-input, native upload, download, Slack, permission, and secret-boundary contracts.
Safari is exact-window/current-tab and always requires `--origin`; Chrome is exact-window/exact-tab. Keep either browser in the background unless the user explicitly requests visible handoff. Never export cookies, storage, authorization headers, credentials, or tokens. Start with `mac-safari-session check-js` or `mac-chrome-session list`; the user must manually enable JavaScript from Apple Events.

For a user-authorized Chrome attachment, use `mac-chrome-session upload` with
exact window/tab IDs, mandatory origin, `--human-authorized`, and one bounded
versioned request on private stdin. It admits one visible file input and one to
eight explicit regular files under declared extension/size bounds, requires a
native chooser zero-to-one transition, retains that exact Accessibility sheet
identity through selection and closure, refuses any unreadable or malformed
sheet snapshot instead of retrying it as absence, and checks a bounded declared DOM `accept`
contract plus effective ancestor visibility/hit targeting during preparation,
immediately before native work, and again before success attestation, rejects
non-default ancestor filter or mask effects, and verifies a trusted change plus
exact filename/size/count metadata. Do not
put source paths in argv, use an active-tab fallback, or claim success from the
chooser action alone.

Use `mac-chrome-session heartbeat` or `mac-safari-session heartbeat` for named keepalives in the shared private namespace and stable installed launcher. Every start requires exactly one finite `--ttl` or RFC3339 `--deadline`; `status`/`list` expose deadline and expiry. Migrate legacy deadline-free/content-addressed state with `heartbeat restart --name NAME --ttl DURATION` without focusing either browser.

## Agent-Facing Browser Site Facade

For structured repeated-item reads, cache-scoped search, or guarded site
mutations, read [browser-site-facade.md](references/browser-site-facade.md).
Use `mac-browser-site q|grep|m` with a private task-scoped adapter and retain the
underlying exact-target/origin guard.

## Privacy-Safe Document Intake Workflow

Use this before reading or persisting extracted content when a local or
browser-downloaded document may contain personal data or secrets:

```bash
mac-document-sanitize --json PATH
```

Read only the returned `sanitized_path`. The command keeps raw extracted text in
memory, never changes the source, writes `0600` artifacts, names default outputs
from the source SHA-256 rather than its filename, and reports categories/counts
without storing matched values.

Supported inputs: TXT, Markdown, JSON, XML, YAML, CSV, TSV, HTML, RTF, DOC,
DOCX, PDF, and XLSX. PDF extraction needs `pdftotext` from Homebrew `poppler`.
Export legacy XLS or ODS files as XLSX, CSV, or TSV first.

If automatic heuristics miss a known value, put exact values one-per-line in a
task-scoped `0600` file and rerun:

```bash
mac-document-sanitize --redact-from .temp/mac-document-sanitize/extra.txt PATH
```

Do not claim guaranteed anonymization. Review sanitized output before external
disclosure. Delete only raw files the agent itself created under `.temp/`; never
delete or modify the user's source document.

## Load Profiling Workflow

- For broad CPU, memory, thermal, pressure, and process evidence, start here:

```bash
mac-load-profile capture
```

- For quick terminal triage without writing a full bundle:

```bash
mac-load-profile snapshot --top 20
```

- To inspect one suspicious process or family:

```bash
mac-load-profile inspect sing-box
mac-load-profile inspect 12345
```

- To gather a CPU sample, use it only when profiling needs stack evidence:

```bash
mac-load-profile inspect sing-box --sample 5
```

- Use specific profilers only after the broad profile points there. For tunnel
  issues:

```bash
mac-load-profile tunnel
```

- For Cisco AnyConnect disconnected-state socket filter leaks:

```bash
mac-load-profile anyconnect
mac-load-profile anyconnect --logs
```

- For fseventsd memory or CPU bloat, see the FSEvents Bloat Workflow below:

```bash
mac-load-profile fsevents
```

- `mac-load-profile` is read-only. It must not stop, restart, kill, or mutate
  processes.

## Claude Policy Metadata Journal

For an owner-authorized metadata-only policy-file journal, use
`mac-policy-journal`; see `docs/claude-policy-journal.md` in the mac-infra
source repository for installation, coverage and limits. `enable` starts its
own user LaunchAgent, `status` projects only loaded/PID, and `disable` stops
that observer while retaining records. It observes only remote-settings.json
and policy-limits.json: home path, size, mtime and inode, without contents,
hash or diff. Automatic discovery covers ~/.claude and Curator environments;
other canonical homes require explicit --home; a declared home that is absent
is recorded as home_absent. The journal must be a lowercase .jsonl or .log file
outside every monitored home. Notifications can coalesce;
coverage gaps and baselines do not prove policy semantics or in-memory state.
Never change live policy files to manufacture a journal witness. Use synthetic
homes for write/replacement/deletion tests. No auth/session/config reads,
immutable-flag changes or native session restart follow from journal scope.

## FSEvents Bloat Workflow

Use this when the Mac is sluggish and `fseventsd` shows up with a large RSS
(gigabytes) or sustained CPU in `mac-load-profile snapshot`. fseventsd buffers
events for slow consumers and never releases that memory on its own; it also
burns CPU in proportion to file-event volume. Both were observed together in a
real incident: Colima's `mountInotify` forwarder watched the whole `$HOME` for
a week while git-heavy `go test` loops produced ~130k file operations per
second, and fseventsd grew to 40 GB RSS at 100% CPU.

- Start with the read-only diagnostic. It needs no sudo:

```bash
mac-load-profile fsevents
mac-load-profile fsevents --json
```

It reports fseventsd pid/RSS/CPU against thresholds (warn 256 MB, critical
512 MB, CPU 50%; a healthy fseventsd sits at 10-20 MB), known FSEvents consumers and event generators from a pattern
allowlist (Colima `--inotify` daemon, Spotlight, Time Machine, iCloud Drive,
git fsmonitor, watchman, third-party sync agents, running `go test`), every
`~/.colima/*/colima.yaml` with `mountInotify` and `mounts`, and the size of
`go-build*` leftovers under the temp dir. fseventsd clients cannot be
enumerated without root, so the consumer list is a heuristic, not a client
table.

- Fix the input first. For Colima, set `mountInotify: false` unless a container
  really needs host file events; if it does, list only those directories under
  `mounts:` (an empty `mounts: []` means the whole `$HOME`), then
  `colima restart`. Remove `go-build*` leftovers from finished or killed test
  runs yourself; mac-infra never deletes them.

- Restart fseventsd through the root daemon only when RSS is at or above the
  threshold. The CLI refuses below it; `--force` overrides:

```bash
mac-infra-core fseventsd-restart
mac-infra-core fseventsd-restart --force
```

Announce the restart before running it, after the consumer fix is confirmed.
The root daemon revalidates the canonical Apple executable, root owner,
launchd parent and unchanged PID immediately before sending one
`/bin/kill -TERM PID`. It waits up to 5 seconds for a new PID with lower RSS;
missing respawn, unchanged PID, absent memory relief or inspection/signal errors
fail without another signal. `--force` bypasses only RSS admission, never
identity or a missing daemon. The userspace recheck does not provide an atomic
PID handle. Capture before/after PID, RSS, CPU, load and disk intervals.
SIP refused the old Apple-service `launchctl kickstart` method on the M1 Max;
do not retry that method or weaken SIP. Update the installed daemon from the
reviewed source: run `mac-infra-core install` after `scripts/setup.sh`.

- Keep a watchdog so the next bloat is caught at 512 MB, not 40 GB:

```bash
mac-infra-core fseventsd-watchdog enable
mac-infra-core fseventsd-watchdog enable --threshold-gb 3 --interval 5m
mac-infra-core fseventsd-watchdog enable --auto-restart
mac-infra-core fseventsd-watchdog status
mac-infra-core fseventsd-watchdog disable
```

It installs the current-user LaunchAgent
`works.relux.mac-infra-fseventsd-watchdog`, which runs `mac-infra-core
_fseventsd-check` every 10 minutes by default. Over the threshold it posts a
macOS notification (re-notifies at most once per six intervals while still
over). `--auto-restart` is opt-in and calls the same guarded daemon action;
without it the watchdog only notifies. Settings live in
`~/Library/Application Support/mac-infra/fseventsd-watchdog.json`, not in
the plist. `disable` boots the agent out and removes the plist but keeps the
state file for `status`.

- Never renice, `taskpolicy -b`, suspend, or otherwise throttle fseventsd.
  It drains a kernel ring buffer; a starved daemon drops events and every
  FSEvents client (Spotlight, Time Machine, Finder, iCloud) responds with a
  full volume rescan, which costs far more than the CPU you tried to save.
  Reduce the event volume or the consumer count instead.

## Video Smoothness Workflow

- For subtle slideshow-like video/UI animation stutter, especially when Docker
  or VM work is active, start with read-only video/display triage:

```bash
mac-video-profile snapshot --top 20
```

- For a durable bundle with display/GPU topology, WindowServer/process evidence,
  thermal and memory pressure, power assertions, display registry state, and
  optional recent WindowServer/display/GPU/Metal/frame logs:

```bash
mac-video-profile capture --logs
```

- Capture artifacts are written under `.temp/mac-video-profile/capture-*`.
- `mac-video-profile` is read-only. It must not reset WindowServer, kill apps,
  change refresh rate, change display settings, run privileged `powermetrics`,
  or mutate Docker/VM state.
- Use `mac-load-profile capture` after this only when the evidence points to a
  broader CPU, memory, thermal, disk, network, or process-load issue.

## Disk Space Profiling Workflow

- Use this when the user needs to understand where disk space went:

```bash
mac-disk-profile scan "$HOME" --depth 3 --json .temp/mac-disk-profile/home.json
mac-disk-profile top "$HOME" --limit 30
mac-disk-profile explain "$HOME/Library/Developer"
```

- `mac-disk-profile` is read-only. It must not delete, move, or mutate files.
- Prefer `scan` when a persisted JSON artifact is useful for later analysis.
- Use `explain` for one suspicious path after `scan` or `top` identifies it.

## Key Vault Workflow

- Use `mac-keyvault` when an agent needs a persistent, non-extractable P-256 key pair on this Mac. Every item is a schema-2 record addressed as `<service>/<purpose>` plus `--kind` (default `key`) and `--version N` (default newest); the label `works.relux.mac-keyvault.<kind>.<service>.<purpose>.v<N>` is derived by the vault and never typed:

```bash
mac-keyvault --json init --service kvctl --purpose pki-root --title "test PKI root" --usages sign,verify --meta owner=alexis
mac-keyvault --json list --service kvctl          # records + label, fingerprint, exposure, operations, findings
mac-keyvault --json describe kvctl/pki-root       # newest generation; --version 1 selects one
mac-keyvault pub kvctl/pki-root --out .temp/pki-root.pem   # --format spki-der|spki-pem|jwk
mac-keyvault --json sign kvctl/pki-root --digest "$(shasum -a 256 payload.bin | cut -c1-64)"   # strict DER low-S in result.signature (hex); --raw for r||s; --out FILE writes bytes
mac-keyvault --json sign kvctl/pki-root --data-file payload.bin        # tool hashes with SHA-256; result.hash/digest/digest_source say so
mac-keyvault --json verify kvctl/pki-root --data-file payload.bin --sig @payload.sig   # exit 0 verified; 1 signature_invalid; 3 high_s_refused / invalid_signature
mac-keyvault --json verify --spki pki-root.pem --digest HEX --sig HEX   # any P-256 SPKI DER/PEM, no vault access
mac-keyvault --json meta set kvctl/pki-root ticket MI-7
mac-keyvault --json rotate kvctl/pki-root         # ...v2, record copied, old key kept
mac-keyvault --json delete kvctl/pki-root --confirm --version 1
```

- Read `error.code` and `error.hint` in `--json` mode; every outcome, usage errors included, is a `{ok, command, result|error{code, message, hint, os_status}}` envelope on stdout with an empty stderr. Exit 2 is `usage`, exit 3 is a policy refusal, exit 1 is an operational failure (`not_found`, `missing_entitlement`, `security`).
- Invalid `service`/`purpose`/`kind`/`algorithm`/`usages`/`format`/`extraction`, `--generate` on a key, reserved names inside `meta`, a duplicate `(kind, service, purpose)` and any input that is not a `<service>/<purpose>` address (raw labels included) are refused with exit 3 before Security.framework is called. Do not retry these; fix the input.
- `sign` takes a SHA-256 digest (`--digest` 64 hex or `@FILE` of 32 raw bytes, never hex-decoded) or hashes `--data-file`/`--stdin` itself and reports that; it refuses before any keychain call with `invalid_digest` (wrong length, exit 3), `usage_refused` (record without usage `sign`, exit 3), `expired` (`validity.not_after` passed, exit 3), `metadata_unknown` (rev1 tag or forged record) and `unsupported_primitive` (no registry row, exit 1). Output is strict DER with low-S, or `--raw` 64-byte `r||s`; `normalized: true` means the keychain returned a high-S value that was folded. `verify` returns exit 0 (`verified: true`), exit 1 `signature_invalid` (well-formed but not matching: `verified: false`), exit 3 `invalid_signature` (not strict DER / not 64 raw bytes) or `high_s_refused` (pass `--allow-high-s` only when the signer is known not to normalise, e.g. openssl); both are decided on the signature bytes before the vault or the `--spki` file is touched. An agent verifies foreign signatures with `--spki FILE` (no vault access) and never passes `--allow-high-s` by default.
- `operations` in `describe`/`list --json` is derived from the primitive registry and the record's `usages`/`validity`/`extraction`; `via: sign`/`via: verify` name the commands that perform `ecdsa-sha256-sign`/`ecdsa-sha256-verify`, `via: reserved` means no command performs it yet, `via: mac-keyvault-kek unwrap` names the separate KEK broker below, and `findings: ["unsupported_primitive"]` means the tool does not know the primitive. Select an operation by its `name`/`input`/`output`, never by guessing from `algorithm`.
- `rotate` refuses a record whose store or schema is unknown (`metadata_unknown`, first-revision tags included) rather than assuming the keychain; delete such items with `--confirm --version N` and recreate them.
- Every record field is checked against a per-kind invariant table on `init`, `rotate` and `meta set|unset` (a forged stored field — non-null `issuer` or `validity.not_before` on a key, null `created`, bad `origin.source`, … — is `metadata_unknown`, nothing created or rewritten); `describe`/`list --json` show the same violation as `findings: ["record_invalid:<code>"]`. Treat that finding as "delete and recreate", never as a record to reproduce.
- A persisted record carrying a JSON member the schema does not define (top-level or inside `format`/`origin`/`issuer`/`validity`) is an unreadable record (`findings: ["record_unreadable"]`); `rotate` and `meta set|unset` refuse it with `metadata_unknown` and write nothing. Only `meta` is an open map; a field that must drive behaviour is added to the schema, never smuggled in and silently dropped.
- `--enclave` creates the pair in the Secure Enclave through the Swift helper `bin/mac-keyvault-enclave` (CryptoKit, no keychain entitlement): the tool keeps the device-bound key blob in `~/Library/Application Support/mac-infra/keyvault/enclave/<label>.json` (0600, directory 0700) and the private half never leaves the Enclave. `--enclave --user-presence` makes every signature ask for Touch ID or the login password (`.userPresence`, owner decision 2026-10-19; the key survives fingerprint changes). The prompt names what is signed: the sha256 prefix, or for a vpn-core authorization statement its action and package digest prefix, so the owner can match it against what the agent announced. The agent starts owner-key operations itself (owner decision 2026-10-19) and posts the expected prompt text first; the owner only answers the system prompt. An agent never answers or works around that prompt: `security` with `errSecInteractionNotAllowed` (no finger, headless) or `errSecUserCanceled` is the owner declining; report it, never retry in a loop. A presence key is for owner-only signatures, not for unattended agents. `--user-presence` on the keychain store still fails with `missing_entitlement` (`-34018`); there is never a fallback between stores. Without the helper an enclave key is listed but refused as `unsupported_primitive`.
- `--extraction` defaults to `none`. An agent never passes `--extraction agent` for a key on its own; that value is typed only on an explicit human instruction so the transcript shows the choice. `export-private` and `--human-authorized` are not implemented in this revision; agents never pass `--human-authorized` by contract.
- Tests and probes must use `--service test` (labels `works.relux.mac-keyvault.<kind>.test.*`) and delete them afterwards.

### SSH agent bridge

- Use `mac-keyvault ssh-agent --socket /absolute/private/agent.sock --key new-service/auth@1 --key new-service/signing@1` for SSH authentication and Git SSH commit signing. Each `--key` requires an explicit positive generation; only selected P-256 identities and signing are exposed. The agent never exports private keys or accepts mutation/lock/extension requests. Every sign reuses the vault policy gates.
- `mac-keyvault pub new-service/auth --version 1 --format ssh` emits a public OpenSSH key for IdentityFile, Git user.signingkey, GitHub and allowed_signers. This is public conversion, not a new persisted record format.
- Read [the new-key onboarding and LaunchAgent guide](references/keyvault-ssh-new-keys.md). Only NEW keys go into keyvault; existing SSH keys, GitHub/GitLab registrations, host selection, signing settings and verification trust stay unchanged. No migration, import, replacement or retirement is planned. Use an isolated config for a new host/service and repository-local signing for a newly created repository. Do not modify live SSH/Git/GitHub/launchd configuration merely because the bridge is available. Keep new auth and signing keys separate. External work keys remain out of scope.
- The socket must be in a real owned `0700` directory; it is `0600`, existing paths are refused, and kernel peer credentials must match the owner UID (lookup failure or mismatch closes the client). Forwarding grants signing authority without export and has no destination-binding implementation. Optional `--confirm-exec` runs one fixed absolute executable with literal arguments, a bounded deadline and fail-closed exit semantics; no hook means normal agent signing authority for socket clients. The reviewed hook is `--confirm-exec ~/.local/bin/mac-keyvault --confirm-arg confirm-dialog` (macOS dialog, Deny default, only an explicit Sign/Unlock grants; consent UX, not a hardware boundary). `--unlock-for DURATION` (max 24h) makes an expiring unlock that exits 0 and removes its socket at the deadline; `--confirm-when unlock|both` asks the hook before the socket exists. For autonomous agent keys, `--sign-namespace git` signs only `ssh-keygen -Y sign -n git` requests (authentication and any other data are refused), and `--audit-log PATH` appends one metadata-only JSON line per request, withholding a signature whose record cannot be written; same-UID processes remain able to use the socket. Do not retry denied keychain prompts. Details: `references/keyvault-ssh-new-keys.md`.

### Signer contract for kvctl (`signer serve`, contract 1)

- Use `mac-keyvault signer serve --address <service>/<purpose> [--kind key] [--version N]` when a program (kvctl's `macos-keychain` signer backend, a CI step, another agent tool) needs many signatures from one vault key without shelling out per signature and without ever holding the private half: the server binds one address, writes one hello line, then answers one JSON line per request on stdin until EOF (exit 0). Do not use it for one-off work; `sign`/`verify`/`pub` are the one-shot commands.
- Wire: hello `{"contract":1,"ok":true,"result":{tool, tool_version, address, kind, version, label, fingerprint, ops}}` (`version` is the generation the session is bound to — the newest at hello when `--version` was omitted, never 0 — and it stays bound until EOF: a `rotate` after the hello does not move the session, so the hello `fingerprint` attests every later signature; open a new session for the new generation); requests `{"id":1,"op":"describe"}`, `{"id":2,"op":"pub","format":"spki-der|spki-pem"}`, `{"id":3,"op":"sign","digest":"<64 hex>","format":"ecdsa-der-low-s|ecdsa-raw"}`, `{"id":4,"op":"verify","digest":"<64 hex>","signature":"<hex>","format":"...","allow_high_s":false}`; responses `{"id","ok":true,"result"}` or `{"id","ok":false,"error":{code,message,hint,os_status?}}` in request order. Check `contract` on the hello before sending anything; a consumer that reads `contract != 1` must stop, not guess. A startup failure is one hello line with `ok: false` and the CLI exit code: `usage` 2; `foreign_label`, `invalid_service`, `invalid_purpose`, `invalid_kind` 3; `not_found`, `security`, `missing_entitlement`, `failure` 1. Errors never end the stream. Send only the members the op takes (`describe`: none; `pub`: `format`; `sign`: `format`, `digest`; `verify`: `format`, `digest`, `signature`, `allow_high_s`) — presence is judged before value, so `"allow_high_s": false` on `sign` is `bad_request`, not ignored. The closed code set is the `Stream` rows of `signerclient.ErrorContract` (`signerclient.StreamErrorCodes()`, 21 codes): the startup ones above plus `bad_request`, `missing_id`, `unknown_op`, `invalid_digest`, `invalid_signature`, `high_s_refused`, `signature_invalid` (with `result.verified: false`), `invalid_public_key`, `usage_refused`, `expired`, `metadata_unknown`, `unsupported_primitive`, and `security`/`missing_entitlement`/`failure`/`not_found` mid-stream; each has a byte-exact golden negative driven through production (`TestSignerGoldenCoversStreamErrorCodes`, `TestSignerStreamCodesEmittedByProduction`). Read `error.code`, fix the request, keep the session; any other code is a contract break.
- How kvctl selects this backend: `signer: {backend: macos-keychain, address: <service>/<purpose>, version: N}` maps to `Start(ctx, signerclient.Options{Address, Version})` from `internal/keyvault/signerclient` (vendored verbatim; stdlib only); `Start` itself refuses (`ErrProtocol`, process killed) a hello that is not the binding kvctl asked for — wrong `tool`, `address` or `kind` (`key` when omitted), no pinned generation or another than the requested `version`, missing `label`/`fingerprint`, an `ops` set other than the four — and any envelope that is not one of the contract's shapes — `{ok:true, result}` without an `error` member, `{ok:false, error}` with a code in `StreamErrorCodes()`, and `{ok:false, result, error}` for `verify` only — judged as a whole before `ok` is read, at the hello or mid-stream (so an `error` next to `ok:true`, a missing result, or an undeclared code on either side of `ok` kills the server and the client becomes unusable; a declared refusal is a `*signerclient.Error` and the session continues) — and that judgement is made on the raw line, not on a typed decode: every stdout line is first read as `map[string]json.RawMessage` and the member contract is enforced by presence and JSON type (`ok` present and a boolean; `id` present, non-null, string or number on a response and absent on the hello; `contract` absent on a response; `result`, when present, a non-null object; `error`, when present, a non-null object with exactly `code`, `message`, `hint` as present non-null strings and an optional numeric `os_status`; no other member anywhere), so a missing or `null` `ok`, `error: null` next to a result, `result: null` next to a refusal, or an error object without `message`/`hint` is `ErrProtocol` too, never read as `false`/absent/`""` (`TestClientRefusesEnvelopeMissingOrNullMembers`, 47 raw rows); that raw read is the token-level `signerclient.DecodeObject`, not a map — a repeated member (verbatim or escape-spelt, `co\u006etract`) at any level (envelope, `error`, hello result, op result, and every object nested inside a result — `format`, `origin`, `validity`, `meta`, an `operations[i]` entry — because the whole line takes one recursive strict pass, `signerclient.CheckDocument`, before any typed decode) is `ErrProtocol`, and the server refuses a repeated request member the same way (`bad_request` under `id: null`, at any depth); the same pass guards the persisted record tag and `--meta-json`/`--json-value` input; and every result is judged by one owner (`checkResult`) before `Describe`/`PublicKey`/`Sign`/`Verify` return: bound to the request (hash, digest, format, `allow_high_s`) and to the hello (`label`, `fingerprint`, and the public key behind it — `pub` must fingerprint as the hello, a `sign` signature must verify under that key with `crypto/ecdsa`, a `verify` verdict is re-derived under it and must agree), else `ErrProtocol` and the server is killed; the client fetches the attested key once per session through `pub` before the first `sign`/`verify`. `Describe` returns a typed `signerclient.Description` — the schema-2 `Record` (the vault's own struct and invariant table, shared through `signerclient/record.go`) plus `label`, `fingerprint`, `exposure`, `operations`, `findings` — already decoded closed, invariant-checked and bound to the hello (`kind`, `version`, `service`/`purpose`, `label`, `fingerprint`); a record member of the wrong JSON type, an undefined member, a `schema` other than 2, or findings that disagree with the invariant table is `ErrProtocol`. kvctl reads `Description.Findings` before trusting the key: `record_invalid:<code>` and `unsupported_primitive` mean "do not use, let the human delete and recreate". `Hello().Fingerprint` is compared with the configured key fingerprint before the first signature, and because the generation is bound for the session and every later result is bound to that hello, that one comparison covers every later signature; `CryptoSigner(ctx)` is the `crypto.Signer` kvctl hands to `x509.CreateCertificate`/`CreateCertificateRequest` (SHA-256 digests only; DER low-S out). `file` and `pkcs11` backends are kvctl's own; this contract covers only `macos-keychain`. kvctl does not exist as code yet: this is the defined contract, proven against the Go client in this repository, not against a live kvctl.
- Keychain vs Secure Enclave: `signer serve` works for `store: keychain` (login keychain, `exposure: never`, the private key never leaves Security.framework) and for `store: enclave` (CryptoKit Secure Enclave blob through `mac-keyvault-enclave`; a `user_presence` key asks for Touch ID or the login password on every `sign`, so it suits a human-attended session, not an unattended signer). Never fall back from one to the other silently; the record's `store` says which it is.
- ACL prompts the user will see: none for a key created by the same `mac-keyvault` binary that serves it (the private-key ACL trusts exactly that binary). `scripts/setup.sh` keeps an existing `bin/mac-keyvault`; only `--rebuild-keyvault` replaces it, and it refuses while lsof shows a process using the binary, while any `mac-keyvault` process runs, while a `works.relux.mac-keyvault.*` LaunchAgent is loaded, or when those tools cannot answer. Never rebuild it while an unattended agent depends on it, except in a planned owner sitting. After the binary is rebuilt or updated, the **first private-key use — the first `sign` in a session — triggers the macOS keychain dialog once** ("mac-keyvault wants to use your confidential information stored in ... in your keychain"); the human clicks *Always Allow* to re-trust the new binary, *Allow* answers only that one use. `describe`, `pub`, `list`, `rotate`, `delete` never prompt. An agent must not loop on a `security` error with `errSecAuthFailed`/`errSecUserCanceled`/`errSecInteractionNotAllowed` — that is the prompt being refused or unavailable (headless session); report it and let the human run one `sign` interactively.
- Extraction policy on the contract: the signer has no `export-private` op and no `--human-authorized` flag; a key with `extraction: none` cannot be exported by anyone through any path, and agents never pass `--human-authorized` or `--extraction agent` on their own (the human types those on the CLI so the transcript shows the choice). The contract is `describe`, `pub`, `sign`, `verify` — nothing else, by design.
- Golden wire fixtures live in `internal/keyvault/testdata/signer-v1/*.json`; a contract change is a new `contract` number, new fixtures, and a client that refuses the old one. Never edit a fixture by hand to make a test pass.

### Service KEKs (`mac-keyvault-kek`, contract kek-1)

- Use `mac-keyvault-kek` when a long-running service needs a 32-byte store key (KEK) at start, without the private key leaving the Keychain and without a key file. The service keeps an envelope wrapped to a non-extractable keyvault key (usage `decrypt`). At start it calls `pkg/kekclient.Unwrap`, which runs the broker for one request over a fresh socket. The broker answers only the code the envelope binds (`cdhash H"…"`), and only when that code is signed with hardened runtime and library validation and without get-task-allow.
- It is a separate binary: `mac-keyvault` is not rebuilt for it, and no existing Keychain item changes. `scripts/setup.sh` builds it only when `bin/mac-keyvault-kek` is absent. `--rebuild-kek` is for a planned owner sitting, because a rebuilt broker is refused silently by its keys.
- Provision in a recorded install window:
  1. `mac-keyvault-kek create --address SERVICE/PURPOSE`;
  2. post the printed fingerprint;
  3. the service wraps a fresh KEK to that fingerprint with `kekclient.Wrap` and checks one unwrap round trip.
- After a service reinstall, the still-bound service calls `kekclient.Rebind`.
- Post `mac-keyvault-kek audit-verify` (count and chain head) with every window record.
- The service fails closed on any unwrap or store error and never makes a KEK by itself.
- Read [kek.md](references/kek.md) for the envelope, error codes, rebind rule, service-side requirements and the same-user limits.

## Cleanup Planning Workflow

- Start with read-only planning only:

```bash
mac-cleanup scan --json
mac-cleanup target --json .temp/mac-cleanup/project-plan.json /path/to/project
mac-cleanup xcode --json
mac-cleanup xcode-runtimes --json
```

- If macOS denies access to protected paths or the scan reports permission
  warnings, do not casually grant Full Disk Access to Terminal, iTerm2, Cursor,
  VS Code, or another broad launcher. Every process launched from that app may
  inherit the access. Prefer partial scans until a dedicated narrow mac-infra
  Full Disk Access runner exists.
- Show the guidance instead:

```bash
mac-cleanup permissions
```

- `mac-cleanup permissions --open` intentionally returns `not implemented`
  until a dedicated narrow Full Disk Access runner exists.

- `mac-cleanup xcode-runtimes` detects unsupported CoreSimulator runtimes that
  Xcode can still list even after their devices are gone. It is dry-run by
  default and deletes only with explicit `--delete`.
- Other `mac-cleanup` flows currently plan cleanup candidates only. They do not
  delete or move files.
- Treat cleanup output as review material. Ask the user before any future apply
  flow removes or trashes files.

```bash
mac-cleanup xcode-runtimes
mac-cleanup xcode-runtimes --delete
```

## Audio Crackle Workflow

- Start with read-only diagnostics:

```bash
mac-audio-reset diagnose
```

- If Apple Music restart does not help and the symptom survives across USB DAC
  and Bluetooth output, inspect for CoreAudio/Simulator involvement:

```bash
mac-audio-reset diagnose --logs
mac-audio-reset reset --dry-run
```

- Do not run the reset unless the user explicitly agrees. It shuts down booted
  iOS simulators and restarts CoreAudio through the privileged helper.
- If the user directly asks to clean/reset/fix Mac audio, treat that as explicit
  agreement and run the reset without another confirmation prompt.

```bash
mac-audio-reset reset
```

- One-time privileged helper setup:

```bash
mac-infra-core request-permissions sudo
mac-infra-core install
mac-infra-core status
```

- Use `mac-infra-core request-permissions sudo` when sudo credentials are
  needed. Do not run ad hoc `sudo` commands from the shell for mac-infra work;
  let the Go CLI own the sudo prompt and permission scope.
- This is separate from Full Disk Access. Do not grant Full Disk Access to
  Terminal, iTerm2, Cursor, VS Code, or another broad launcher.

After installation, `mac-audio-reset reset` should not need interactive `sudo`.

## AnyConnect Socket Filter Cleanup Workflow

- Start with read-only diagnostics:

```bash
mac-load-profile anyconnect
```

- If AnyConnect reports disconnected but `com.cisco.anyconnect.macos.acsockext`
  is still hot or large, inspect the cleanup plan:

```bash
mac-infra-core anyconnect-cleanup
```

- Run cleanup only when the user explicitly asks to kill/clean/reset Cisco
  AnyConnect, or after they approve the dry-run plan:

```bash
mac-infra-core anyconnect-cleanup --apply
```

- The apply path is allowlisted in `mac-infra-core`: it verifies AnyConnect is
  disconnected, terminates the Cisco socket-filter extension process, and
  restarts `com.cisco.anyconnect.vpnagentd` through `launchctl kickstart`.
- Do not use ad hoc `sudo`, broad `killall`, packet capture, traffic blocking,
  or TLS interception for this workflow.

## Operational Notes

- The reset intentionally runs `simctl shutdown all` as the current user before
  calling the root helper. Simulator state is user-scoped.
- The root helper only exposes allowlisted actions; it is not a generic command
  executor.
- If a USB DAC is running at `192000 Hz`, recommend trying `48000 Hz` or
  `96000 Hz` in Audio MIDI Setup when crackle repeats under Apple Music.
- Reboot is the last resort, not the first move.
