<!-- axiloom-spec-sync: key=AXIOM-001 type=axiom state=accepted rev_no=3 rev_id=rev_ludjkul2yn2gxq3ivhfb7xfcu4 -->

> **Key:** `AXIOM-001` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_ludjkul2yn2gxq3ivhfb7xfcu4`)
> **Supports:** [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md), [SPEC-003](./SPEC-003.md), [SPEC-004](./SPEC-004.md), [SPEC-005](./SPEC-005.md), [SPEC-006](./SPEC-006.md), [SPEC-008](./SPEC-008.md)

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
