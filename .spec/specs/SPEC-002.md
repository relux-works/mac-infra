# Netfilter identity, protected enforcement and incident journal

<!-- axiloom-spec-sync: key=SPEC-002 type=spec state=accepted rev_no=1 rev_id=rev_tgxph5kncbx55vozhwrg626qru -->

> **Key:** `SPEC-002` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_tgxph5kncbx55vozhwrg626qru`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [SPEC-007](./SPEC-007.md)

1. Abstract, Scope & Non-Goals
Govern apps/netfilter, Go control, firewallwatch ingestion and fw-digest. Maintains the owner-approved kill path; excludes autonomous classification-based kills and tunnel testing. Maturity: prose. Acceptance does not certify implementation conformance.

2. Terminology & Numbered Rule Inventory
MB-NF-001 [decided]: Missing/invalid/untrusted root-owned protect-list MUST disable enforcement and allow flows. Protected flows MUST never be killed, blocked or slowed.
MB-NF-002 [decided]: PID fallback MUST verify process birth around path lookup and refuse identity on reuse/unknown facts.
MB-NF-003 [decided]: kill/block MUST fsync journal intent before control, record result and reconcile unmatched extension actions as alarms; classifiers MUST NOT enforce.

3. State Machine, Verdict Semantics & Data Model
Observe-only -> guarded filtering only with valid protect-list. Blocks expire within 24h and disappear on restart. Flow registry is bounded at 4096; the incident ring is bounded at 10000 entries, 1KiB each. Admit a protected-safe explicit action; Refuse unsafe target or missing journal; Close expired blocks. Admit means validated authority/input; Refuse means no authorized mutation; Close means terminate the bounded request or record incomplete coverage.

4. Wire / CLI / Config / Registry Contract
Control: authenticated same-team/app-identifier XPC kill/block/unblock/list. protect schema mac-infra.netfilter-protect/v1; exact matcher and reason. Go CLI prints incident/undo text; pending owner reports remain journaled. Digest MUST expose coverage and aggregates, never raw flows in rooms.

5. Threat Model, Security & Access Control
Same-UID actors cannot be reliably separated by this design. Read-only root sandbox exception broadens signature-read visibility. The bounded hash chain proves only retained-window integrity, not remote attestation. Activation, protect-list writes and incident messaging need their existing explicit authority.

6. Conformance Matrix, Vectors & Race Gates
Sources: apps/netfilter/Shared/{AppIdentity,Enforcement}.swift, Extension/FilterDataProvider.swift, internal/security/netfilterctl, journal and firewallwatch, local-sysadmin/cmd/fw-digest. Positive: identity and block expiry; negative: reused PID, protected target, writable/symlink protect file, failed intent and tampered journal. Run swift test --scratch-path /tmp/... and Go -race/static gates. Live drop/coexistence are untested here; historical decisions D6-D9 are preserved by this contract. Full refusal-code coverage and independent dual implementation remain open; they MUST NOT be claimed without evidence.
