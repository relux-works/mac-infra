# Operational diagnostics, process priority and repository hygiene

<!-- axiloom-spec-sync: key=SPEC-006 type=spec state=accepted rev_no=1 rev_id=rev_fn3pn4jkzlgtucrbspbjuz6xqy -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_fn3pn4jkzlgtucrbspbjuz6xqy`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)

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
