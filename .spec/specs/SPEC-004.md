# Read-only security posture, baselines and coverage-aware drift

<!-- axiloom-spec-sync: key=SPEC-004 type=spec state=accepted rev_no=1 rev_id=rev_nc6guusfqfekrmarvfl7n4xhoa -->

> **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_nc6guusfqfekrmarvfl7n4xhoa`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)

1. Abstract, Scope & Non-Goals
Govern mac-security collectors and local-sysadmin audit evidence. Excludes remediation, credential discovery and clean-host certification. Maturity: prose. Acceptance does not certify implementation conformance.

2. Terminology & Numbered Rule Inventory
MB-SEC-001 [decided]: Collectors MUST use fixed read-only command vocabulary, deadlines and output bounds, with no shell or sudo.
MB-SEC-002 [decided]: Unavailable/root-only evidence MUST remain explicit coverage loss. Non-loopback bind MUST NOT be asserted as proven WAN reachability.
MB-SEC-003 [decided]: Baselines MUST use private new files and MUST NOT silently replace prior evidence.

3. State Machine, Verdict Semantics & Data Model
Collect -> ok/partial/unavailable -> sanitized report. Baseline and diff compare persistence metadata and hashes; observation time and scope accompany every verdict. Admit means validated authority/input; Refuse means no authorized mutation; Close means terminate the bounded request or record incomplete coverage.

4. Wire / CLI / Config / Registry Contract
CLI scan --json, baseline --file NEW_PATH --json, diff --file BASELINE --json. Completed scans may include warnings; usage and operational failures have distinct nonzero exits. An explicit sanitizer MUST remove secrets, auth headers and private URLs before any external/static export.

5. Threat Model, Security & Access Control
Caller visibility cannot establish root persistence, router forwarding or independent WAN reachability. IOC absence and first-baseline equality MUST NOT imply cleanliness. Raw scan data remains private; board receipts contain coverage and aggregate findings only.

6. Conformance Matrix, Vectors & Race Gates
Sources: cmd/mac-security; internal/security/{security,observe,posture,persistence,exposure,ssh,ioc}.go; local-sysadmin/audits and UNRESOLVED_QUESTIONS.md. Positive: bounded valid report and baseline drift; negative: timeout, truncation, inaccessible files, malformed listener output and attempted overwrite. Run confined -race and go vet. Audit reports live root/WAN coverage as unverified. Full refusal-code coverage and independent dual implementation remain open; they MUST NOT be claimed without evidence.
