# Host health watchdog and heavy-lane admission

<!-- axiloom-spec-sync: key=SPEC-003 type=spec state=accepted rev_no=1 rev_id=rev_gb6yknsmo7cgbxhjfnmrjtfkgq -->

> **Key:** `SPEC-003` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_gb6yknsmo7cgbxhjfnmrjtfkgq`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)

1. Abstract, Scope & Non-Goals
Govern local-sysadmin/cmd/host-watch and the separately maintained mac-infra/sysadmin copy. Excludes service restart, process killing and unattended notification tests. Maturity: prose. Acceptance does not certify implementation conformance.

2. Terminology & Numbered Rule Inventory
MB-HOST-001 [decided]: Observation MUST use bounded probes and MUST NOT stack an outstanding exec probe or notice.
MB-HOST-002 [decided]: A present exec-degraded flag MUST prevent new heavy lanes without interrupting running work.
MB-HOST-003 [decided]: Recovery MUST require the configured healthy interval; flag removal after stopping the watchdog is an owner decision.

3. State Machine, Verdict Semantics & Data Model
Healthy -> degraded on exec-gate/crash/pressure evidence -> recovery after sustained health. State tracks syspolicyd, exec latency, report identity, pending notices and heartbeat. Inaccessible probes mean unknown, never healthy. Admit means validated authority/input; Refuse means no authorized mutation; Close means terminate the bounded request or record incomplete coverage.

4. Wire / CLI / Config / Registry Contract
Explicit --state-dir, --degraded-flag, report dirs, data volume, interval and destination configuration. --once --dry-run MUST suppress flag writes, notifications and posts. Flag JSON records reason, since and host_watch_pid; consumers use presence as their admission contract.

5. Threat Model, Security & Access Control
No Keychain reads, sudo, foreign service mutation or broad process kill. A heartbeat proves ticking only. Notice delivery requires independent receipt evidence; audit MUST NOT send messages merely to test delivery.

6. Conformance Matrix, Vectors & Race Gates
Sources: both host-watch implementations, docs/host-health-degraded-flag.md. Positive: healthy quiet tick, degradation then sustained recovery. Negative: hung probe stacking, duplicate report/notice, missing config and malformed measurements. Run each module with go test -race -count=1 plus go vet. Audit installed PID/birth/path, heartbeat age and flag separately; duplicate copies MUST NOT be presumed equivalent. Full refusal-code coverage and independent dual implementation remain open; they MUST NOT be claimed without evidence.
