<!-- axiloom-spec-sync: key=CONF-001 type=conformance state=accepted rev_no=1 rev_id=rev_gcnmdbao7npxmmsdhz5ktteomu -->

> **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_gcnmdbao7npxmmsdhz5ktteomu`)
> **Grounded On:** [SPEC-001](./SPEC-001.md)

# CONF-001: Declarative Firewall & Shadow Watch Conformance Suite

- **Governing Specification:** `SPEC-001` (`MB-FW-001`..`MB-FW-006`)
- **Runner Tool:** `TOOL-001` (`go vet ./... && MAC_KEYVAULT_SKIP_KEYCHAIN=1 go test -race -count=1 ./cmd/mac-firewall ./internal/security/firewall ./internal/security/firewallwatch ./internal/maccore` on Secondary Verification Host)
- **Vector & Fixture Paths:**
  - `internal/security/firewall/testdata/listapps-host-261017.txt`
  - `internal/security/firewallwatch/testdata/{LABEL_POLICY.md,alf-log-shapes.md,fixtures-v1.jsonl,fixtures-v2-heldout.jsonl,fixtures-v3-pool.jsonl,fixtures-v4-netfilter-heldout.jsonl,nettop.csv,state-before-coverage-kinds.json}`
- **Positive Suites:** `TestApplyThenIdempotent`, `TestSeedConfigRoundTrip`, `TestEnforceOn`, `TestStatusParsesRealLsofOutput`, `TestTrustedFirewallStoreWrites`, `TestFirewallEnforcementOnlyWhenManaged`, `TestSplit`, `TestJournal`, `TestRepair`.
- **Negative & Refusal Suites:** `TestApplyRequiresExplicitFlag`, `TestGroupWritableConfigRefused`, `TestMidApplyFailureRollsBack`, `TestReadbackMismatchRollsBack`, `TestRollbackFailureReportsDrift`, `TestBeforeMutationFailureRefuses`, `TestPlanRefusesMissingAndSymlinkPaths`, `TestAllowedAppReverifiedAfterApply`, `TestFirewallApplyFailsClosedWithoutAudit`, `TestFirewallBusyRefusesInsteadOfQueueing`, `TestClock`, `TestRefusal`, `TestWriteFailed`, `TestShutdown`, `TestHealthSamplesPrivacy`, `TestUTF8Boundary`.
- **Explicit Bounds:** Live PF/ALF mutation on Interactive Primary Workstation is forbidden (`AXIOM-001`); real local LLM embedding test (`TestWatchRealModel`) is opt-in (`MAC_FIREWALL_REAL_MODEL=1`).
