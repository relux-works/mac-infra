<!-- axiloom-spec-sync: key=CONF-002 type=conformance state=accepted rev_no=1 rev_id=rev_eagivdp6d3f3x7h6ikhfo2vuty -->

> **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_eagivdp6d3f3x7h6ikhfo2vuty`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)

# CONF-002: Netfilter Identity, Protect-List & Incident Journal Conformance Suite

- **Governing Specification:** `SPEC-002` (`MB-NF-001`..`MB-NF-007`)
- **Runner Tool:** `TOOL-002` (`go vet ./... && go test -race -count=1 ./internal/security/netfilterctl ./internal/security/journal ./internal/security/firewallwatch ./cmd/mac-firewall` + `swift test --package-path apps/netfilter --scratch-path /tmp/netfilter-build` on Secondary Verification Host)
- **Vector & Suite Paths:**
  - `apps/netfilter/Tests/NetFilterIdentityTests/{AppIdentityTests,EnforcementTests,ProtectListFileTests}.swift`
  - `internal/security/netfilterctl/ctl_test.go`
  - `internal/security/journal/{journal_test,readonly_test}.go`
  - `internal/security/firewallwatch/{netfilter_test,reconcile_test,netfilter_corpus_test}.go`
  - `cmd/mac-firewall/netfilter_test.go`
- **Positive Suites:** `ownAuditTokenResolves`, `pidFallbackResolvesSignedPlatformBinary`, `protectListDecoding`, `protectListMatching`, `killDropsWatchedFlows`, `blocksExpireAndAreBounded`, `TestRingBounded`, `TestConcurrentAppends`, `TestKillJournalsAndReports`, `TestBlockAndUnblock`, `TestReported`, `TestReconcileAction`.
- **Negative & Refusal Suites:** `unsignedAndUnreadablePaths`, `goneOrReusedPidsAreUnresolved`, `noProtectListMeansNoEnforcement`, `protectedFlowsAreNeverKilled`, `fileTrustCases`, `TestProtectListFileTrust`, `TestRefusedProtectListNeverExecutes`, `TestNoKillWithoutJournal`, `TestTamperDetected`, `TestReplacedRecordBreaksChain`, `TestReadExistingUnsafePaths`, `TestReadExistingMalformed`, `TestReadExistingChainBeforeSelection`.
- **Explicit Bounds:** Live System Extension activation and third-party VPN coexistence require attended owner authorization and are outside automated unit gates.
