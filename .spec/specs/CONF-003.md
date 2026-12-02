<!-- axiloom-spec-sync: key=CONF-003 type=conformance state=accepted rev_no=1 rev_id=rev_5xi7hcwbiys3ttr6nv53nrcg7i -->

> **Key:** `CONF-003` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_5xi7hcwbiys3ttr6nv53nrcg7i`)
> **Grounded On:** [SPEC-003](./SPEC-003.md)

# CONF-003: Host Health Watchdog & Exec-Degraded Flag Conformance Suite

- **Governing Specification:** `SPEC-003` (`MB-HOST-001`..`MB-HOST-007`)
- **Runner Tool:** `TOOL-007` (`cd sysadmin && go vet ./... && go test -race -count=1 ./...` on Secondary Verification Host)
- **Vector & Suite Path:** `sysadmin/cmd/host-watch/main_test.go` (65 deterministic unit/race/security tests)
- **Positive Suites:** `TestParseLaunchctl`, `TestCountStuckExecs`, `TestParseSwapAndEtime`, `TestHealthyIsQuiet`, `TestCrashDegradesQueuesThenRecovers`, `TestFlagWriteRetriedDuringIncident`, `TestJudgeProbe`, `TestBacklogDrainsInBoundedPosts`, `TestDeliveryInvariantRestartAtEachStep`, `TestReportSourcesIndependent`, `TestRetiredMoveIsNotANewReport`, `TestReportThrottle`, `TestFlagFileSafety`, `TestValidate`, `TestValidateAddressingIntent`.
- **Negative & Refusal Suites:** `TestUnknownEvidenceNeverClears`, `TestHungProbeNotStacked`, `TestDryRunStateDoesNotSuppressLiveFlag`, `TestDryRunLeavesLiveIncident`, `TestOnceIsReadOnly`, `TestFlagPathExactAndNoSymlinks`, `TestFlagSymlinkAfterStartup`, `TestFlagSwapBetweenCheckAndUse`, `TestFlagSameInodeSwap`, `TestFlagLeafSymlink`, `TestStateDirModes`, `TestRunnerBoundsLaunchStage`, `TestProbeBeforeIncidentIsNotEvidence`, `TestObservationGapResetsWindow`, `TestStalledObservationResetsWindow`, `TestEventsFileNoFollow`, `TestEventLogFIFODoesNotBlock`, `TestStateFormatStrict`, `TestStateTrailingContentRefused`, `TestReportScanDeadline`, `TestPathsMustBeClean`.
