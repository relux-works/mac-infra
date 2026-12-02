<!-- axiloom-spec-sync: key=CONF-006 type=conformance state=accepted rev_no=1 rev_id=rev_hah44nkvnf4devna5vwelneq44 -->

> **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_hah44nkvnf4devna5vwelneq44`)
> **Grounded On:** [SPEC-006](./SPEC-006.md)

# CONF-006: Diagnostics, Profiling, Cleanup Planning & Policy Journal Conformance Suite

- **Governing Specification:** `SPEC-006` (`MB-OPS-001`..`MB-OPS-006`)
- **Runner Tool:** `TOOL-008` (`go vet ./... && go test -race -count=1 ./internal/loadprofile ./internal/videoprofile ./internal/diskprofile ./cmd/mac-disk-profile ./internal/cleanup ./cmd/mac-cleanup ./internal/policyjournal ./cmd/mac-policy-journal` executed under a non-`/private` directory on Secondary Verification Host)
- **Vector & Suite Paths:**
  - `internal/loadprofile/{capture_test,process_test}.go`
  - `internal/videoprofile/profile_test.go`
  - `cmd/mac-disk-profile/main_test.go`, `internal/diskprofile/scan_test.go`
  - `cmd/mac-cleanup/main_test.go`, `internal/cleanup/{policy_test,plan_test,planner_test}.go`
  - `cmd/mac-policy-journal/main_test.go`, `internal/policyjournal/{journal_test,darwin_test,source_test}.go`
- **Positive Suites:** `TestDefaultCaptureCommandsAreAbsoluteAndReadOnly`, `TestParsePS`, `TestTopByCPUAndRSS`, `TestSummarizeGroupsFindsHotCompositorAndDockerProcesses`, `TestRunReadOnlyCommandsDoNotMutateScannedFiles`, `TestScanDedupesHardLinksByDeviceAndInode`, `TestBuildTargetPlanFindsGeneratedAndReviewOnlyCandidates`, `TestBuildPlanIsDeterministicForFixtures`, `TestVnodeWriteAndReplacement`, `TestPrivateJournalAdmission`, `TestInputOperationVocabulary`.
- **Negative & Refusal Suites:** `TestDefaultCaptureCommandsAreAbsoluteReadOnlyAndIncludeLogsOnlyWhenRequested`, `TestScanSkipsSymlinksWithoutFollowingTargets`, `TestRunHasNoCleanDeletionCommand`, `TestRunTargetRefusesDangerousRootAndDoesNotWriteJSON`, `TestRunPermissionsOpenReturnsNotImplemented`, `TestBuildTargetPlanMarksSymlinkGeneratedCandidateReviewOnly`, `TestEventOnlyIsNotReadIsolation`, `TestJournalNameForms`, `TestJournalSeparatedFromPolicyInputs`, `TestRunStopsWhenJournalDirIsHome`.
