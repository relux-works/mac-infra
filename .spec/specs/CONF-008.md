<!-- axiloom-spec-sync: key=CONF-008 type=conformance state=accepted rev_no=1 rev_id=rev_bwktxw3flkpv4qqd4ekqpojzje -->

> **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_bwktxw3flkpv4qqd4ekqpojzje`)
> **Grounded On:** [SPEC-008](./SPEC-008.md)

# CONF-008: Local Camera Capture, Retention & Frame-Event Hook Conformance Suite

- **Governing Specification:** `SPEC-008` (`MB-CAM-001`..`MB-CAM-011`)
- **Runner Tool:** `TOOL-009` (`go vet ./internal/cameracapture ./cmd/mac-camera-capture && go test -race -count=1 -v ./internal/cameracapture ./cmd/mac-camera-capture` executed via tracked-only `git archive` on Secondary Verification Host)
- **Vector & Suite Paths:**
  - `internal/cameracapture/devices_test.go`
  - `internal/cameracapture/storage_test.go`
  - `internal/cameracapture/capture_test.go`
  - `internal/cameracapture/diff_test.go`
  - `internal/cameracapture/hook_test.go`
  - `internal/cameracapture/series_test.go`
  - `cmd/mac-camera-capture/main_test.go`
- **Positive Suites:** `TestParseAVFoundationDevicesVideoCamerasOnly`, `TestSelectCameraByIndexAndUniqueName`, `TestDevicesJSONCommand`, `TestCanonicalTempParentAndOwnedFDs`, `TestAtomicFramePairAndLatestLast`, `TestSnapSerializesWithSeriesLock`, `TestImmutableCrossSeriesFilenames`, `TestSeriesStartVerifiesFirstDetachedCapture`, `TestExposureStabilityPassesSettledPair`, `TestStaticDiffOffByDefault`, `TestStaticDiffGlobalAndTileForcedConfirmAndMaxSkip`, `TestRetentionPrunesOldestPreservingMinRetainAndLatest`, `TestRetentionMinRetainPrecedenceWarns`, `TestReaderDetectsStalePrunedFrame`, `TestMonotonicTicksSkipMissedAndCapByDuration`, `TestProcessGroupKillBeforeReapTerminatesGrandchild`, `TestSeriesStopGracefulTerminalBeforeLockRelease`, `TestSeriesStopIdempotentOnTerminal`, `TestHookSanitizedEnvAllowlistAndJSONPayload`, `TestHookCoalesceMaxOneInFlightOnePending`, `TestHookTimeoutKillsProcessGroupAndBoundsDrain`.
- **Negative & Refusal Suites:** `TestRefuseScreenCaptureDevice`, `TestRefuseAudioOnlyDevice`, `TestRefuseAmbiguousAndMissingDevice`, `TestRefuseCameraPermissionDeniedTCC`, `TestRefuseOutDirSymlinkAndUserSymlinkAncestor`, `TestRefuseDangerousRootAndLoosePermissions`, `TestRefuseControlSocketPathTooLong`, `TestRefuseAllBlackOrUnstableExposure`, `TestRefuseFormatMismatch`, `TestRefuseInvalidMinDiffAndMaxSkipBounds`, `TestRefuseMaxFramesLessThanMinRetain`, `TestStrictMaxBytesRefusesOverflow`, `TestSeriesLockNotInheritedByChildren`, `TestSeriesStopRefusesSuccessorMismatch`, `TestSeriesStopReportsUncertainCleanupOnAbruptDeath`, `TestRefuseUnboundedOrInvalidDurationAndInterval`, `TestHookRefusesRelativeOrMissingExecutable`, `TestHookNoShellMetacharInterpretation`, `TestZeroExternalRuntimeImports`.
