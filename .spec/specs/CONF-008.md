<!-- axiloom-spec-sync: key=CONF-008 type=conformance state=accepted rev_no=2 rev_id=rev_np7fbglxep3zyqbyiwdxhcnek4 -->

> **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r2` (`rev_np7fbglxep3zyqbyiwdxhcnek4`)
> **Grounded On:** [SPEC-008](./SPEC-008.md)

# CONF-008: Local Camera Capture, Retention & Frame-Event Hook Conformance Suite

- **Governing Specification:** `SPEC-008` (`MB-CAM-001`..`MB-CAM-011`)
- **Runner Tool:** `TOOL-009` (`go vet ./internal/cameracapture ./cmd/mac-camera-capture && go test -race -count=1 -v ./internal/cameracapture ./cmd/mac-camera-capture` executed via tracked-only `git archive` on Secondary Verification Host; static setup/deinit assertions in `scripts/setup_test.go` and `scripts/deinit_test.go` excluding live `launchctl`)
- **Vector & Suite Paths:**
  - `internal/cameracapture/devices_test.go`
  - `internal/cameracapture/storage_test.go`
  - `internal/cameracapture/procgroup_test.go`
  - `internal/cameracapture/capture_test.go`
  - `internal/cameracapture/diff_test.go`
  - `internal/cameracapture/hook_test.go`
  - `internal/cameracapture/series_test.go`
  - `cmd/mac-camera-capture/main_test.go`
  - `scripts/setup_test.go`, `scripts/deinit_test.go` (camera-scoped static/isolated checks)
- **Positive Suites:** `TestParseAVFoundationDevicesVideoCamerasOnly`, `TestSelectCameraByIndexAndUniqueName`, `TestDevicesJSONCommand`, `TestVerifyOpenedDeviceNameMatchesSelected`, `TestCanonicalTempParentAndOwnedFDs`, `TestAtomicFramePairAndLatestLast`, `TestSnapSerializesWithSeriesLock`, `TestImmutableExclusiveCrossSeriesFilenames`, `TestReconcileOrphansAndHalfPairsUnderLock`, `TestSeriesStartVerifiesFirstDetachedCapture`, `TestExposureStabilityPassesSettledPair`, `TestMarkerAwareJPEGSplitterAndBounds`, `TestStaticDiffOffByDefault`, `TestStaticDiffGlobalAndTileRearmAndMaxSkip`, `TestRetentionPrunesOldestChronologicallyAcrossSeries`, `TestRetentionMinRetainPrecedenceWarns`, `TestReaderDetectsStalePrunedFrameRelativeToSeries`, `TestMonotonicTicksSkipMissedAndCapByDuration`, `TestProcessGroupKillBeforeReapTerminatesGrandchild`, `TestProcessGroupFinalizesDetachedMemberOnNormalExit`, `TestSeriesStopGracefulTerminalBeforeLockRelease`, `TestSeriesStopDuringStarting`, `TestSeriesStopIdempotentOnTerminal`, `TestHookNonNilSanitizedEnvAllowlistAndJSONPayload`, `TestHookCoalesceMaxOneInFlightOnePending`, `TestHookTimeoutKillsProcessGroupAndDrainsOverCapOutput`, `TestSetupAndDeinitIncludeCameraCapture`.
- **Negative & Refusal Suites:** `TestRefuseScreenCaptureDevice`, `TestRefuseAudioOnlyDevice`, `TestRefuseAmbiguousAndMissingDevice`, `TestRefuseCameraPermissionDeniedTCC`, `TestRefuseOpenedDeviceIdentityMismatchOrScreenSwap`, `TestRefuseOutDirSymlinkAndUserSymlinkAncestor`, `TestRefuseDangerousRootAndLooseModes`, `TestRefuseControlSocketPathTooLong`, `TestRefuseLockContentionBeforeSubdirMutation`, `TestRefuseUnsafeExistingManifestLeaf`, `TestRefuseAllBlackOrUnstableExposure`, `TestRefuseFormatMismatch`, `TestRefuseCorruptOrExcessJPEGStream`, `TestRefuseInvalidMinDiffAndMaxSkipBounds`, `TestSeriesStartAbandonmentTimeoutKillsSupervisor`, `TestRefuseMaxFramesLessThanMinRetain`, `TestStrictMaxBytesRefusesBeforePublish`, `TestSeriesLockNotInheritedByChildren`, `TestSeriesStopRefusesSuccessorMismatch`, `TestSeriesStopReportsUncertainCleanupOnAbruptDeath`, `TestRefuseUnboundedOrInvalidDurationAndInterval`, `TestHookRefusesRelativeOrMissingExecutable`, `TestHookNoShellMetacharInterpretation`, `TestZeroExternalRuntimeSurface`.
