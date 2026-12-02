<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=1 rev_id=rev_ahenflxmjvaipnudbztg3mbu5u -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_ahenflxmjvaipnudbztg3mbu5u`)
> **Grounded On:** [SPEC-004](./SPEC-004.md)

# CONF-004: Read-Only Security Posture, Baselines & Drift Conformance Suite

- **Governing Specification:** `SPEC-004` (`MB-SEC-001`..`MB-SEC-007`)
- **Runner Tool:** `TOOL-003` (`go vet ./... && go test -race -count=1 ./cmd/mac-security ./internal/security` on Secondary Verification Host)
- **Vector & Fixture Paths:**
  - `internal/security/testdata/lsof-listen-host-261018.txt`
  - `cmd/mac-security/main_test.go`
  - `internal/security/{security,posture,persistence,exposure,ssh,ioc}_test.go`
- **Positive Suites:** `TestObserveEvidence`, `TestPostureStrictProtectionStates`, `TestPostureXProtectVersionIsLimitedEvidence`, `TestExposureListenerParserRealLsof`, `TestExposureListenerParserQueueFields`, `TestExposureFirewallStrictStates`, `TestSSHHygieneDeclarationsAndSecretSuppression`, `TestPersistenceDriftAndLostCoverage`, `TestIOCPlantedAndHarmlessControl`, `TestMergeIOCRules`.
- **Negative & Refusal Suites:** `TestCommandValidation`, `TestRunnerClosedVocabularyAndOutputBound`, `TestPostureUpdatePreferencesDoNotInventDefaults`, `TestSecurityCollectorsFixedCommandsAndAbsentEvidence`, `TestExposureListenerParser`, `TestExposureListenerEmptyAndFailure`, `TestExposurePacketFilterStrictState`, `TestExposureSharingCoverage`, `TestSSHDoesNotExpandPrivateKeyInclude`, `TestSSHUnsafeConfigDirectoryPartial`, `TestBaselinePrivateNoOverwriteAndValidation`, `TestPersistenceSymlinkAndCancellation`, `TestBaselineRejectsAmbiguousMembers`, `TestBaselineRejectsCaseAliases`, `TestMissingSourceUnsafeAncestor`, `TestPersistenceEntryBound`, `TestIOCPluginClosedTarget`.
