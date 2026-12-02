<!-- axiloom-spec-sync: key=CONF-007 type=conformance state=accepted rev_no=1 rev_id=rev_26yj4jgypfrbwge735u3yogimi -->

> **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_26yj4jgypfrbwge735u3yogimi`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)

# CONF-007: Retained Netfilter Digest Wire v1 Conformance Vector Suite

- **Governing Specification:** `SPEC-007` (`MB-DIG-001`..`MB-DIG-007`)
- **Runner Tool:** `TOOL-004` (`go vet ./... && go test -race -count=1 ./internal/security/firewallwatch ./cmd/mac-firewall` on Secondary Verification Host)
- **Canonical Vector Corpus:** `internal/security/firewallwatch/testdata/netfilter-digest-wire-v1.json` (`schema: "mac-infra.netfilter-digest-contract-fixtures/v1"`, `contract_revision: 3`, **41 cases**: 12 event witnesses, 4 coverage witnesses, 1 journal witness, 8 availability/journal/stall cases, and 16 negative/wire-control refusal cases enforcing `healthy_flow_zero_allowed: false` across all 41 cases).
- **Executing Test Suites:**
  - `internal/security/firewallwatch/netfilter_digest_test.go`
  - `internal/security/firewallwatch/netfilter_digest_rows_test.go`
  - `internal/security/firewallwatch/netfilter_digest_coverage_test.go`
  - `internal/security/firewallwatch/netfilter_digest_alarms_test.go`
  - `internal/security/firewallwatch/netfilter_digest_fixtures_test.go`
  - `internal/security/firewallwatch/netfilter_digest_availability_fixtures_test.go`
  - `cmd/mac-firewall/watch_netfilter_digest_test.go`
- **Coverage & Refusal Assertions:** Additive legacy split identity (`TestNetfilterDigestAdditiveLegacyProjection`), exact inclusive windows & sum reconciliation, bytewise tuple ordering, coverage eviction precedence (`coverage_evicted > stall > covered > legacy_unknown > not_running`), read-only journal chain verification, closed alarm reasons (`not_found|unreadable|unsafe_path|malformed|chain_invalid`), and room-safe aggregate projection (`room-safe-aggregate`, `room-sensitive-plant`).
