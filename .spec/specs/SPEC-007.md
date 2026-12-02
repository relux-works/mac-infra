<!-- axiloom-spec-sync: key=SPEC-007 type=spec state=accepted rev_no=3 rev_id=rev_uq6p3hrrncefau2cv6qrsyy7oq -->

> **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_uq6p3hrrncefau2cv6qrsyy7oq`)
> **Grounded On:** [SPEC-001](./SPEC-001.md), [SPEC-002](./SPEC-002.md)
> **Supports:** [CONF-007](./CONF-007.md)

# SPEC-007: Retained Netfilter Digest Wire Contract and Aggregate-Only Rendering

## 1. Abstract, Scope & Non-Goals

This specification defines the normative clean-room wire contract for the additive retained netfilter section emitted by `mac-firewall watch digest --json --split` (`internal/security/firewallwatch/netfilter_digest*.go`, schema `mac-infra.netfilter-digest/v1`) and the aggregate-only rendering contract enforced by downstream digest consumers.

- **Maturity:** `vectors` (41-case cross-repository contract fixture corpus in `internal/security/firewallwatch/testdata/netfilter-digest-wire-v1.json`, contract revision 3, verified under `-race` and `go vet`; live scheduled delivery remains outside scope).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External Digest Consumer & Room Messaging Plane (out of scope):** Downstream aggregate renderers and external chat/room dispatchers (for example, `fw-digest` in an external host-ops repository or an external messaging CLI) are external subsystems. This specification defines ONLY the closed wire grammar (`mac-infra.netfilter-digest/v1`) and mandatory aggregate-only redaction boundary they MUST obey; live message delivery is out of scope.
- **External Tunnel / VPN Provider, Seat Provider & SSO Provider (out of scope):** Tunnel routing, agent session control, and federated identity are out of scope; generating or rendering a digest MUST NEVER trigger enforcement, service restarts, or network mutations.
- **Unclaimed Metrics (non-goals):** Full window flow counts, full code-signing identity across all flows, destination novelty claims, and complete destination enumeration are explicitly unavailable in v1 (`capabilities` MUST advertise `"unavailable"` / `"retained_tuples_only"`).

## 2. Terminology & Numbered Rule Inventory

- **Retained Event Row:** A single event entry retained in `firewallwatch` state with `Source == "netfilter"` whose timestamp falls in the inclusive window `[since, as_of]`. Each row counts `1` regardless of `Event.Counts`.
- **Three-State Consumer Classification:** Downstream consumers MUST classify a `netfilter` section into exactly one of: `supported` (known schema+basis and all invariants hold), `unsupported` (absent section, unknown `schema`, or unknown `basis`), or `invalid` (known `schema` and `basis`, but any structural, type, count, sum, enum, duplicate-key, or coverage invariant fails — NEVER coerced to verified-empty).

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-DIG-001` | `decided` | Producer (`Store.SplitWithNetfilter`) MUST count retained `Source == "netfilter"` rows in the inclusive validated UTC window `[since, as_of]` (`since < as_of`), MUST separate `outbound_event_rows` and `unknown_direction_event_rows`, MUST count each row as `1` (never `Event.Counts`), and MUST emit `basis: "retained_events"`. |
| `MB-DIG-002` | `decided` | Additive wire section `"netfilter"` MUST NOT alter the 5 legacy `DigestSplit` fields (`window`, `health`, `real_deny`, `known_fp`, `needs_review`), which MUST remain byte-identical to `Store.Split(since, asOf)`. Non-split `watch digest --json` MUST omit `"netfilter"`. |
| `MB-DIG-003` | `decided` | Producer MUST be strictly read-only: MUST NOT mutate `Store.State`, create/touch/repair `NetfilterJournalDir` or `journal.ndjson`, or emit partial JSON on stdout when state or window validation fails (`exit 1`, zero bytes on stdout). |
| `MB-DIG-004` | `decided` | Coverage availability (`status: "available"|"unavailable"`, `reason: "none"|"history_absent"`) and incident journal verification (`alarms.status: "verified"|"unavailable"|"invalid"`) MUST remain independent of event counts and `collection_status` (`"enabled"|"disabled"`). Unavailable or invalid `alarms` MUST emit `counts: null` and `truncated: true`, never fabricated zero counts. |
| `MB-DIG-005` | `decided` | All counts, sums, enums, strict JSON integers, required non-null arrays, bytewise tuple sort orders, and empty `known_fp: {}` MUST reconcile exactly. Duplicate decoded JSON keys, trailing data, unknown members, negative/float counts, `port: 0`, or invalid UTF-8 MUST invalidate known-schema sections. |
| `MB-DIG-006` | `decided` | Room-facing or external aggregate renderers MUST drop all private row tables (`per_app`, `destinations`, `unsigned_or_adhoc_outbound.rows`, `odd_ports.rows`, `seq_refs`), MUST emit ONLY validated scalar aggregates and fixed enums (zero app paths, hosts, ports, signers, incident payloads, or raw error text), and MUST NEVER render unavailable/partial/truncated history as healthy zero flows (`healthy_flow_zero_allowed: false`). |
| `MB-DIG-007` | `open` | True flow-window counters, full code identity, destination novelty, and v2 schema evolution remain open; v1 producers MUST hard-code those capability fields to `"unavailable"` and consumers MUST treat unknown schema versions as `unsupported`. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Valid window (`!since.IsZero() && !asOf.IsZero() && wallBefore(since, asOf)`), valid retained state shape and netfilter text/class enums, and marshallable RFC3339 timestamps -> emit full `DigestSplit` JSON.
  - `Refuse`: Invalid window (`"netfilter digest: invalid window"`) or corrupt retained state/config/timestamp (`"netfilter digest: invalid retained state"`) -> emit error to stderr, zero bytes to stdout, exit `1`. Consumer refuses malformed known-schema input as `invalid`.
  - `Close`: Record absent netfilter history as `status: "unavailable", reason: "history_absent"`; record absent/tampered journal via closed `alarms.status` + `alarms.reason` with `counts: null, truncated: true`.

### Producer & Availability State Transitions
| Condition | `status` | `reason` | `coverage.status` | `coverage.truncated` |
| --- | --- | --- | --- | --- |
| No positive netfilter span overlap AND `event_rows == 0` | `"unavailable"` | `"history_absent"` | `"unavailable"` | `true` |
| Positive overlap, zero gaps, `coalesced_short_stalls.count == 0`, no coverage eviction after `since`, and no `event_evicted_through >= since` | `"available"` | `"none"` | `"covered"` | `false` |
| Positive overlap with `event_evicted_through >= since` (incl. `== since`) | `"available"` | `"none"` | `"covered"` (if no span gap) | `true` |
| Positive overlap with any gap, short stall, or `coverage_evicted_through > since` | `"available"` | `"none"` | `"partial"` | `true` |
| `event_rows > 0` with zero span overlap | `"available"` | `"none"` | `"unavailable"` | `true` |

**Coverage Gap Precedence (zero tail grace; netfilter spans ONLY):**
`coverage_evicted` > `stall` > `covered` > `legacy_unknown` > `not_running`.
Positive overlap requires `wallBefore(span.Start, span.End) && wallBefore(span.Start, asOf) && wallBefore(since, span.End)`.
Loaded span bound: `MaxEntries + journalMaxTailSpans` (`100000 + 256 = 100256`); finite gap limit `300770`.

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### CLI Invocation
- `mac-firewall watch digest --config PATH --since DURATION --json --split` invokes `Store.SplitWithNetfilter(now.Add(-period), now)`.
- `--split` without `--json` or non-positive `--since` -> exit `2`.
- Invalid window (`"netfilter digest: invalid window"`) or invalid retained state (`"netfilter digest: invalid retained state"`) -> exit `1`, zero stdout bytes.

### Closed 13-Member Wire Schema (`mac-infra.netfilter-digest/v1`)
1. `schema`: `"mac-infra.netfilter-digest/v1"` (unknown -> consumer `unsupported`).
2. `basis`: `"retained_events"` (unknown -> consumer `unsupported`).
3. `status`: `"available" | "unavailable"`.
4. `reason`: `"none"` (when `available`) | `"history_absent"` (when `unavailable`).
5. `collection_status`: `"enabled" | "disabled"` (from `*Config.NetfilterSource` only).
6. `capabilities` (closed 4 members, fixed v1 literals): `{flow_window_counts: "unavailable", full_code_identity: "unavailable", destination_novelty: "unavailable", destination_completeness: "retained_tuples_only"}`.
7. `window` (closed 9 members): `{since, as_of, event_rows, outbound_event_rows, unknown_direction_event_rows, first_ts (RFC3339|null), last_ts (RFC3339|null), event_evicted_through (RFC3339|null), coverage}`.
   - `coverage` (closed 5 members): `{status: "covered"|"partial"|"unavailable", gaps: []{from, to, kind}, coalesced_short_stalls: {count: uint64, stalled_ns: int64}, evicted_through: RFC3339|null, truncated: bool}`.
   - `gaps[].kind` closed 4 values: `"coverage_evicted"`, `"stall"`, `"legacy_unknown"`, `"not_running"` (NO `detail` member).
8. `per_app`: non-null array of `{app, signer, event_rows, outbound_event_rows, unknown_direction_event_rows, distinct_retained_destinations}`, sorted bytewise by `(app, signer)`.
9. `destinations`: non-null array of `{app, signer, direction ("inbound"|"outbound"|"unknown"), host (string|null), remote_class ("loopback"|"tailnet"|"lan"|"internet"|"internet-raw-ip"|"unknown"), bucket, port (int 1..65535 | null), event_rows}`, sorted bytewise by `(app, signer, direction, host [null < non-null], remote_class, bucket, port [null < non-null])`.
10. `unsigned_or_adhoc_outbound`: `{event_rows, rows: []{app, signer, event_rows}}` (selects `direction=="outbound"` AND `signer in {"unsigned","ad-hoc"}` AND `remote_class in {"internet","internet-raw-ip"}`; sorted bytewise `(app, signer)`).
11. `odd_ports`: `{policy: "policy_unusual_port", event_rows, rows: []{app, signer, port, event_rows}}` (selects `direction=="outbound"` AND `label=="decide"` AND `reasonKind(reason)=="policy_unusual_port"` AND `port in {1337, 4444, 6667, 9001, 9050, 31337}`; sorted bytewise `(app, signer, port)`).
12. `known_fp`: `{}` (MUST be empty object; any member invalidates section).
13. `alarms` (closed 5 members, backed by `journal.ReadExisting`):
    - `status`: `"verified" | "unavailable" | "invalid"`
    - `reason`: `"none"` (`verified`), `"not_found" | "unreadable" | "unsafe_path"` (`unavailable`), `"malformed" | "chain_invalid"` (`invalid`)
    - `counts`: `{warning, alarm, reconcile_mismatch}` when `verified`, else `null`
    - `seq_refs`: non-null `[]uint64` (matching `Seq` in `[since, as_of]`; `[]` when not `verified`)
    - `truncated`: `len(entries) > 0 && entries[0].Seq > 1` when `verified`; ALWAYS `true` when `unavailable` or `invalid`.

### Reconciliation Invariants & Aggregate-Only Room Projection
- `window.event_rows == sum(per_app[].event_rows) == sum(destinations[].event_rows)`.
- `window.outbound_event_rows == sum(per_app[].outbound_event_rows)`; `window.unknown_direction_event_rows == sum(per_app[].unknown_direction_event_rows)`.
- `unsigned_or_adhoc_outbound.event_rows == sum(rows[].event_rows)`; `odd_ports.event_rows == sum(rows[].event_rows)`.
- Strict JSON integer counts `>= 0` (rejects booleans/floats/negatives), `port` null or `1..65535`, non-null arrays, zero unknown/duplicate keys.
- Reference room-safe aggregate format:
  `"netfilter: retained=<N> outbound=<M> coverage=<status> collection=<enabled|disabled> alarms=<status>/<total>; flow counts, identity, novelty unavailable"`

## 5. Honest Threat Model, Security & Access Control Invariants

- **Private Evidence Boundary:** `per_app`, `destinations`, category row tables, and `seq_refs` are local private diagnostic evidence ONLY; downstream renderers MUST drop them before emitting any room/chat summary.
- **No Raw Error Reflection:** Journal and validation refusals map strictly to closed reason enums (`not_found`, `unreadable`, `unsafe_path`, `malformed`, `chain_invalid`) without reflecting source payloads, file paths, or OS error strings.
- **Read-Only Integrity:** Generating a digest never creates, locks, repairs, or mutates incident journal or watcher state; same-UID tampering and historical collection gaps remain explicit limitations.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-007` (`internal/security/firewallwatch/testdata/netfilter-digest-wire-v1.json` — 41 contract cases, revision 3 — executed by `internal/security/firewallwatch/netfilter_digest*_test.go` and `cmd/mac-firewall/watch_netfilter_digest_test.go`).
- **Runner Tool:** `TOOL-004` (`go vet ./... && go test -race -count=1 ./internal/security/firewallwatch ./cmd/mac-firewall` offloaded to Secondary Verification Host).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Wire & Legacy Stability | `TestNetfilterDigestAdditiveLegacyProjection`, `TestNetfilterDigestLiteralEventWitnesses` (12 cases), `TestNetfilterRowsWindow`, `TestNetfilterRowsGrouping`, `TestNetfilterRowsCategories` | `TestNetfilterDigestRefusals`, `TestWatchNetfilterDigestReadOnlyAndRefusal`, `TestNetfilterRowsWireMembers` (16 negative/wire-control cases in fixture corpus) | `-race`, `go vet` |
| Coverage & Eviction Precedence | `TestNetfilterCoverageSourceAndTail`, `TestNetfilterCoveragePrecedence`, `TestNetfilterCoverageLegacyUnion`, `TestNetfilterCoverageCompactedCounters`, `TestNetfilterDigestLiteralCoverageWitnesses` (4 cases) | `TestNetfilterDigestLoadedCoverageBound`, `TestNetfilterDigestCoverageEvictionBoundary`, `TestNetfilterCoverageFiniteRecipes` | `-race`, `go vet` |
| Alarms & Availability | `TestNetfilterAlarmsWindowAndShape`, `TestNetfilterAlarmsCompactedHistory`, `TestNetfilterDigestLiteralJournalWitness`, `TestNetfilterDigestLiteralAvailabilityAndJournalWitnesses` (8 cases) | `TestNetfilterAlarmsMissingAndTamperedHistory`, `TestNetfilterAlarmsClosedRefusals`, `TestNetfilterDigestAvailabilityNeighbors` | `-race`, `go vet` |
