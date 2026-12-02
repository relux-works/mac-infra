# Retained netfilter digest wire contract and aggregate-only rendering

<!-- axiloom-spec-sync: key=SPEC-007 type=spec state=accepted rev_no=1 rev_id=rev_kyabn4q6s6rpelxfzdgzxwjwoy -->

> **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_kyabn4q6s6rpelxfzdgzxwjwoy`)
> **Grounded On:** [SPEC-002](./SPEC-002.md)

1. Abstract, Scope & Non-Goals
Add an optional retained netfilter section to the existing local split digest and render aggregate-only status in fw-digest. Maturity: prose. Excludes flow-count inference, full code identity, novelty claims, enforcement, service restart and message delivery.

2. Terminology & Numbered Rule Inventory
MB-DIG-001 [decided]: Producer MUST count retained event rows in an inclusive validated window, MUST separate inbound/outbound/unknown direction, and MUST NOT describe rows as complete flow counts.
MB-DIG-002 [decided]: Consumer MUST distinguish supported, unsupported and invalid; missing/unknown schema is unsupported, malformed known-schema data is invalid, never verified-empty.
MB-DIG-003 [decided]: Coverage and journal availability MUST remain independent of event counts and current collection enablement. Renderer MUST expose only validated scalar aggregates and fixed enums, never app/host rows or raw errors.
MB-DIG-004 [decided]: Existing legacy split fields and text prefix MUST retain their prior semantics. Invalid state MUST refuse before any partial JSON emission.

3. State Machine, Verdict Semantics & Data Model
Read retained state -> validate -> available or history_absent; independent journal status verified/unavailable/invalid. Admit validated known-schema aggregates; Refuse malformed known-schema input; Close incomplete history as explicit unavailable. Coverage status is covered/partial/unavailable; eviction, stalls, legacy gaps and truncation remain explicit.

4. Wire / CLI / Config / Registry Contract
mac-firewall watch digest --json --split MUST invoke SplitWithNetfilter. netfilter schema mac-infra.netfilter-digest/v1, basis retained_events. Closed fields: schema,basis,status,reason,collection_status,capabilities,window,per_app,destinations,unsigned_or_adhoc_outbound,odd_ports,known_fp,alarms. Counts, tuple ordering and sums MUST reconcile; duplicate decoded JSON keys, trailing data, invalid integers/UTF-8/windows and unknown members MUST invalidate known-schema sections. Full flow counts, code identity and novelty remain unavailable. Journal failures use fixed reason codes without payload/error text.

5. Threat Model, Security & Access Control
Retained destination tuples are local private evidence, not an external export. Consumer MUST drop all such rows before rendering. Journal reader MUST verify the retained chain without creating/repairing history. Same-UID storage tampering and incomplete historical collection remain limitations. No secret, credential, internal URL or raw error may enter rendered output; no live enforcement or notice is authorized by generating a digest.

6. Conformance Matrix, Vectors & Race Gates
Producer fixtures cover exact windows, coverage boundaries, eviction/stall precedence, unavailable/empty journals and chain failures. Consumer tests MUST independently reject duplicate/unknown fields, malformed counts, mismatched aggregates and bad coverage while preserving admitted Unicode locally. Cross-repository fixtures MUST match byte-for-byte and real producer output MUST parse in the consumer. Run Go -race -count=1 plus vet on producer/CLI and consumer. Run a private read-only generation/render smoke without posting; full refusal coverage and live scheduled delivery remain unclaimed.
