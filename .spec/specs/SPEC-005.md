# Hardware-backed key custody, SSH signer and KEK boundary

<!-- axiloom-spec-sync: key=SPEC-005 type=spec state=accepted rev_no=1 rev_id=rev_ttywcpg75r5mdblm3zjmf2pfte -->

> **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r1` (`rev_ttywcpg75r5mdblm3zjmf2pfte`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)

1. Abstract, Scope & Non-Goals
Govern mac-keyvault, Secure Enclave helper, SSH agent and mac-keyvault-kek. Excludes attended provisioning, ACL changes and production binary rebuilds in this audit. Maturity: prose. Acceptance does not certify implementation conformance.

2. Terminology & Numbered Rule Inventory
MB-KV-001 [decided]: Key operations MUST validate service/purpose/kind/version and record invariants before private-key use; malformed or ambiguous signer messages MUST be refused.
MB-KV-002 [decided]: SSH agent MUST enforce pinned keys, peer/socket policy, namespace and expiry; audit failure MUST withhold the signature.
MB-KV-003 [decided]: KEK release MUST require the bound caller identity and hardened runtime checks; unsupported or forged clients MUST receive no plaintext key.

3. State Machine, Verdict Semantics & Data Model
Signer: hello -> one response per request -> EOF Close. SSH unlock expires and confirmation follows configured sign/unlock policy. KEK unwrap is a single authenticated socket request. Refuse unknown metadata, usage, key generation or private-operation authority. Admit means validated authority/input; Refuse means no authorized mutation; Close means terminate the bounded request or record incomplete coverage.

4. Wire / CLI / Config / Registry Contract
Key labels derive from works.relux.mac-keyvault.<kind>.<service>.<purpose>.v<N>; schema-2 records carry policy. signer serve uses JSONL contract 1; duplicate/unknown members and extra documents MUST fail closed. SSH sockets require owned private directories; KEK audit is metadata-only and hash-chained.

5. Threat Model, Security & Access Control
Nonextractable key custody does not prevent authorized misuse by a compromised admitted caller. Secure Enclave keys are device-bound; user-presence operations remain owner-only. Tests MUST confine Keychain access before initialization and MUST NOT rebuild installed custody binaries.

6. Conformance Matrix, Vectors & Race Gates
Sources: internal/keyvault, signerclient, keychaingate, kek; pkg/kekclient; scripts/keyvault-test-confined.sh. Positive: fake-backed signing, SSH verification and KEK envelope; negative: duplicate JSON, expired unlock, wrong peer, failed audit and forged record. Run confined go test -race -count=1 and go vet. Real Keychain, Secure Enclave, Touch ID and live KEK release remain deliberately untested without attended authorization. Full refusal-code coverage and independent dual implementation remain open; they MUST NOT be claimed without evidence.
