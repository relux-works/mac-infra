<!-- axiloom-spec-sync: key=SPEC-005 type=spec state=accepted rev_no=3 rev_id=rev_qk6mny4rva46k55owyofnnyrme -->

> **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_qk6mny4rva46k55owyofnnyrme`)
> **Grounded On:** [AXIOM-001](./AXIOM-001.md)
> **Supports:** [CONF-005](./CONF-005.md)

# SPEC-005: Hardware-Backed Key Custody, Signer Contract 1, SSH Agent Bridge, and KEK Boundary

## 1. Abstract, Scope & Non-Goals

This specification defines the clean-room contract for hardware-backed P-256 key custody on macOS: the `mac-keyvault` CLI and schema-2 record model (`cmd/mac-keyvault`, `internal/keyvault`), the JSONL Signer Contract 1 server and stdlib-only Go consumer client (`internal/keyvault/signerclient`), the CryptoKit Secure Enclave helper (`cmd/mac-keyvault-enclave`), the restricted OpenSSH agent bridge and confirmation dialog (`ssh-agent`, `confirm-dialog`), the service Key Encryption Key (KEK) unwrap/rebind broker (`cmd/mac-keyvault-kek`, `internal/keyvault/kek`, `pkg/kekclient`, contract `kek-1`), and pre-init Keychain test confinement (`internal/keyvault/keychaingate`, `scripts/keyvault-test-confined.sh`).

- **Maturity:** `vectors` (93-file golden wire corpus in `internal/keyvault/testdata/signer-v1/`, 21/21 stream error codes covered in both directions, confined `-race` suites for vault/SSH/KEK; live Keychain, Secure Enclave, and Touch ID presence tests require an attended GUI session and remain unverified over headless SSH).
- **Normative Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY` follow RFC 2119 and RFC 8174.

### Non-Goals & Abstract Out-of-Scope Subsystem Boundaries
- **External SSO / Identity & Grant Provider (out of scope):** Federated login, token issuance, OIDC/SAML claims, and remote authorization registries (for example, external SSO/PKI issuers) are out of scope. Consumers interact with `mac-keyvault` solely via Signer Contract 1 (`signer serve`), restricted OpenSSH agent sockets, or `kek-1` local UNIX sockets.
- **External Agent Runtime / Seat Provider (out of scope):** Supervised agent orchestration, seat sandboxing, and policy approvals outside local OS peer-UID/code-signature checks are out of scope.
- **External Tunnel / VPN Provider (out of scope):** Downstream consumers signing tunnel authorization statements (such as `works.relux.vpn-core.authorize/v1`) or unwrapping tunnel store KEKs are external subsystems; `mac-keyvault` only validates local digest/statement format and hardware custody gates.
- **Migration of Pre-Existing Keys (non-goal):** Only newly created keys under `works.relux.mac-keyvault.` enter the vault; existing SSH/Git/Keychain keys outside the prefix MUST NEVER be read, imported, modified, or deleted.

## 2. Terminology & Numbered Rule Inventory

- **Vault Label:** Derived key identifier `works.relux.mac-keyvault.<kind>.<service>.<purpose>.v<N>` (`N >= 1`). Callers address items strictly via `<service>/<purpose>` (`--kind`, `--version`); raw labels are refused with `foreign_label`.
- **Fingerprint:** `base64.RawURLEncoding(SHA-256(DER(SPKI)))`.
- **Presence Enforcement:** Touch ID or login password via a fresh `LAContext` (`SecAccessControlCreateFlags` `.privateKeyUsage | .userPresence`, zero reuse window), verified before every presence signature with a silent probe that MUST fail.

| Rule ID | State | Normative Requirement |
| --- | --- | --- |
| `MB-KV-001` | `decided` | Every CLI and stream operation MUST enforce prefix isolation (`RequireOwnLabel`), strict address grammar (`service`/`purpose` `^[a-z0-9-]{1,40}$`), strict single-document JSON decoding (`CheckDocument` + `DisallowUnknownFields`, rejecting duplicate decoded/Unicode-escaped member names at every depth), and the full per-kind 17-row invariant table (`ValidateStored`) BEFORE touching Security.framework or private keys. |
| `MB-KV-002` | `decided` | `signer serve` (Contract 1) MUST pin the resolved generation `version >= 1` at the hello line for the entire session (immune to subsequent `rotate`), MUST emit only closed `StreamErrorCodes` (21 codes), MUST fold every ECDSA P-256 signature to low-S (`s <= n/2`) and re-verify under its own SPKI before emitting, and MUST check member presence before value decoding. |
| `MB-KV-003` | `decided` | `signerclient.Client` MUST judge raw JSON lines before typed decode (`DecodeObject`/`CheckDocument`), MUST enforce closed envelope shapes and hello/result identity binding (re-verifying `pub` fingerprint, `sign` signature via `crypto/ecdsa`, `verify` verdict, and `describe` via `ValidateStored`), and MUST kill the server and permanently fail with `ErrProtocol` on any violation. |
| `MB-KV-004` | `decided` | `--enclave` keys MUST store device-bound CryptoKit blobs (`0600` in owned `0700` dir) with atomic `O_NOFOLLOW`/`RENAME_EXCL` I/O and MUST NEVER silently fall back to software Keychain. `--user-presence` signatures MUST run a silent probe first and refuse (`presence_not_enforced`) if it succeeds. |
| `MB-KV-005` | `decided` | `ssh-agent` MUST expose ONLY `REQUEST_IDENTITIES (11)` and `SIGN_REQUEST (13)` for explicitly version-pinned keys (`1..32`), enforce kernel peer UID (`LOCAL_PEERCRED`), refuse pre-existing sockets, enforce wall-clock `--unlock-for` expiry (`(0, 24h]`), parse strict `PROTOCOL.sshsig` when `--sign-namespace` is set, and withhold signatures fail-closed if `--audit-log` write+`fsync` fails. |
| `MB-KV-006` | `decided` | `mac-keyvault-kek` (Contract `kek-1`) MUST authenticate callers via `LOCAL_PEERTOKEN` + `SecCodeCheckValidity` (`kSecCSNoNetworkAccess`), require valid 40-hex `CDHash`, hardened runtime (`0x10000`), library validation (`0x2000`), and `!GetTaskAllow`, re-verify identical peer identity AFTER ECIES decrypt, `fsync` the SHA-256 hash-chained audit log BEFORE returning plaintext KEK, and zero all KEK buffers on every path. |
| `MB-KV-007` | `open` | Non-`key` record creation (`public-key`, `certificate`, `secret`), `ec-p384`/`rsa-3072` primitives, `export-private`, and attended production binary rebuilds remain reserved/open; implementations MUST refuse them with `unsupported_kind`, `unsupported_algorithm`, or `unsupported_primitive`. |

## 3. State Machine, Three-Valued Verdict Semantics & Data Model

- **Verdict Semantics:**
  - `Admit`: Input syntax, schema-2 invariants, primitive registry row, usage/validity gates, peer credentials, and audit persistence succeed; operation executes.
  - `Refuse`: Policy or contract violation (`exit 3` for policy refusals, `exit 2` for usage, `exit 1` for operational/security/signature-invalid failures); zero private-key operation or store mutation occurs.
  - `Close`: EOF on `signer serve` stdin (`exit 0`); kill server & mark client broken on `ErrProtocol`/`ErrContract`; unlink same-inode socket and exit on `ssh-agent` expiry or single-request `kek-1` completion.

### Core State Machines
| Component | Lifecycle | Failure / Termination |
| --- | --- | --- |
| Signer Contract 1 | `Start` -> `Hello(contract=1, version>=1, fingerprint)` -> `Loop(describe\|pub\|sign\|verify)` -> `EOF` (`exit 0`) | Startup failure -> 1 error hello + exit `1\|2\|3`; request error -> error response, stream continues; client protocol mismatch -> kill + `ErrProtocol` |
| SSH Agent Bridge | Validate flags/keys -> open+lock `--audit-log` -> unlock confirm (if `unlock\|both`) -> create `0600` socket -> serve `11`/`13` (max `16` peers, `2m` deadline) -> unlink same-inode socket | Expiry (`1s` wall-clock poll), `SIGINT`/`SIGTERM`, or audit `Append` failure (withholds sig, marks log broken) |
| KEK Broker (`kek-1`) | Create fresh `0600` socket (`< 104 B`, `umask 0177`) -> print `"listening <PATH>\n"` -> accept 1 conn (`10s` timeout) -> pre-check peer -> read 1 JSONL `unwrap\|rebind` -> decrypt ECIES -> re-check identical peer & requirement -> `fsync` hash-chained audit -> write response -> zero KEK & unlink | Any gate/audit error -> zero KEK, append `refused` audit entry (when audit healthy), emit closed error code |

**Schema-2 `Record` (18 fields, persisted in `kSecAttrApplicationTag` / enclave JSON `tag`):**
`schema` (`2`), `kind` (`"key"|"public-key"|"certificate"|"secret"`), `service`, `purpose`, `version` (`>=1`), `title` (`<=80` runes), `description`, `algorithm` (`"ec-p256"` for keys; `"aes-256-gcm"|"opaque"` for secrets), `store` (`"keychain"|"enclave"`), `extraction` (`"none"|"human"|"agent"`; enclave MUST be `"none"`), `usages` (non-empty canonical subset of `["sign","verify","wrap","encrypt","decrypt","attest"]`), `format` (`{public?, signature?, envelope?}`), `created` (RFC3339 UTC), `origin` (`{user, host, tool, source: "generated"|"imported:<64hex>"}`), `issuer` (`*{dn, fingerprint}`, null on non-certs), `validity` (`{not_before, not_after}`, `not_before` null on non-certs), `meta` (open map rejecting 23 `ReservedMetaNames`, scalar JSON values preserving exact `json.Number`), `user_presence` (`bool, omitempty`).
**Derived View Fields:** `label`, `fingerprint`, `exposure` (`"never"|"process"|"unknown"`), `operations`, `findings` (`"validity_expired"`, `"record_unreadable"`, `"unsupported_primitive"`, `"record_invalid:<code>"`).

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes

### Error Contract Registry (`internal/keyvault/signerclient/codes.go` — 39 codes, 21 stream codes)
- **Exit 2 (Usage) [1 code, stream]:** `usage`.
- **Exit 1 (Operational Failure) [6 codes, all stream]:** `failure`, `not_found`, `missing_entitlement` (OSStatus `-34018`), `security`, `unsupported_primitive`, `signature_invalid`.
- **Exit 3 (Policy Refusal) [32 codes]:**
  - *Stream (14):* `foreign_label`, `invalid_service`, `invalid_purpose`, `invalid_kind`, `metadata_unknown`, `invalid_digest`, `invalid_signature`, `high_s_refused`, `usage_refused`, `expired`, `invalid_public_key`, `bad_request`, `missing_id`, `unknown_op`.
  - *Non-stream (18):* `duplicate`, `confirmation_required`, `unsupported_store`, `invalid_schema`, `invalid_version`, `invalid_created`, `invalid_origin`, `unsupported_kind`, `invalid_algorithm`, `unsupported_algorithm`, `invalid_usages`, `invalid_format`, `invalid_extraction`, `invalid_generate`, `invalid_meta`, `invalid_title`, `invalid_issuer`, `invalid_validity`.
- **CLI atomic lock:** `~/Library/Application Support/mac-infra/keyvault/init.lock` (`0700`/`0600`, `flock(LOCK_EX)`).

### Signer Serve Contract 1 (`mac-keyvault signer serve --address <S>/<P> [--kind key] [--version N]`)
- **Hello (stdout line 1):**
  - OK: `{"contract":1,"ok":true,"result":{"tool":"mac-keyvault","tool_version":S,"address":"S/P","kind":K,"version":N,"label":L,"fingerprint":FP,"ops":["describe","pub","sign","verify"]}}`.
  - Startup refusal: `{"contract":1,"ok":false,"error":{"code":C,"message":M,"hint":H,"os_status"?:int}}` + CLI exit `1|2|3`.
- **Requests (`{"id":<string|number>,"op":...}`):**
  - Allowed extra members (presence checked before decode): `describe` (none); `pub` (`format`: `"spki-der"` default | `"spki-pem"`); `sign` (`digest` 64-hex, `format`: `"ecdsa-der-low-s"` | `"ecdsa-raw"`); `verify` (`digest` 64-hex, `signature` hex, `format`, `allow_high_s` bool).
  - Responses: `{"id":<echo>,"ok":true,"result":{...}}` or `{"id":<echo>,"ok":false,"error":{code,message,hint,os_status?}}`. ONLY `verify` MAY include `result` with `ok:false`, and ONLY for `signature_invalid` (`verified:false`) and `high_s_refused` (checked before vault read).

### Secure Enclave Helper, SSH Agent Bridge & Confirm Dialog
- **Enclave blob file:** `~/Library/Application Support/mac-infra/keyvault/enclave/<label>.json` (`0600` in owned `0700` dir, `<= 64 KiB`, `format: "mac-keyvault-enclave/1"`, `{format, label, tag, point, blob}`). Helper binary `mac-keyvault-enclave` resolved strictly sibling to `os.Executable()` (never `PATH`, regular non-symlink, uid/root-owned, `mode & 0022 == 0`, timeouts `15s` silent / `60s` interactive).
- **`ssh-agent` flags:** `--socket ABS` (owned `0700` dir, creates `0600` socket, refuses existing path), `--key S/P@V` (`1..32`, explicit positive version), `--confirm-exec ABS` (clean `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `Setpgid:true`, stdin JSON `SSHConfirmation{purpose:"sign"|"unlock", address, version, fingerprint, sha256?, until?}`), `--confirm-arg`, `--confirm-timeout` (`15s`, `(0, 1m]`), `--confirm-when` (`"sign"|"unlock"|"both"`), `--unlock-for` (`(0, 24h]`), `--sign-namespace` (`^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$`), `--audit-log ABS` (`O_NOFOLLOW`, `0600`, `Nlink==1`, `flock(LOCK_EX|LOCK_NB)`). OpenSSH wire cap `256 KiB`, `flags == 0`, only ops `11`/`13`.
- **`confirm-dialog`:** `--wait` `[1s, 55s]` (default `12s`), max `4096 B` strict JSON stdin, `/usr/bin/osascript` argv-only, exit `0` ONLY on `"Sign|false\n"` or `"Unlock|false\n"`.

### KEK Broker Contract `kek-1` (`cmd/mac-keyvault-kek`, `pkg/kekclient`)
- **Subcommands (exit `0`/`1`/`2`):** `create`, `pub`, `unwrap --address S/P --socket PATH`, `rebind --address S/P --socket PATH`, `audit-verify`.
- **Envelope (`mac-keyvault-kek-envelope`, `v: 1`, `<= 16 KiB`):** `{format, v:1, address, generation, fingerprint, kcv, ecies}` (`kcv = HMAC-SHA256(kek, "mac-keyvault-kek kcv 1")`, `KEKLen = 32`, ECIES `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). Inner `Payload{v:1, address, generation, fingerprint, requirement, install_path, kcv, kek}` MUST match outer header.
- **Closed 2 requirement grammars:** `^cdhash H"([0-9a-f]{40})"$` OR `^certificate leaf = H"([0-9a-f]{40})" and identifier "([A-Za-z0-9][A-Za-z0-9._-]{0,254})"$`. `rebind` refuses cert-bound envelopes and identical cdhash.
- **Wire (`<= 64 KiB`, socket path `<= 103 B`):** `Request{contract:"kek-1", op:"unwrap"|"rebind", address, envelope}` -> `Response{contract:"kek-1", ok, result?, error?}`. Closed 10 error codes: `bad_request`, `caller_refused`, `envelope_invalid`, `not_found`, `expired`, `usage_refused`, `metadata_unknown`, `rebind_refused`, `unsupported_primitive`, `security`.
- **Audit log:** `~/Library/Application Support/mac-keyvault-kek/audit.jsonl` (`0700`/`0600`, `O_NOFOLLOW`, `flock(LOCK_EX)`), `AuditEntry{time, op, address, generation?, caller?, verdict:"answered"|"refused", code?, requirement?, prev}` (`genesis` = 64 `'0'`, `prev = sha256(prevLine)`).

## 5. Honest Threat Model, Security & Access Control Invariants

- **Non-Extractability vs Authorized Misuse:** Keychain and Secure Enclave keys are non-extractable (`kSecAttrIsExtractable=false` at top level), preventing key exfiltration, but cannot prevent an already-compromised admitted caller from requesting authorized signatures while unlocked.
- **ACL Custody Boundary:** Rebuilding `bin/mac-keyvault` or `bin/mac-keyvault-kek` invalidates macOS legacy Keychain ACL trust on existing items; rebuilds are strictly attended owner actions (`scripts/keyvault-build-guard.sh`).
- **Pre-Init Test Confinement:** `scripts/keyvault-test-confined.sh` + `scripts/keyvault-no-keychain.sb` wrap `go test` in `sandbox-exec` denying mach-lookup to 11 Apple security/keychain daemons and writes to `~/Library/Keychains`, paired with `MAC_KEYVAULT_SKIP_KEYCHAIN=1` and `GuardedStore` (`TestLabelPrefix = "works.relux.mac-keyvault.key.test."`).
- **KEK Buffer Zeroing:** `MarshalWithSecret` avoids `encoding/json` pooled buffers and `clear()` zeroes plaintext KEK/response slices before returning.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates

- **Executable Conformance Suite:** `CONF-005` (`internal/keyvault/testdata/signer-v1/` 93 golden files + `internal/keyvault/signerclient/*_test.go`, `internal/keyvault/*_test.go`, `cmd/mac-keyvault/*_test.go`, `internal/keyvault/kek/*_test.go`, `pkg/kekclient/*_test.go`, `cmd/mac-keyvault-kek/main_test.go`).
- **Runner Tools:** `TOOL-005` (`mac-keyvault` / `signerclient` golden-wire runner + `scripts/keyvault-test-confined.sh`) and `TOOL-006` (`mac-keyvault-kek` / `pkg/kekclient` `-race` suite).

| Area | Positive Vectors | Negative / Refusal Vectors | Gate |
| --- | --- | --- | --- |
| Registry & Record Invariants | `TestErrorContractRegistryComplete`, `TestValidateRecordPerKind`, `TestRunRecordRoundTrip` | `TestRecordInvariantsCoverEveryField`, `TestForgedStoredRecordRefusedEverywhere`, `TestParseSignatureStrictness`, `TestDecodeObject`, `TestCheckDocument` | `-race`, `go vet` |
| Signer Contract 1 Golden Wire | `TestSignerServeGoldenWire` (92 fixtures / 15 sessions), `TestSignerGoldenCoversStreamErrorCodes` (21/21), `TestSignerStreamCodesEmittedByProduction`, `TestSignerServePinsGenerationAcrossRotate` | `TestStartRefusesForeignContractAndSurfacesStartupErrors`, `TestStartRefusesHelloBoundToAnotherIdentity`, `TestClientFailsClosedOnUndeclaredErrorCode`, `TestClientRefusesMalformedEnvelopeBeforeReadingOK`, `TestClientRefusesDuplicateMembers`, `TestClientRefusesResultNotBoundToRequestOrHello` | `-race`, `go vet` |
| Enclave & SSH Agent | `TestSSHAgentOpenSSHGolden`, `TestRunSSHAgentLifecycle`, `TestConfirmDialogGrantsOnlyExplicitButton` | `TestEnclaveInitRefusesWrongPresenceAndNeverFallsBack`, `TestEnclaveSignBindsTheAuthorizedRecord`, `TestSSHAgentClosedProtocol`, `TestSSHAgentWithholdsSignatureWhenAuditFails`, `TestRunSSHAgentUnlockExpires`, `TestConfirmDialogRefusesEverythingElse` | `-race`, `go vet` |
| KEK Broker (`kek-1`) | `TestUnwrapAnswersTheBoundCaller`, `TestCertificateUnwrapConformance`, `TestWrapOpensWithTheKeyAndBindsTheHeader` | `TestUnwrapRefusesOtherOrInjectableCallers`, `TestPeerRevalidationBeforeAnswer`, `TestCertificateRebindNeverConverts`, `TestUnwrapAnswersNothingWhenTheAuditSyncFails`, `TestAuditChainDetectsEdits`, `TestRefusedAnswersAreCleared`, `TestPreflightSocketBudgetAndSideEffects` | `-race`, `go vet` |
| Live Hardware Custody | Attended GUI Keychain/Enclave tests only | Headless SSH skipped via `MAC_KEYVAULT_SKIP_KEYCHAIN=1` (`errSecInteractionNotAllowed -25308`) | Attended only |
