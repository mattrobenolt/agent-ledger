# Threat Model

This document defines the privacy, integrity, and trust boundaries of Agent Ledger.

## Actors

- **Public observer**: Any party that can query the public ledger API without repository or session access.
- **Malicious attester**: Any party with a valid SSH key that submits forged, conflicting, or poisoned claims to the public write endpoint.
- **Contextual verifier**: A colleague, CI job, or browser extension that already holds a subject identifier and an author identity.
- **Session owner**: The operator who holds the local SSH/age private key and local agent session logs.
- **Ledger operator**: The host of the Cloudflare Worker, Durable Object index, and R2 archive.

## Guarantees vs. Non-Guarantees

- **What a valid signature proves**: Only that the holder of a specific public key signed a specific provenance claim at or before `ingestedAt`.
- **What a valid signature does NOT prove**: Repository write access, true authorship, agent participation, or truthfulness. Clients MUST bind the verified signing key to the artifact's actual author (for example the git commit signer or GitHub PR author) and display conflicting claims separately.
- **Timestamps**: `predicate.ts` is self-asserted by the signer. `ingestedAt` is witnessed by the ledger operator.

## Threats and Mitigations

### 1. Activity-stream scraping and signer enumeration

**Risk**: An SSH public key is linkable to a GitHub account via `github.com/<user>.keys`. Any public global feed or by-signer query lets an observer reconstruct a user's work schedule and entry volume.

**Mitigation**: Production disables `GET /api/v1/log/recent` (`HTTP 404`) and does not expose `signer` queries or empty `{}` queries on `POST /api/v1/index/retrieve`. Lookups require exact subject hashes or an explicit session capability.

### 2. Provenance grafting and `relations` poisoning

**Risk**: A malicious attester submits an entry referencing another user's commit hash in `subject[]` or `relations[]` to hijack or contaminate lookups.

**Mitigation**: The server never traverses `relations[]` and returns direct matches only. Clients traverse `relations[]` strictly within the same verified signer (or explicitly trusted countersigners) with bounded depth and cycle detection. Conflicting claims from distinct signers are returned separately.

### 3. Probing low-entropy subjects

**Risk**: Unsalted `SHA-256` of sequential identifiers such as `github:pr:org/private-repo#1..10000` is a public membership test, not confidential hashing. A hit returns the DSSE envelope containing the signer public key, which can be matched to a GitHub account, and reveals that PR number N has an attestation.

**Mitigation**: Immutable high-entropy identifiers (`git:commit:<sha>`, GitHub GraphQL node IDs, Linear UUIDs) are preferred. For private namespaces that require probing resistance, clients can key hashes with `HMAC-SHA256` using a shared secret (`AGENT_LEDGER_NAMESPACE_KEY`).

### 4. Session correlation and `age` sealing limits

**Risk**: Plaintext `predicate.session` allows correlation across artifacts held by the same viewer and exposes UUIDv7 creation timestamps. When `--seal` is used with SSH recipients, `age` stanzas expose a 4-byte recipient key tag and recipient count, and ciphertext could be copied into another statement.

**Mitigation**: Tools choose per-entry between plain `session` and `--seal`. Sealed payloads embed `"subject": "<primary 64-hex>"` inside the encrypted JSON so clients reject transplanted ciphertext. `age` sealing is designed for personal/single-owner confidentiality (not team key management), and native `age` X25519 keys are recommended to avoid SSH key-tag leakage.

### 5. Key rotation and revocation

**Risk**: GitHub `.keys` and `ssh_signing_keys` return only currently active keys. Rotating or revoking a key breaks verification of older entries, and a compromised key can backdate `predicate.ts`.

**Mitigation**: The server records witnessed `ingestedAt`. Clients check both GitHub `ssh_signing_keys` and `.keys` (plus local `~/.ssh/allowed_signers`). Historical key-validity windows and revocation lists are deferred past v1 POC.

### 6. Ledger operator trust and query leakage

**Risk**: The ledger operator sees lookup batches, client IPs, and timing, and could theoretically delete or withhold entries.

**Mitigation**: Signed DSSE envelopes prevent silent modification of entry content. Query-log minimization is an operational requirement. Cryptographic protection against silent deletion or equivocation (via C2SP `tlog-tiles` Merkle inclusion proofs in R2) is deferred past v1 POC.

### 7. Sybil write abuse

**Risk**: SSH keys are free to generate, so per-key quotas alone do not stop Sybil flooding of a public write endpoint.

**Mitigation**: Deferred during the POC phase. Production hardening requires IP/ASN rate limiting, payload size caps, or proof-of-work/identity gates at the edge.
