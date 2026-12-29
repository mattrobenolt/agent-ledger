# Threat Model

This document defines the privacy and integrity boundaries of Agent Ledger.

## Actors

- **Public observer**: Any party that can query the public ledger API without repository or session access.
- **Contextual verifier**: A colleague, CI job, or browser extension that already holds a subject identifier (such as a commit SHA or pull request URL) and a signer identity (such as a GitHub username).
- **Session owner**: The operator who holds the local SSH private key and local agent session logs.
- **Ledger operator**: The host of the Cloudflare Worker, Durable Object index, and R2 archive.

## Public Data Surface

Every ledger entry is a signed DSSE envelope containing an in-toto Statement v1.

- `subject[].digest.sha256`: SHA-256 hashes of canonical subject URIs (`git:commit:<sha>`, `git:patch:<id>`, `github:pr:<owner>/<repo>#<num>`, `linear:issue:<id>`).
- `predicate.ts`: UTC timestamp at attestation time.
- `predicate.session`: Optional opaque session identifier. Omitted when `--seal` is active.
- `predicate.aliasOf`: Optional SHA-256 hash of a superseded subject.
- `predicate.sealed`: Optional `age`-encrypted ciphertext containing `{ session, agent, name, model }`.
- `predicate.ext`: Optional opt-in public metadata (for example `agent` and `model` when `AGENT_LEDGER_PUBLIC_META=1`).
- `signatures[].keyid` and `signatures[].sig`: OpenSSH public key and `SSHSIG` signature over DSSE PAE bytes.

Repository names, commit messages, file paths, issue titles, and usernames never enter the public ledger.

## Threats and Mitigations

### 1. Activity-stream scraping and work-schedule profiling

**Risk**: An SSH public key is linkable to a GitHub account via `github.com/<user>.keys`. If the ledger exposes a global feed, an observer can scrape timestamps and entry counts to reconstruct work schedules.

**Mitigation**: The production Worker disables `GET /api/v1/log/recent` (`HTTP 404`) unless `DEBUG_FEED=1` is set in development. Public queries require exact knowledge of a subject hash, session ID, or entry ID.

### 2. Cross-artifact session correlation

**Risk**: Plaintext `predicate.session` allows a party that holds two entries to determine that both came from the same agent session. UUIDv7 session IDs also encode creation timestamps.

**Mitigation**: Tools and users choose their visibility mode per entry. When session confidentiality is required, `--seal` (or `AGENT_LEDGER_SEAL=1`) encrypts `session`, `agent`, `name`, and `model` with `age` to the signer SSH key and any configured team recipient keys. External verifiers still verify the DSSE signature without seeing the session ID.

### 3. Dictionary probing on low-entropy subjects

**Risk**: Git commit SHAs have 160 bits of entropy and resist brute force. Sequential identifiers such as `github:pr:org/private-repo#1..10000` have low entropy. An observer who already knows a private repository name can probe hashes against `POST /api/v1/index/retrieve` to learn which pull request numbers have agent attestations.

**Mitigation**: Accepted as a known trade-off of unsalted public lookup in the v1 POC. No titles, diffs, or authors leak from a hash hit. Future hardening options are per-IP rate limiting on `/api/v1/index/retrieve` or VRF/OPRF-blinded lookups (CONIKS / Key Transparency style) for private namespaces.

### 4. Attribution forgery and spoofing

**Risk**: An attacker submits fake attestations claiming that another user or agent authored a commit or pull request.

**Mitigation**: Every entry is signed over DSSE PAE bytes using OpenSSH `SSHSIG`. The Worker rejects invalid signatures on ingest. Clients bind the opaque signing key to a human identity locally via `agent-ledger verify <entry> --github-user <user>` or `~/.ssh/allowed_signers`.

### 5. Ledger operator tampering or silent deletion

**Risk**: A malicious or compromised ledger operator deletes entries or serves different views to different clients.

**Mitigation**: Signed DSSE envelopes prevent silent modification of entry content because clients verify signatures independently. Preventing silent deletion or equivocation is out of scope for the v1 POC. The planned path is appending opaque entry IDs to a C2SP `tlog-tiles` Merkle log in R2 and serving inclusion proofs.

### 6. Storage and write abuse

**Risk**: A public write endpoint can be flooded with valid self-signed entries.

**Mitigation**: Deferred during the POC phase. Because every write carries a verified `signer` fingerprint, per-signer rate limiting in `LedgerDO` can be added without introducing accounts or API keys.

## Enrichment Boundary

Enrichment runs strictly on the client using data the caller already controls:

- **Git**: Local `git` provides repository name, commit author, subject, and diff.
- **GitHub / browser extension**: Verifies the entry signing key against `github.com/<author>.keys`.
- **Session owner**: Decrypts `predicate.sealed` with the local SSH private key and resolves `session` against local `~/.pi/agent/sessions/*.jsonl` logs.
