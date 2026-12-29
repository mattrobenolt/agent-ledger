# Colophon Protocol Specification (v1)

Colophon is a public, lookup-only, tool-agnostic attribution log built on [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) and [DSSE](https://github.com/secure-systems-lab/dsse).

It stores signed provenance claims keyed by hashed subject identifiers without storing repository names, commit messages, titles, or usernames on the server. Context and identity authorization are resolved client-side using whatever systems the caller already has access to.

See [THREAT_MODEL.md](THREAT_MODEL.md) for privacy, trust, and security boundaries.

## 1. Subject Identifiers

Every artifact is identified by a canonical subject URI scoped to its originating system. Immutable provider identifiers are preferred as primary subjects; human-readable locators may be attached as secondary aliases.

| System                  | Canonical Subject URI                                                                       | Notes                                         |
| ----------------------- | ------------------------------------------------------------------------------------------- | --------------------------------------------- |
| Git commit              | `git:commit:<40-or-64-hex-sha>`                                                             | Immutable (SHA-1 or SHA-256 repos)            |
| Git patch-id            | `git:patch:<40-hex-patch-id>`                                                               | Heuristic hint only (whitespace-insensitive)  |
| GitHub node             | `github:node:<graphql-node-id>`                                                             | Preferred immutable GitHub ID                 |
| GitHub issue / PR       | `github:issue:<owner>/<repo>#<num>`, `github:pr:<owner>/<repo>#<num>`                       | Lowercase `owner/repo`; breaks on repo rename |
| GitHub comment / review | `github:comment:<owner>/<repo>#<num>:<fragment>`, `github:review:<owner>/<repo>#<num>:<id>` | Secondary locator                             |
| Linear UUID             | `linear:uuid:<uuid>`                                                                        | Preferred immutable Linear ID                 |
| Arbitrary tool          | `<system>:<type>:<opaque-id>`                                                               | Tool-defined canonical form                   |

Subject URIs are hashed before leaving the client:

```
# Public namespace:
digest.sha256 = lowercase_hex(SHA-256(UTF-8(subject_uri)))

# Optional private namespace (when COLOPHON_NAMESPACE_KEY is set):
digest.sha256 = lowercase_hex(HMAC-SHA256(namespace_key, UTF-8(subject_uri)))
```

## 2. in-toto Statement v1 Payload

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "primary", "digest": { "sha256": "<64-hex>" } },
    { "name": "hint:patch", "digest": { "sha256": "<64-hex>" } }
  ],
  "predicateType": "https://github.com/mattrobenolt/colophon/provenance/v1",
  "predicate": {
    "ts": "2026-12-28T23:00:00Z",
    "session": "<optional opaque session GUID>",
    "relations": [{ "type": "squashed_from", "digest": "<64-hex prior subject>" }],
    "sealed": "<optional base64-encoded binary age ciphertext>",
    "ext": {}
  }
}
```

- `subject[]`: one or more `{ name, digest: { sha256 } }` entries. `primary` is the artifact; `hint:*` entries (such as `hint:patch`) are heuristic hints, not cryptographic equivalence.
- `predicate.ts`: signer-asserted RFC3339 UTC timestamp (required). Servers also record a witnessed `ingestedAt` timestamp.
- `predicate.session`: optional opaque session GUID (omitted when `--seal` is active).
- `predicate.relations`: optional list of typed predecessor links (`amended_from`, `rebased_from`, `cherry_picked_from`, `squashed_from`). Supports N-to-1 rewrites (such as squash merges). **Servers do not traverse `relations`.** Clients traverse `relations` only within the same verified signer (or explicitly trusted countersigners) with bounded depth and cycle detection.
- `predicate.sealed`: optional base64-encoded binary `age` ciphertext for personal/single-owner confidentiality. The encrypted JSON MUST include `"subject": "<primary 64-hex>"` so verifiers reject ciphertext transplanted onto another statement. Native `age` X25519 keys are recommended over SSH recipients to avoid recipient key-tag leakage and support ECDSA/1Password signing setups.
- `predicate.ext`: optional opt-in public metadata (e.g., `agent`, `model`).

## 3. DSSE Envelope & Signing

The in-toto Statement is serialized as canonical UTF-8 JSON (lexicographically sorted object keys, no extraneous whitespace) and wrapped in a standard DSSE envelope:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64(statement_utf8_bytes)>",
  "signatures": [
    {
      "keyid": "ssh-ed25519 AAAA... or ssh-rsa AAAA...",
      "sig": "<base64(signature_bytes)>"
    }
  ]
}
```

- Signed bytes use exact DSSE Pre-Authentication Encoding (PAE):
  `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payloadBytes) + " " + payloadBytes`
- v1 requires exactly one signature per envelope (max 32 KB serialized, max 10 `subject[]`, max 20 `relations[]`).
- Accepted algorithms (CNSA 2.0-aligned floor; P-256 and RSA < 3072-bit are explicitly rejected):
  - Post-quantum (FIPS 204): `ML-DSA-87`, `ML-DSA-65` (`keyid: "ml-dsa-87:<base64-spki>"`)
  - OpenSSH `SSHSIG` (namespace pinned to `colophon`): `ecdsa-sha2-nistp521`, `ecdsa-sha2-nistp384`, `ssh-ed25519`, `rsa-sha2-512` / `rsa-sha2-256` (>= 3072-bit RSA)
- Because DSSE PAE does not cover `keyid`, verifiers MUST derive the signer public key strictly from the verified `SSHSIG` blob and reject any envelope where `keyid` does not match byte-for-byte.
- A valid signature proves only that the signing key made this claim. Clients MUST verify key authorization against the artifact's actual author (e.g. git commit signer, GitHub `ssh_signing_keys` / `.keys`, or `~/.ssh/allowed_signers`) and present conflicting claims separately rather than picking a winner.
- Entry ID is `lowercase_hex(SHA-256(canonical_json(dsse_envelope)))`.

## 4. Public HTTP API (Lookup-Only)

- `GET /api/v1/info` — Service version, namespace, and accepted signature algorithms.
- `POST /api/v1/log/entries` — Submit a DSSE envelope (or `{ "entries": [...] }`, max 100). Server verifies the DSSE signature, archives raw JSON immutably in R2 (`v1/entries/<id>.json`), records witnessed `ingestedAt`, and indexes `subject[].digest.sha256` and optional `session` in Durable Object SQLite.
- `GET /api/v1/log/entries/:id` — Fetch one immutable DSSE entry by full 64-hex ID or unambiguous 12+ hex prefix (`409` if ambiguous; R2 fallback requires full 64-hex; `Cache-Control: public, max-age=31536000, immutable`).
- `POST /api/v1/index/retrieve` — Exact-match direct lookup only (no server-side graph traversal, no `signer` listing, rejects empty `{}`):
  - `{ "hashes": ["..."] }` (up to 100 64-hex digests) → `{ "results": { "<hash>": [entry, ...] } }`
  - `{ "session": "<exact, prefix, or suffix (>=8 chars, no wildcards)>", "limit"?: 50 }` → `{ "entries": [entry, ...] }`
- `GET /api/v1/log/recent` — Disabled in production (`404`); enabled only when `DEBUG_FEED=1` in dev.
- `GET /` — Minimal lookup-only web UI (hashes lookup inputs client-side with WebCrypto SHA-256).
