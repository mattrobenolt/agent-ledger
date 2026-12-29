# Agent Ledger Protocol Specification (v1)

Agent Ledger is a public, tool-agnostic, cryptographically verifiable attribution log modeled after [Sigstore Rekor](https://docs.sigstore.dev/), [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md), and [DSSE](https://github.com/secure-systems-lab/dsse).

It maps opaque artifacts (git commits, GitHub PRs/issues/comments, Linear issues/comments, etc.) to the agent session and human principal that produced them without exposing private repository names, titles, or content.

## 1. Blind-Indexed Subjects

Every artifact is identified by a canonical subject URI scoped to its originating system:

| System | Canonical Subject URI |
|---|---|
| Git commit | `git:commit:<40-hex-sha>` |
| Git patch-id | `git:patch:<40-hex-patch-id>` |
| GitHub issue | `github:issue:<owner>/<repo>#<number>` (lowercase owner/repo) |
| GitHub pull request | `github:pr:<owner>/<repo>#<number>` (lowercase owner/repo) |
| GitHub comment / review | `github:comment:<owner>/<repo>#<number>:<fragment>` |
| Linear issue | `linear:issue:<id>` |
| Linear comment | `linear:comment:<id>` |
| Arbitrary tool | `<system>:<type>:<opaque-id>` |

Before leaving the client, every subject URI is hashed to a blind key:

```
digest.sha256 = lowercase_hex(SHA-256(UTF-8(subject_uri)))
```

## 2. in-toto Statement v1 Payload

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "primary", "digest": { "sha256": "<64-hex sha256(subject_uri)>" } },
    { "name": "alias",   "digest": { "sha256": "<64-hex sha256(git:patch:...)>" } }
  ],
  "predicateType": "https://agent-ledger.dev/provenance/v1",
  "predicate": {
    "kind": "git.commit",
    "actor": {
      "principal": "github:mattrobenolt",
      "agent": "pi",
      "name": "steve",
      "model": "gemini-4-neon",
      "session": "01a2bed0-17d6-73af-a989-4ce2a8ed5504"
    },
    "aliasOf": "<optional 64-hex prior subject sha256>",
    "ts": "2026-12-28T23:00:00Z",
    "ext": {}
  }
}
```

- `subject[]`: one or more blind-hashed `{ name, digest: { sha256 } }` entries. Every digest is indexed for lookup.
- `predicate.kind`: free-form dotted string (`git.commit`, `github.pr`, `github.issue`, `github.comment`, `linear.comment`, etc.).
- `predicate.actor.principal`: namespaced identity of the signer:
  - `github:<username>` — verified against `https://github.com/<username>.keys` and GitHub SSH signing keys.
  - `ssh:<sha256-fingerprint>` — self-certifying; verified directly against the signing public key.
- `predicate.aliasOf`: optional 64-hex blind key of a prior artifact this artifact supersedes (amend, rebase, cherry-pick, squash).

## 3. DSSE Envelope & Signing

The in-toto Statement is wrapped in a standard [DSSE](https://github.com/secure-systems-lab/dsse) envelope:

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

The signed bytes follow DSSE Pre-Authentication Encoding (PAE):

```
PAE(payloadType, payloadBytes) =
  "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payloadBytes) + " " + payloadBytes
```

For SSH signing, `signature_bytes` is the armored OpenSSH `SSHSIG` output of `ssh-keygen -Y sign -n agent-ledger` over the PAE bytes. Additional signature formats (minisign, PGP, Sigstore Fulcio/OIDC) fit into `signatures[]` without changing the envelope or API.

Each entry's immutable content ID is `lowercase_hex(SHA-256(canonical_json(dsse_envelope)))`.

## 4. Public HTTP API (Rekor-shaped)

- `POST /api/v1/log/entries` — Submit a DSSE envelope (or `{ "entries": [...] }`). Server verifies DSSE signature + principal key ownership, archives raw JSON immutably in R2 (`v1/entries/<id>.json`), and indexes in Durable Object SQLite.
- `GET /api/v1/log/entries/:id` — Fetch a single DSSE entry by content hash.
- `POST /api/v1/index/retrieve` — Query by `{ "hashes": [...] }` (batch up to 100, follows `aliasOf` chains) or `{ "session"?, "principal"?, "name"?, "kind"?, "limit"? }`.
- `GET /api/v1/log/recent` — Global recent stream (`?limit=50&kind=...`).
- `GET /` — Public web explorer with client-side SHA-256 lookup hashing.
