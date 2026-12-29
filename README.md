# Colophon

Cryptographic provenance for AI-authored work. No bot accounts, no commit-message clutter, no private repo leaks.

> *"Wait, were those my PRs? lol"*
> *"Yep, both yours — authored by `mattrobenolt`, opened Dec 14 and Dec 15."*

When you run coding agents in parallel, everything they ship lands under your personal identity: commits, pull requests, GitHub issues, review comments, Linear tickets. Two days later:

- You look at an open PR or issue and have no idea which agent session created it or why.
- Coworkers and triage bots assume you hold the context because GitHub lists you as the author.
- An issue an agent filed gets fixed, and nothing can wake the session that cared about it.
- Squash merges, rebases, and amends sever branch-name heuristics.

GitHub Apps do not solve this. Managing separate bot identities and shell credentials for ephemeral agents is operational pain, and GitHub actively fights multi-identity patterns. Commit trailers pollute external OSS history and miss PRs or Linear entirely. `git-notes` do not push by default and disappear in GitHub's UI.

Colophon is a lookup-only public provenance store built on DSSE and in-toto Statement v1, paired with contextual client-side enrichment.

![Colophon: one opaque DSSE record enriched differently by each viewer](docs/vision.svg)

[Interactive live demo at https://colophon.m-a8f.workers.dev](https://colophon.m-a8f.workers.dev)

## The idea

A colophon is the printer's mark at the back of a book stating how and where it was made.

Colophon stores only signed, opaque claims. The server never sees repository names, commit messages, issue titles, or usernames, and exposes no public activity feed:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicateType": "https://colophon.dev/provenance/v1",
  "subject": [
    {
      "name": "primary",
      "digest": {
        "sha256": "7d3a4083bfd7c4c17ca7ddbe572d3113f5d4d923efc37bcaf6fb763216c503ee"
      }
    }
  ],
  "predicate": {
    "session": "01a2bf3f-f5c0-7641-ac7d-ec921a290520",
    "ts": "2026-12-29T03:57:55Z"
  }
}
```

That statement is wrapped in a standard DSSE envelope, signed with your existing SSH key (or post-quantum ML-DSA-87), and indexed strictly by exact subject digest (`SHA-256`, or org-scoped `HMAC-SHA256` for private namespaces).

## One record, three views

Enrichment happens on the client using whatever context the viewer already has permission to see.

1. A stranger cannot browse a firehose (`GET /api/v1/log/recent` returns `404`), cannot list entries by signer, and learns nothing without already holding an artifact identifier.
2. A colleague, CI job, or GitHub browser extension already has the commit SHA or PR URL and `@author`. It hashes the ref, pulls the DSSE entry, checks the signing key against `github.com/<author>.keys` and `ssh_signing_keys`, and renders a verified agent badge. Typed `relations[]` (`amended_from`, `rebased_from`, `squashed_from`) keep provenance intact across rewrites and GitHub squash merges.
3. You and your agents resolve the `session` GUID (or unseal it locally with `age` using your SSH key) straight back to the transcript, model, and working directory. When an issue closes, you can wake the exact session that filed it.

## Tool-agnostic by design

A subject is any canonical URI:

- `git:commit:<sha>` (with `hint:patch` for rebase survival)
- `github:pr:<owner>/<repo>#<num>`, `github:issue:...`, `github:node:<graphql-id>`
- `linear:uuid:<uuid>`, `linear:comment:<id>`
- `slack:thread:<id>`, `sentry:issue:<id>`, or any internal tool you build

Tools can speak the single-endpoint DSSE API natively (`POST /api/v1/log/entries`), or adopt Colophon with zero agent cooperation through thin `PATH` shims (`git`, `gh`) that activate only when an agent session environment variable is set. Human shells pass straight through untouched.

## Working POC

The service runs live at [https://colophon.m-a8f.workers.dev](https://colophon.m-a8f.workers.dev) on Cloudflare Workers (Durable Object SQLite index + immutable R2 archive) and is dogfooded on this repository.

```sh
# Raw record held by the public server (no repo, title, or username):
uv run colo who https://github.com/mattrobenolt/agent-ledger/pull/1 --remote-only --raw

# Enriched locally with gh CLI, GitHub SSH key verification, and local pi session:
uv run colo who https://github.com/mattrobenolt/agent-ledger/pull/1 --remote-only
# https://github.com/mattrobenolt/agent-ledger/pull/1  [remote, verified]
#   session: 01a2bf3f-f5c0-7641-ac7d-ec921a290520
#   signer:  SHA256:y5h8gnhTKT/qY8VCQ2JXwpxYb7eDbZ8S2XD1nHxjmpU
#   pi log:  ~/.pi/agent/sessions/..._01a2bf3f-f5c0-7641-ac7d-ec921a290520.jsonl
#   github:  mattrobenolt/agent-ledger#1 [MERGED] @mattrobenolt (key verified)

# Survives GitHub squash merges via client-side same-signer relations[]:
uv run colo who 17da8f2ad7 --remote-only
#   git:     mattrobenolt/agent-ledger 17da8f2ad7 feat: add GitHub enrichment (#1)
#   via squashed_from: entry=abe6ca32b7 session=01a2bf3f

# Line-level agent blame in one batched lookup:
uv run colo blame src/colophon/cli.py -L 1,20

# Seal session metadata with age so only your key can decrypt it:
uv run colo attest linear:uuid:9f3c... --seal
```

## Protocol and security

Colophon uses standard DSSE PAE, in-toto Statement v1, OpenSSH `SSHSIG`, FIPS 204 `ML-DSA-87` / `ML-DSA-65`, and optional `age` sealing. The Worker enforces a CNSA 2.0-aligned algorithm floor (`ML-DSA-87`, `ML-DSA-65`, `ecdsa-sha2-nistp521`, `ecdsa-sha2-nistp384`, `ssh-ed25519`, and `rsa-sha2-512`/`256` at 3072 bits or larger; P-256 and RSA under 3072 bits are rejected).

A valid signature proves only that a key made a claim. Clients verify key ownership against the artifact's actual author, reject transplanted `age` ciphertexts, and traverse `relations[]` strictly within the same signer. Shims write to a local SQLite outbox (`~/.local/state/colophon/cache.db`) and sync asynchronously in the background so offline work never stalls.

See [SPEC.md](SPEC.md) for the wire protocol and [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat model.

## Development

```sh
just check       # ruff lint, format check, ty typecheck, pytest, worker WebCrypto tests
just worker-dev  # run the Cloudflare Worker locally with wrangler
just serve       # run the local Python reference server
uv run colo doctor
```
