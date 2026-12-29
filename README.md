# Colophon

Cryptographic provenance for AI-authored work. No bot accounts, no commit-message clutter, no private repo leaks.

> _"Wait, were those my PRs? lol"_
> _"Yep, both yours — authored by `mattrobenolt`, opened Dec 14 and Dec 15."_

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
  "predicateType": "https://github.com/mattrobenolt/colophon/provenance/v1",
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

## Getting started

Requires [`uv`](https://docs.astral.sh/uv/) (Python 3.14+) and an SSH signing key (`ssh-ed25519`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, or RSA >= 3072-bit) configured in `git config user.signingkey` or `~/.ssh/`.

Try it immediately without installing:

```sh
# Check live provenance on this repository
uvx --from "git+https://github.com/mattrobenolt/colophon#subdirectory=cli" colo who mattrobenolt/colophon#3 --public
uvx --from "git+https://github.com/mattrobenolt/colophon#subdirectory=cli" colo who https://github.com/mattrobenolt/colophon/commit/ecd3d5d --public
```

Install `colo` globally via `uv`:

```sh
uv tool install "git+https://github.com/mattrobenolt/colophon#subdirectory=cli"
colo doctor
```

### Automatic capture via shims

Install write-only `git` and `gh` shims into a directory on your agent's `PATH` (for example `~/.local/share/colophon/shims` or `~/.pi/agent/bin`):

```sh
colo install --bin-dir ~/.local/share/colophon/shims
export PATH="$HOME/.local/share/colophon/shims:$PATH"
```

Human shells have no agent session variable set, so the shims `exec` the real `git` and `gh` binaries directly in ~2 ms. Inside an agent session (`COLOPHON_SESSION_ID`, `PI_SESSION_ID`, `CLAUDE_SESSION_ID`, or `AGENT_SESSION_ID`), write commands (`git commit`, `rebase`, `cherry-pick`, `gh pr create`, `gh issue create`, `gh pr merge`) are automatically `age`-sealed, DSSE-signed, cached locally, and synced in the background.

Remove the shims cleanly at any time:

```sh
colo uninstall --bin-dir ~/.local/share/colophon/shims
```

### Everyday commands

Every command supports `--json` for agent and script consumption.

```sh
# Look up provenance for a commit, PR, issue, comment, or opaque URI
colo who HEAD
colo who mattrobenolt/colophon#3
colo who mattrobenolt/colophon#3 --public   # see only what an external viewer sees
colo who mattrobenolt/colophon#3 --raw      # raw DSSE envelope + decoded statement

# Enriched git views (leaves real git log/blame untouched)
colo git log -n 15
colo git blame src/colophon/cli.py -L 1,25
colo git show HEAD

# Inspect a raw entry ID or list everything a session touched
colo inspect <entry-id>
colo session <session-id-prefix-or-suffix>
colo verify <entry-id> --github-user mattrobenolt

# Record any custom or non-git artifact
colo attest linear:uuid:9f3c...
```

### Configuration

Settings live in `~/.config/colophon/config.toml` (managed via `colo config set <key> <value>` or `/colophon` in pi) and can be overridden per command with environment variables:

- `public_meta = true` (`COLOPHON_PUBLIC_META=1`): opt into publishing module-defined public metadata in `predicate.ext` while keeping `session` `age`-sealed (each harness module chooses what it exposes; for example, the `pi` module exposes `agent` and `model`).
- `seal = false` (`COLOPHON_SEAL=0`): publish `session` in plaintext instead of `age`-sealing (enables remote `colo session <id>` lookup across machines).
- `remote = "<url|off>"` (`COLOPHON_REMOTE`): point at a self-hosted Worker or disable remote sync (`off`).
- `signing_key = "<path>"` (`COLOPHON_SIGNING_KEY`): override `git config user.signingkey`.
- `COLOPHON_NAMESPACE_KEY=<secret>`: key subject hashes with `HMAC-SHA256` for private namespaces.

### Integrations

- **GitHub browser extension** (`extensions/browser/`): load unpacked in Chrome (`chrome://extensions`) or Firefox (`about:debugging`) to show verified agent badges on PRs, issues, comments, and commits.
- **pi extension** (`.pi/extensions/colophon.ts`): exports `COLOPHON_AGENT`/`COLOPHON_SESSION_ID`, injects shims, attests `github_pr`/`github_issue`/`github_review` writes, and passively annotates `gh`/`git` and GitHub-tool read results with `[colophon]` provenance and local `.jsonl` transcript links.
- **Claude Code plugin** (`extensions/claude/`): `SessionStart` + `PostToolUse` hooks and `SKILL.md`.
- **Codex wrapper** (`extensions/codex/`): `codex-colo` launcher and `AGENTS.md` snippet.

## Protocol and security

Colophon uses standard DSSE PAE, in-toto Statement v1, OpenSSH `SSHSIG`, FIPS 204 `ML-DSA-87` / `ML-DSA-65`, and optional `age` sealing. The Worker enforces a CNSA 2.0-aligned algorithm floor (`ML-DSA-87`, `ML-DSA-65`, `ecdsa-sha2-nistp521`, `ecdsa-sha2-nistp384`, `ssh-ed25519`, and `rsa-sha2-512`/`256` at 3072 bits or larger; P-256 and RSA under 3072 bits are rejected).

A valid signature proves only that a key made a claim. Clients verify key ownership against the artifact's actual author, reject transplanted `age` ciphertexts, and traverse `relations[]` strictly within the same signer. Shims write to a local SQLite outbox (`~/.local/state/colophon/cache.db`) and sync asynchronously in the background so offline work never stalls.

See [docs/SPEC.md](docs/SPEC.md) for the wire protocol and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full threat model.

## Repository layout

- `docs/` — protocol specification (`SPEC.md`), threat model (`THREAT_MODEL.md`), and diagrams.
- `cli/` — Python `colo` CLI and prototype `git`/`gh` shims (`uv` + `click` + `rich` + `pyrage`).
- `worker/` — Cloudflare Worker service (`LedgerDO` SQLite index, R2 immutable archive, WebCrypto verifier, interactive demo UI).
- `action/` — reusable GitHub Action verifier for PRs and issues.
- `extensions/` — integrations for Chrome/Firefox (`browser/`), Claude Code (`claude/`), and Codex (`codex/`).
- `.pi/extensions/` — local pi extension for dogfooding.
- `nix/` — Nix package derivation (`packages.default`, `overlays.default`).

## Development

```sh
just check       # lint, format checks, type checks, pytest, worker WebCrypto tests
just lint        # run every linter and format check
just fmt         # format all supported languages
just worker-dev  # run the Cloudflare Worker locally with wrangler
just serve       # run the local Python reference server
nix build        # build the standalone colo Nix package
```
