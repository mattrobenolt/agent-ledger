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

### Try reading live provenance (no install, no keys needed)

Requires [`uv`](https://docs.astral.sh/uv/) (Python 3.14+):

```sh
uvx --from "git+https://github.com/mattrobenolt/colophon#subdirectory=cli" colo who mattrobenolt/colophon#3 --public
uvx --from "git+https://github.com/mattrobenolt/colophon#subdirectory=cli" colo who ecd3d5dded --public
```

### Install `colo`

Via `uv`:

```sh
uv tool install "git+https://github.com/mattrobenolt/colophon#subdirectory=cli"
colo doctor
```

Or via Nix flakes (`packages.default`, `overlays.default`):

```sh
nix run github:mattrobenolt/colophon -- doctor
```

Attesting requires an SSH signing key (`ssh-ed25519`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, or RSA >= 3072-bit) configured in `git config user.signingkey` or `~/.ssh/`. On macOS with 1Password (`gpg.ssh.program = .../op-ssh-sign`), `colo doctor` detects the agent-backed key and offers to create a local native `age` X25519 seal key (`~/.config/colophon/seal.key`) so you can decrypt sealed entries across machines (`colo keys init`, `colo keys list`, `colo keys add <key>`).

### Automatic capture via shims

Install write-only `git` and `gh` shims into `~/.local/share/colophon/shims` (agent integrations for pi, Claude Code, and Codex prepend this directory to `PATH` automatically — you do not need to add it to your human shell `PATH`):

```sh
colo install
```

Or manage the package, config, recipients, and shims declaratively via the Nix home-manager module (`inputs.colophon.homeManagerModules.default`).

Inside an agent session (`COLOPHON_SESSION_ID`, `PI_SESSION_ID`, `CLAUDE_SESSION_ID`, or `AGENT_SESSION_ID`), write commands (`git commit`, `rebase`, `cherry-pick`, `gh pr create`, `gh issue create`, `gh pr merge`) are automatically `age`-sealed, DSSE-signed, cached locally, and synced in the background. Shims fail open if signing or network fails (`COLOPHON_DEBUG=1` prints errors to stderr; `colo status` shows unsynced rows, `colo sync` flushes them).

Remove the shims cleanly at any time:

```sh
colo uninstall
```

### Everyday commands

Query commands support `--json` for agent and script consumption.

```sh
# Look up provenance for a commit, PR, issue, comment, or opaque URI
colo who HEAD
colo who mattrobenolt/colophon#3
colo who mattrobenolt/colophon#3 --public   # see only what an external viewer sees
colo who mattrobenolt/colophon#3 --raw      # raw DSSE envelope + decoded statement

# Resume the originating pi, Claude Code, or Codex session in its cwd
colo open HEAD --dry-run
colo open mattrobenolt/colophon#3

# Enriched git and GitHub views (leaves real git/gh untouched)
colo git log -n 15
colo git blame cli/src/colophon/cli.py -L 1,25
colo git show HEAD
colo gh pr list
colo gh issue list

# Inspect a 12+ char entry ID, verify against GitHub keys, or list a session
colo inspect d370e000ec39 --public
colo verify d370e000ec39 --github-user mattrobenolt
colo session <session-id-prefix-or-suffix>

# Record any custom or non-git artifact (pass --session outside an agent shell)
colo attest linear:uuid:9f3c... --session my-session-id

# Inspect local cache, render a session tree, watch for closed issues/merged PRs
colo tree
colo watch --once --on-event 'echo "$COLOPHON_EVENT -> $COLOPHON_OPEN_CMD"'
colo cache info
colo cache prune --older-than 30
colo status
colo sync
colo schema statement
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
- **Neovim & Lazygit** (`extensions/neovim/`, `extensions/lazygit/`): inline blame virtual text, `:ColophonOpen`, and commit popup/resume bindings.
- **Pi Roam plugin** (`extensions/pi-roam/`): gives a Pi Roam session's shells `PI_ROAM_SESSION_ID`, `COLOPHON_AGENT=pi-roam` and the shims on `PATH`, so its agents' commits and PR/issue writes are attested. Install with `pi-roam plugin install git:github.com/mattrobenolt/colophon`.

## Protocol and security

Colophon uses standard DSSE PAE, in-toto Statement v1, OpenSSH `SSHSIG`, FIPS 204 `ML-DSA-87` / `ML-DSA-65`, and optional `age` sealing. The Worker enforces a CNSA 2.0-aligned algorithm floor (`ML-DSA-87`, `ML-DSA-65`, `ecdsa-sha2-nistp521`, `ecdsa-sha2-nistp384`, `ssh-ed25519`, and `rsa-sha2-512`/`256` at 3072 bits or larger; P-256 and RSA under 3072 bits are rejected).

A valid signature proves only that a key made a claim. Clients verify key ownership against the artifact's actual author, reject transplanted `age` ciphertexts, and traverse `relations[]` strictly within the same verified signer. Shims write to a local SQLite outbox (`~/.local/state/colo/ledger.db`) and sync asynchronously in the background so offline work never stalls. The Python CLI signs and verifies OpenSSH `SSHSIG`; the Worker also accepts native FIPS 204 `ML-DSA-65` and `ML-DSA-87` envelopes.

See [docs/SPEC.md](docs/SPEC.md) for the wire protocol and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full threat model.

## Repository layout

- `docs/` — protocol specification (`SPEC.md`), threat model (`THREAT_MODEL.md`), and diagrams.
- `cli/` — Python `colo` CLI and prototype `git`/`gh` shims (`uv` + `click` + `rich` + `pyrage`).
- `worker/` — Cloudflare Worker service (`LedgerDO` SQLite index, R2 immutable archive, WebCrypto verifier, interactive demo UI).
- `action/` — reusable GitHub Action verifier for PRs and issues.
- `extensions/` — integrations for Chrome/Firefox (`browser/`), Claude Code (`claude/`), Codex (`codex/`), and Pi Roam (`pi-roam/`, the `matt.colophon` plugin listed in the root `package.json`'s `chord.plugins`).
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
