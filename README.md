# agent-ledger

Public, blind-indexed, DSSE / in-toto v1 attribution ledger for AI agent sessions.

See [SPEC.md](SPEC.md) for the protocol specification and [THREAT_MODEL.md](THREAT_MODEL.md) for privacy and security boundaries.

## Layout

- `src/agent_ledger/` — Python CLI, `git` and `gh` fast-path shims, local SQLite WAL ledger, DSSE SSH signer/verifier, sync client, and local reference server.
- `worker/` — Cloudflare Worker (Durable Object SQLite index + R2 immutable DSSE archive + pure WebCrypto `SSHSIG` verifier + public web explorer).
- `flake.nix`, `.envrc`, `Justfile` — Nix devShell (`just`, `nodejs`, `openssh`, `python3`, `ruff`, `sqlite`, `ty`, `uv`, `wrangler`).

## Usage

```sh
# Lint, format-check, typecheck, and run all tests
just check

# Run all tests only (Python shims/sync + Worker WebCrypto DSSE verification)
just test

# Install git, gh, and agent-ledger shims into ~/.pi/agent/bin
just install

# Record any tool-agnostic artifact
agent-ledger attest linear:comment:lin-999 --kind linear.comment

# Sign pending local artifacts with your SSH key and publish to a public ledger
agent-ledger sync --remote http://127.0.0.1:8787

# Resolve attribution locally or from a public ledger
agent-ledger who HEAD --remote http://127.0.0.1:8787
agent-ledger who linear:comment:lin-999 --remote http://127.0.0.1:8787
agent-ledger blame path/to/file.py --remote http://127.0.0.1:8787

# Run the local reference server or Cloudflare Worker locally
just serve
just worker-dev
```
