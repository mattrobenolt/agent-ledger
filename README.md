# agent-ledger

Public, blind-indexed, DSSE / in-toto v1 attribution ledger for AI agent sessions.

See [SPEC.md](SPEC.md) for the protocol specification.

## Layout

- `src/agent_ledger/` — Python CLI, `git` and `gh` fast-path shims, local SQLite WAL ledger, DSSE SSH signer/verifier, sync client, and local reference server.
- `worker/` — Cloudflare Worker (Durable Object SQLite index + R2 immutable DSSE archive + pure WebCrypto `SSHSIG` verifier + public web explorer).
- `flake.nix`, `.envrc`, `Justfile` — Nix devShell (`just`, `nodejs`, `openssh`, `python3`, `sqlite`, `wrangler`).

## Usage

```sh
# Run all tests (Python shims/sync + Worker WebCrypto DSSE verification)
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
