# Colophon for Codex

Run Codex through `bin/codex-colo` to attribute git commits and GitHub actions to the current Codex session, and let Codex inspect provenance with `colo who` / `colo git log`.

## Install

1. Install the Colophon shims into the default shim directory (requires Python 3 and a configured SSH signing key — run `uv run colo doctor` to verify):

   ```sh
   uv run colo install --bin-dir ~/.local/share/colophon/shims
   ```

   If your shims live elsewhere, export `COLOPHON_SHIM_DIR=/absolute/path/to/shims`.

2. Put `codex-colo` on your `PATH`:

   ```sh
   ln -s /path/to/agent-ledger/extensions/codex/bin/codex-colo ~/.local/bin/codex-colo
   ```

3. Launch Codex with `codex-colo` instead of `codex` (optionally alias it):

   ```sh
   codex-colo
   # or: alias codex='codex-colo'
   ```

## What it does

`codex-colo` is a thin POSIX `sh` wrapper that:

- Exports `COLOPHON_AGENT=codex`.
- Maps `CODEX_THREAD_ID` (preferred) or `CODEX_SESSION_ID` to `COLOPHON_SESSION_ID`; when neither is set, generates a fresh UUIDv4 per run (Python 3 stdlib, with `uuidgen` and `/proc/sys/kernel/random/uuid` fallbacks).
- Prepends `${COLOPHON_SHIM_DIR:-~/.local/share/colophon/shims}` to `PATH` so Colophon's `git`, `gh`, and `colo` shims take effect inside Codex.
- Exports compatibility aliases (`AGENT_SESSION_ID`, `AI_AGENT=codex`) for Colophon's current client-side context detection, then `exec`s `codex "$@"` so arguments, exit codes, and signals pass through unchanged.

With a session ID present, Colophon's `git` and `gh` shims capture commits, merges, rebases, cherry-picks, reverts, and `gh` PR/issue create/comment/review/merge actions as signed, sealed DSSE attestations in the local outbox, syncing them in the background.

If `CODEX_THREAD_ID` is not already exported by your Codex launcher, each `codex-colo` invocation gets its own UUIDv4 session ID; all work in that run shares it. Set `CODEX_THREAD_ID` (or `CODEX_SESSION_ID`) before launching if you want to pin or resume a known session ID.

## Agent instructions

Append [AGENTS.md](./AGENTS.md) to your project's `AGENTS.md` or to `~/.codex/AGENTS.md` so Codex knows to query and interpret provenance:

- `colo who <ref>` for commits, PR/issue URLs, `owner/repo#num`, and digests
- `colo inspect <entry-id-or-file>`
- `colo git log` and `colo git blame`
- How to interpret `verified`, `sealed`, and `local.pi_session_file` transcript links

## Verify

Inside a `codex-colo` session, ask Codex to run:

```sh
env | grep '^COLOPHON_\|^AGENT_SESSION_ID'
command -v git
uv run colo status
```

Make a commit through Codex, then from your shell run:

```sh
uv run colo who HEAD --json
uv run colo git log -n 5
```

The commit record should carry your Codex session ID and show `[agent:<suffix>]` in `colo git log`.

## Environment

| Variable                               | Purpose                                                                |
| -------------------------------------- | ---------------------------------------------------------------------- |
| `COLOPHON_SHIM_DIR`                    | Override the shim directory (default `~/.local/share/colophon/shims`). |
| `CODEX_THREAD_ID` / `CODEX_SESSION_ID` | Session ID mapped to `COLOPHON_SESSION_ID`.                            |
| `COLOPHON_REMOTE`                      | Remote ledger URL, or `off`/empty for local-only operation.            |
| `COLOPHON_SIGNING_KEY`                 | SSH signing key path (otherwise git `user.signingkey` / default key).  |
| `COLOPHON_SEAL`                        | Set to `0` to disable age sealing (default on).                        |

See the repository [README](../../README.md), [SPEC.md](../../SPEC.md), and [THREAT_MODEL.md](../../THREAT_MODEL.md) for protocol and security details.
