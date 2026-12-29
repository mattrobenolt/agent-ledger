# Colophon for Claude Code

Claude Code plugin that attributes commits and GitHub actions to the active Claude session and annotates read-only PR/issue/commit output with signed provenance.

## Install

1. Install the Colophon shims into the default shim directory (requires Python 3 and a configured SSH signing key — run `uv run colo doctor` to verify):

   ```sh
   uv run colo install --bin-dir ~/.local/share/colophon/shims
   ```

   If you keep shims somewhere else, export `COLOPHON_SHIM_DIR` to that absolute path before starting Claude Code.

2. Load the plugin from this directory:

   ```sh
   claude --plugin-dir /path/to/agent-ledger/extensions/claude
   ```

   Alternatively, install `extensions/claude` through your Claude Code plugin marketplace or settings. The standard plugin layout is discovered automatically: `.claude-plugin/plugin.json`, `hooks/hooks.json`, and `skills/colophon/SKILL.md`.

3. Start or restart Claude Code. The `SessionStart` hook runs on `startup`, `resume`, `clear`, and `compact` and writes the session environment into `$CLAUDE_ENV_FILE`, which Claude Code sources for Bash tool calls.

## What it does

- **`hooks/session-start.sh`** (`SessionStart`): reads `session_id` from the hook JSON on stdin and appends exports to `$CLAUDE_ENV_FILE`:
  - `COLOPHON_AGENT=claude`
  - `COLOPHON_SESSION_ID=<session_id>`
  - `COLOPHON_SHIM_DIR=<shim dir>` and `PATH=<shim dir>:$PATH` (default shim dir is `~/.local/share/colophon/shims`, overridable with `COLOPHON_SHIM_DIR`)
  - Compatibility aliases (`AI_AGENT=claude`, `CLAUDE_SESSION_ID=<session_id>`) so the current Colophon client-side context detection attributes work to the Claude session.
- **`git` / `gh` shims**: with `COLOPHON_SESSION_ID` set, commit/merge/rebase/cherry-pick and `gh pr`/`gh issue` write commands record signed, sealed DSSE attestations in the local outbox and sync them in the background.
- **`hooks/post-bash.py`** (`PostToolUse`, matcher `Bash`): when read-only `gh pr/issue view`/`diff`/`checks` or `git show/log` output contains GitHub PR/issue URLs, it runs `colo who <url> --json` and returns `hookSpecificOutput.additionalContext` with a `[colophon]` provenance note. It never mutates tool stdout and fails open (missing `colo`, no matches, bad JSON, or timeouts produce no output).
- **`skills/colophon/SKILL.md`**: teaches Claude how to use `colo who`, `colo inspect`, `colo git log`, `colo git blame`, and how to follow `local transcript:` links into local JSONL session logs.

## Verify

- In a Claude Code session, ask Claude to run `printf '%s\n' "$COLOPHON_SESSION_ID" "$(command -v git)"` — the session ID should be set and `git` should resolve inside the shim directory.
- Run `uv run colo status` to confirm the active context (`agent=claude`) and shim resolution.
- Run `gh pr view <pr>` or `git show <commit>`; when provenance exists, a `[colophon]` note is added to Claude's context after the tool result.
- Run `uv run colo who <ref>` or `uv run colo git log -n 10` to query provenance directly.

## Environment

| Variable               | Purpose                                                                   |
| ---------------------- | ------------------------------------------------------------------------- |
| `COLOPHON_SHIM_DIR`    | Override the shim directory (default `~/.local/share/colophon/shims`).    |
| `COLOPHON_REMOTE`      | Remote ledger URL, or `off`/empty for local-only operation.               |
| `COLOPHON_SIGNING_KEY` | SSH signing key path (otherwise git `user.signingkey` / default key).     |
| `COLOPHON_SEAL`        | Set to `0` to disable age sealing (default on).                           |
| `COLOPHON_COLO_BIN`    | Optional explicit path to the `colo` executable for the PostToolUse hook. |

See the repository [README](../../README.md), [SPEC.md](../../SPEC.md), and [THREAT_MODEL.md](../../THREAT_MODEL.md) for protocol and security details.
