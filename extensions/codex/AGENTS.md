# Colophon provenance

This environment is instrumented with Colophon. When you run through `codex-colo`, your `git` commits/merges/rebases and `gh` PR/issue write actions are automatically signed and recorded as Colophon attestations.

## Looking up provenance

- `colo who <ref>` — look up provenance for a commit SHA/ref, GitHub PR or issue URL, `owner/repo#num`, subject URI, or 64-hex digest. Add `--json` for structured records, `--raw` for the raw DSSE envelope and statement, or `--remote-only` to bypass the local cache.
- `colo inspect <entry-id-or-file>` — deeply enrich one entry locally (signer identity, matching git commit, session metadata).
- `colo git log [-n N]` — git log annotated with `[agent:<session>]` / `[agent:sealed]` tags (`--json` for full records).
- `colo git blame <file> [-L START,END] [revision]` — line-level blame annotated with the same agent tags (`--json` for full records).
- `colo status` / `colo doctor` — check the active session context, cache, signing key, and remote.

Each `--json` record reports `verified`, `sealed`, `session`, `ts`, `local.github`, `local.pi_session_file`, and `related` entries. A `verified` signature only proves the signer key made the claim: bind it to the artifact's author via `local.github.author` / `author_key_verified` (or the git commit signer), and present conflicting signers separately. Sealed records only reveal `session` after local unsealing with the owner key.

If a record links a `local transcript:` / `local.pi_session_file` JSONL path, confirm it exists, read the first lines for session metadata (`cwd`, model, start time), and search for the relevant messages or tool calls rather than dumping the entire log. If no transcript is available, say so — the session may have run on another machine or be sealed. Never guess or fabricate session contents.
