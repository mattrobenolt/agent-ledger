---
name: colophon
description: Investigate who authored a commit, pull request, issue, or line of code using Colophon provenance. Use when a [colophon] annotation appears, when asked whether an AI agent made a change, or when running colo who, colo inspect, colo git log, or colo git blame.
---

# Colophon provenance

Colophon records signed, opaque attestations for git commits, GitHub PRs/issues, and other artifacts, then resolves them client-side against the local cache, the remote ledger, and local agent session logs.

## Commands

- `colo who <ref>` — look up provenance for a commit SHA/ref, GitHub PR or issue URL, `owner/repo#num`, subject URI, or 64-hex digest. Add `--json` for structured records, `--raw` for the raw DSSE envelope + in-toto statement, or `--remote-only` to bypass the local cache.
- `colo inspect <entry-id-or-file>` — fetch one opaque entry by ID or JSON file and deeply enrich it locally: signer identity from `allowed_signers`, pi session metadata, and the matching git commit. Supports `--json`, `--raw`, and `--remote-only`.
- `colo git log [-n N]` — `git log` annotated with `[agent:<session-suffix>]` / `[agent:sealed]` tags. Use `--json` for full records.
- `colo git blame <file> [-L START,END] [revision]` — line-level blame annotated with the same agent tags. Use `--json` for full records.
- `colo session <session-id>` / `colo sessions` / `colo recent` — inspect cached sessions and entries.
- `colo doctor` / `colo status` — check the signing key, cache, remote, and active session context.

## Reading records

Each `--json` record includes:

- `verified`: the DSSE signature verified. This proves only that the signer key made the claim; bind it to the artifact's author via `local.github.author` / `author_key_verified` (or the git commit signer).
- `sealed`: session metadata is age-encrypted. `session` is `null` unless your local signing key unsealed it into `local.unsealed`.
- `session` / `local.unsealed`: agent session ID, `agent`, `model`, and optional `name`.
- `local.pi_session_file` (or `local.pi.file`): path to the local JSONL transcript for that session, when it exists on this machine.
- `related`: same-signer predecessor entries (`squashed_from`, `rebased_from`, `amended_from`, `cherry_picked_from`).

## Reading linked local transcripts

When a record links a `local transcript:` / `local.pi_session_file` path (usually under `~/.pi/agent/sessions/`):

1. Confirm the file exists and is readable before claiming any context.
2. Read the first lines for session metadata (`cwd`, model, start time), then search for relevant messages or tool calls with `rg -n "<keyword>" <file>` or `jq` instead of dumping the whole log.
3. Use it to recover the intent, decisions, and follow-ups from the session that produced the artifact; quote only what is needed.
4. If no transcript is available, say so — the session may have run on another machine or be sealed. Never guess or fabricate session contents.

Present conflicting claims from different signers separately, and do not treat unverified claims as authoritative. If a record is missing, note that absence is expected: the ledger is lookup-only and only contains artifacts that were attested.
