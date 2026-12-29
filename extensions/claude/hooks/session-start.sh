#!/bin/sh
# Colophon SessionStart hook for Claude Code.
#
# Reads the SessionStart hook payload from stdin and persists Colophon's session
# environment into $CLAUDE_ENV_FILE, so every Bash tool call in this session can
# activate the git/gh shims and attribute work to this Claude session.
#
# Fail-open: missing input or errors exit 0 without disrupting session startup.

set -u

env_file="${CLAUDE_ENV_FILE:-}"
if [ -z "$env_file" ]; then
  exit 0
fi

payload=$(cat 2>/dev/null || true)

# Extract session_id with Python 3 stdlib (zero third-party dependencies).
session_id=""
if command -v python3 >/dev/null 2>&1; then
  session_id=$(printf '%s' "$payload" | python3 -c '
import json, re, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
sid = data.get("session_id") if isinstance(data, dict) else None
if isinstance(sid, str):
    sid = sid.strip()
    if re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", sid):
        sys.stdout.write(sid)
' 2>/dev/null || true)
fi

# Resolve the shim directory: $COLOPHON_SHIM_DIR, else $XDG_DATA_HOME/colophon/shims (~/.local/share/colophon/shims).
if [ -n "${COLOPHON_SHIM_DIR:-}" ]; then
  shim_dir="$COLOPHON_SHIM_DIR"
elif [ -n "${XDG_DATA_HOME:-}" ]; then
  shim_dir="$XDG_DATA_HOME/colophon/shims"
elif [ -n "${HOME:-}" ]; then
  shim_dir="$HOME/.local/share/colophon/shims"
else
  shim_dir=""
fi
# Match a literal "~/" prefix from configuration rather than expanding it.
# shellcheck disable=SC2088
case "$shim_dir" in
  "~") shim_dir="${HOME:-}" ;;
  "~/"*) shim_dir="${HOME:-}/${shim_dir#\~/}" ;;
esac

# Emit a value for `export`/sourcing: plain when safe, single-quoted otherwise.
sq() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}
shell_value() {
  case "$1" in
    *[!A-Za-z0-9._:/+@,-]*) sq "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

{
  printf 'export COLOPHON_AGENT=claude\n'
  printf 'export AI_AGENT=claude\n'
  # Clear any inherited outer-agent session variables so this Claude session wins.
  printf 'unset PI_SESSION_ID AGENT_SESSION_ID\n'
  if [ -n "$session_id" ]; then
    # session_id is validated to [A-Za-z0-9._:-] above, so it is safe unquoted.
    printf 'export COLOPHON_SESSION_ID=%s\n' "$session_id"
    # Compatibility alias for Colophon's current client-side context detection.
    printf 'export CLAUDE_SESSION_ID=%s\n' "$session_id"
  fi
  if [ -n "$shim_dir" ]; then
    shim_v=$(shell_value "$shim_dir")
    printf 'export COLOPHON_SHIM_DIR=%s\n' "$shim_v"
    # Emit a literal "$PATH" reference for the sourced env file.
    # shellcheck disable=SC2016
    printf 'export PATH=%s:"$PATH"\n' "$shim_v"
  fi
} >>"$env_file" 2>/dev/null || true

exit 0
