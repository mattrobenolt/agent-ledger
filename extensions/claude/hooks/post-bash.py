#!/usr/bin/env python3
"""Colophon PostToolUse hook for Claude Code (Bash matcher).

For read-only `gh pr/issue view` or `git show/log` output containing GitHub URLs,
look up provenance with `colo who <url> --json` and return an additionalContext
note for the model. Never mutates tool output; fails open silently.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

GH_URL_RE = re.compile(r"https?://github\.com/[^/\s]+/[^/\s]+/(?:pull|issues)/\d+")
READ_CMD_RE = re.compile(r"\b(?:gh\s+(?:pr|issue)\s+(?:view|diff|checks)|git\s+(?:show|log))\b")
COLO_TIMEOUT_SECONDS = 6
MAX_URLS = 2
MAX_RECORDS_PER_URL = 3


def _collect_text(value: object) -> list[str]:
    """Flatten the various hook tool_response shapes into plain text chunks."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        chunks: list[str] = []
        for item in value:
            if isinstance(item, str):
                chunks.append(item)
            elif isinstance(item, dict) and item.get("type") in (None, "text"):
                text = item.get("text")
                if isinstance(text, str):
                    chunks.append(text)
                else:
                    chunks.extend(_collect_text(item))
            else:
                chunks.extend(_collect_text(item))
        return chunks
    if isinstance(value, dict):
        chunks = []
        for key in ("stdout", "stderr", "output", "text", "content", "result", "body"):
            if key in value:
                chunks.extend(_collect_text(value[key]))
        return chunks
    return []


def _response_text(data: dict[str, Any]) -> str:
    chunks: list[str] = []
    for key in (
        "tool_response",
        "tool_result",
        "tool_output",
        "result",
        "output",
        "stdout",
        "stderr",
    ):
        if key in data:
            chunks.extend(_collect_text(data[key]))
    return "\n".join(chunks)


def _is_error_response(data: dict[str, Any]) -> bool:
    if data.get("is_error") is True:
        return True
    for key in ("tool_response", "tool_result", "tool_result_data"):
        value = data.get(key)
        if isinstance(value, dict) and value.get("is_error") is True:
            return True
    return False


def _resolve_colo() -> str | None:
    override = os.environ.get("COLOPHON_COLO_BIN")
    if override:
        override_path = Path(override).expanduser()
        if override_path.is_file() and os.access(override_path, os.X_OK):
            return str(override_path)
        found = shutil.which(override)
        if found:
            return found

    shim_dir = os.environ.get("COLOPHON_SHIM_DIR")
    if shim_dir:
        candidate = Path(shim_dir).expanduser() / "colo"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)

    found = shutil.which("colo")
    if found:
        return found

    candidate = Path.home() / ".local" / "share" / "colophon" / "shims" / "colo"
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def _lookup_records(colo_bin: str, url: str) -> list[dict[str, Any]]:
    try:
        res = subprocess.run(
            [colo_bin, "who", url, "--json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COLO_TIMEOUT_SECONDS,
            check=False,
        )
    except OSError, subprocess.SubprocessError:
        return []
    if res.returncode != 0:
        return []
    try:
        parsed = json.loads(res.stdout)
    except TypeError, ValueError:
        return []
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _format_record(record: dict[str, Any]) -> str:
    local = _as_dict(record.get("local"))
    unsealed = _as_dict(local.get("unsealed"))
    ext = _as_dict(record.get("ext"))

    agent = unsealed.get("agent") or ext.get("agent") or "agent"
    model = unsealed.get("model") or ext.get("model")
    model_suffix = f" ({model})" if model else ""
    session = record.get("session") or "sealed"

    line = (
        f"  - verified={str(bool(record.get('verified'))).lower()} "
        f"sealed={str(bool(record.get('sealed'))).lower()} "
        f"actor={agent}{model_suffix} session={session} ts={record.get('ts')}"
    )

    github = _as_dict(local.get("github"))
    author = github.get("author")
    if author:
        verified_marker = " (key verified)" if github.get("author_key_verified") else ""
        line += f" · github=@{author}{verified_marker}"
    return line


def _transcript_path(record: dict[str, Any]) -> str | None:
    local = _as_dict(record.get("local"))
    path = local.get("pi_session_file")
    if not path:
        pi = _as_dict(local.get("pi"))
        path = pi.get("file")
    if isinstance(path, str) and path:
        return path
    return None


def _format_annotation(url: str, records: list[dict[str, Any]]) -> str:
    lines = [f"\n[colophon] Provenance detected for {url}:"]
    for record in records[:MAX_RECORDS_PER_URL]:
        lines.append(_format_record(record))
        transcript = _transcript_path(record)
        if transcript:
            lines.append(f"    local transcript: {transcript}")
    return "\n".join(lines)


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return 0
        data = json.loads(raw)
        if not isinstance(data, dict):
            return 0

        tool_name = data.get("tool_name")
        if isinstance(tool_name, str) and tool_name and tool_name.lower() != "bash":
            return 0

        tool_input = data.get("tool_input")
        if isinstance(tool_input, dict):
            command = tool_input.get("command")
        elif isinstance(tool_input, str):
            command = tool_input
        else:
            command = ""
        if not isinstance(command, str) or not READ_CMD_RE.search(command):
            return 0
        if _is_error_response(data):
            return 0

        text = _response_text(data)
        if not text:
            return 0

        urls = list(dict.fromkeys(GH_URL_RE.findall(text)))[:MAX_URLS]
        if not urls:
            return 0

        colo_bin = _resolve_colo()
        if not colo_bin:
            return 0

        annotations: list[str] = []
        for url in urls:
            records = _lookup_records(colo_bin, url)
            if records:
                annotations.append(_format_annotation(url, records))
        if not annotations:
            return 0

        payload = {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": "\n".join(annotations),
            }
        }
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()
    except Exception:
        # Fail open: provenance enrichment must never break a tool call.
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
