"""Linear artifact module: URL/URI parsing and optional GraphQL enrichment via LINEAR_API_KEY."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, Any

from colophon.core.spec import subject_hash

if TYPE_CHECKING:
    import click

name: str = "linear"
local_key: str = "linear"
cli_group: click.Group | None = None

_LINEAR_URL_RE = re.compile(
    r"^https?://linear\.app/(?P<workspace>[^/\s]+)/issue/(?P<key>[A-Za-z][A-Za-z0-9]*-\d+)(?:/[^#\s]*)?(?:#comment-(?P<comment>[0-9a-f-]+))?$",
    re.IGNORECASE,
)
_LINEAR_URI_RE = re.compile(r"^linear:(?P<kind>uuid|issue|comment):(?P<id>[^\s]+)$")

_ISSUE_QUERY = """
query IssueByKey($id: String!) {
  issue(id: $id) {
    id
    identifier
    title
    url
    state { name }
  }
}
"""


def _fetch_linear_issue(issue_id_or_key: str) -> dict[str, Any] | None:
    api_key = os.environ.get("LINEAR_API_KEY", "").strip()
    if not api_key:
        return None
    body = json.dumps({"query": _ISSUE_QUERY, "variables": {"id": issue_id_or_key}}).encode("utf-8")
    req = urllib.request.Request(
        "https://api.linear.app/graphql",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": api_key,
            "User-Agent": "colophon/0.1",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except OSError, urllib.error.URLError, ValueError:
        return None
    issue = (payload.get("data") or {}).get("issue")
    if not isinstance(issue, dict) or not issue.get("id"):
        return None
    state = issue.get("state")
    return {
        "uuid": issue["id"],
        "identifier": issue.get("identifier"),
        "title": issue.get("title"),
        "state": state.get("name") if isinstance(state, dict) else None,
        "url": issue.get("url"),
    }


def parse_target(target: str) -> tuple[list[str], dict[str, Any] | None]:
    stripped = target.strip()

    if m := _LINEAR_URL_RE.match(stripped):
        key = m.group("key").upper()
        comment_id = m.group("comment")
        hashes: list[str] = []
        if comment_id:
            hashes.append(subject_hash(f"linear:comment:{comment_id}"))
            return hashes, {
                "workspace": m.group("workspace"),
                "identifier": key,
                "comment": comment_id,
            }
        hashes.append(subject_hash(f"linear:issue:{key}"))
        info = _fetch_linear_issue(key)
        if info and info.get("uuid"):
            uuid_hash = subject_hash(f"linear:uuid:{info['uuid']}")
            if uuid_hash not in hashes:
                hashes.insert(0, uuid_hash)
            return hashes, info
        return hashes, {"workspace": m.group("workspace"), "identifier": key, "url": stripped}

    if m := _LINEAR_URI_RE.match(stripped):
        kind = m.group("kind")
        ident = m.group("id")
        hashes = [subject_hash(stripped)]
        if kind in ("uuid", "issue"):
            info = _fetch_linear_issue(ident)
            if info:
                if info.get("uuid"):
                    uh = subject_hash(f"linear:uuid:{info['uuid']}")
                    if uh not in hashes:
                        hashes.insert(0, uh)
                if info.get("identifier"):
                    kh = subject_hash(f"linear:issue:{info['identifier']}")
                    if kh not in hashes:
                        hashes.append(kh)
                return hashes, info
        return hashes, None

    return [], None


def reverse_match(target_hashes: set[str], *, search_dirs: list[str]) -> dict[str, Any] | None:
    del target_hashes, search_dirs
    return None


def decorate_local(info: dict[str, Any], *, pubkey_line: str | None) -> dict[str, Any]:
    del pubkey_line
    return dict(info)
