"""Deliberate, copy-paste-friendly Rich terminal rendering for Colophon.

Design rules:
- No box borders around copyable values (no `│` characters breaking selection).
- Never truncate actionable values (paths, line numbers, entry IDs, session UUIDs).
- Omit unactionable crypto plumbing (e.g. truncated key fingerprints) from everyday views;
  keep full hashes in `colo inspect` and `colo verify`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

console = Console(highlight=False)

_PALETTE = ("cyan", "magenta", "green", "yellow", "blue", "bright_cyan", "bright_magenta")


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def short_session(sid: str) -> str:
    """Return the trailing 8 random chars (UUIDv7/v1 leading bits are timestamp)."""
    clean = sid.strip()
    return clean[-8:] if len(clean) > 8 else clean


def _session_color(sid: str) -> str:
    if not sid:
        return "dim"
    return _PALETTE[sum(ord(c) for c in sid) % len(_PALETTE)]


def _short_model(model: object) -> str:
    s = str(model or "")
    return s.rsplit("/", 1)[-1] if "/" in s else s


def _tilde_path(raw_path: str) -> str:
    home = str(Path.home())
    if raw_path == home:
        return "~"
    if raw_path.startswith(home + "/"):
        return "~" + raw_path[len(home) :]
    return raw_path


def _short_ts(ts: object) -> str:
    s = str(ts or "-")
    if "T" in s and s.endswith("Z"):
        return s.replace("T", " ")[:-1] + " UTC"
    return s


def _kv_table() -> Table:
    tbl = Table.grid(padding=(0, 2))
    tbl.add_column(style="dim", justify="right", no_wrap=True)
    tbl.add_column(overflow="fold")
    return tbl


def _describe_event(r: dict[str, Any], local: dict[str, Any]) -> str | None:
    unsealed = _as_dict(local.get("unsealed"))
    if unsealed.get("via"):
        return str(unsealed["via"])
    rel_types = [
        str(rel.get("type"))
        for rel in (r.get("relations") or [])
        if isinstance(rel, dict) and rel.get("type")
    ]
    if "squashed_from" in rel_types:
        return "PR squash merge"
    if "amended_from" in rel_types:
        return "commit amend"
    if "rebased_from" in rel_types:
        return "rebase"
    if "cherry_picked_from" in rel_types:
        return "cherry-pick"
    if isinstance(local.get("github"), dict):
        kind = local["github"].get("kind")
        return f"github {kind}" if kind else "github"
    if isinstance(local.get("git"), dict):
        return "git commit"
    if isinstance(local.get("linear"), dict):
        return "linear issue"
    return None


def render_who(target: str, records: list[dict[str, Any]]) -> None:
    for idx, r in enumerate(records):
        if idx > 0:
            console.print()

        local = _as_dict(r.get("local"))
        sig_badge = "[green]✓ verified[/green]" if r["verified"] else "[red]✗ UNVERIFIED[/red]"
        event_desc = _describe_event(r, local)
        event_part = f"  [bold]{event_desc}[/bold]" if event_desc else ""
        short_target = (
            target[:12]
            if len(target) == 40 and all(c in "0123456789abcdef" for c in target.lower())
            else target
        )
        console.print(f"[bold]{short_target}[/bold]  {sig_badge}{event_part}")

        tbl = _kv_table()

        git_meta = _as_dict(local.get("git"))
        if git_meta:
            tbl.add_row(
                "git",
                f"{git_meta['repo']} [yellow]{str(git_meta['sha'])[:10]}[/yellow] "
                f"{git_meta['subject']}",
            )
        gh_meta = _as_dict(local.get("github"))
        if gh_meta:
            auth = gh_meta.get("author") or "?"
            v = gh_meta.get("author_key_verified")
            v_str = (
                " [green](key verified)[/green]"
                if v is True
                else (" [red](KEY MISMATCH)[/red]" if v is False else "")
            )
            tbl.add_row(
                "github",
                f"{gh_meta['repo']}#{gh_meta['number']} [bold]{gh_meta.get('state')}[/bold] "
                f"@{auth}{v_str} — {gh_meta.get('title')}",
            )
        lin_meta = _as_dict(local.get("linear"))
        if lin_meta:
            ident = lin_meta.get("identifier") or lin_meta.get("uuid") or "?"
            state = f" [bold]{lin_meta['state']}[/bold]" if lin_meta.get("state") else ""
            title_part = f" — {lin_meta['title']}" if lin_meta.get("title") else ""
            tbl.add_row("linear", f"{ident}{state}{title_part}")

        unsealed = _as_dict(local.get("unsealed"))
        ext = _as_dict(r.get("ext"))
        if unsealed:
            parts = [
                unsealed.get("agent"),
                unsealed.get("name"),
                _short_model(unsealed.get("model")),
            ]
            summary = " · ".join(str(p) for p in parts if p)
            if summary:
                tbl.add_row("actor", f"[cyan]{summary}[/cyan]")
        elif ext:
            parts = [ext.get("agent"), ext.get("name"), _short_model(ext.get("model"))]
            summary = " · ".join(str(p) for p in parts if p)
            if summary:
                tbl.add_row("actor", f"[cyan]{summary}[/cyan] [dim](public)[/dim]")

        sid = r.get("session")
        if sid:
            color = _session_color(str(sid))
            tbl.add_row("session", f"[{color}]{sid}[/{color}]")
        else:
            tbl.add_row("session", "[dim](sealed)[/dim]")

        if unsealed.get("rex_block"):
            tbl.add_row("rex", str(unsealed["rex_block"]))
        if local.get("signer_identity"):
            tbl.add_row("identity", str(local["signer_identity"]))

        pi_meta = _as_dict(local.get("pi"))
        if local.get("pi_session_file"):
            display_path = _tilde_path(str(local["pi_session_file"]))
            line_suffix = f":{pi_meta['line']}" if pi_meta.get("line") else ""
            tbl.add_row("log", f"[blue]{display_path}{line_suffix}[/blue]")

        roam_meta = _as_dict(local.get("pi_roam"))
        if local.get("pi_roam_session_file"):
            display_path = _tilde_path(str(local["pi_roam_session_file"]))
            line_suffix = f":{roam_meta['line']}" if roam_meta.get("line") else ""
            tbl.add_row("log", f"[blue]{display_path}{line_suffix}[/blue]")
        if local.get("pi_roam_session_url"):
            tbl.add_row("url", f"[blue]{local['pi_roam_session_url']}[/blue]")

        for rel in r.get("related") or []:
            rsid = short_session(str(rel.get("session") or ""))
            tbl.add_row(
                f"via {rel['relation']}",
                f"entry {rel['id'][:12]}  [dim]session {rsid or 'sealed'}[/dim]",
            )

        tbl.add_row("entry", f"[dim]{r['id'][:12]}  ·  {_short_ts(r.get('ts'))}[/dim]")
        console.print(tbl)


def render_inspect(rec: dict[str, Any]) -> None:
    sig_badge = "[green]✓ verified[/green]" if rec["verified"] else "[red]✗ UNVERIFIED[/red]"
    console.print(f"[bold]entry {rec['id'][:12]}[/bold]  {sig_badge}  [dim][{rec['source']}][/dim]")

    tbl = _kv_table()
    tbl.add_row("entry", rec["id"])
    tbl.add_row("when", _short_ts(rec.get("ts")))
    tbl.add_row("signer", str(rec["signer"]))
    tbl.add_row("subject", str(rec.get("subject") or "-"))
    tbl.add_row("sealed", "yes" if rec.get("sealed") else "no")
    tbl.add_row("session", str(rec.get("session") or "(sealed)"))

    local = _as_dict(rec.get("local"))
    unsealed = _as_dict(local.get("unsealed"))
    if unsealed.get("rex_block"):
        tbl.add_row("rex", str(unsealed["rex_block"]))
    if local.get("signer_identity"):
        tbl.add_row("identity", str(local["signer_identity"]))

    pi_meta = _as_dict(local.get("pi"))
    if pi_meta.get("file"):
        display_path = _tilde_path(str(pi_meta["file"]))
        line_suffix = f":{pi_meta['line']}" if pi_meta.get("line") else ""
        tbl.add_row("log", f"[blue]{display_path}{line_suffix}[/blue]")
        if pi_meta.get("cwd"):
            tbl.add_row("cwd", _tilde_path(str(pi_meta["cwd"])))
        if pi_meta.get("model"):
            tbl.add_row("model", f"[cyan]{_short_model(pi_meta['model'])}[/cyan]")

    git_meta = _as_dict(local.get("git"))
    if git_meta:
        tbl.add_row(
            "git",
            f"{git_meta['repo']} [yellow]{str(git_meta['sha'])[:10]}[/yellow] "
            f"{git_meta['subject']}",
        )
        tbl.add_row("author", str(git_meta.get("author") or "-"))

    console.print(tbl)


def render_git_log(
    commits: list[tuple[str, str, str, str]],
    cache: dict[str, dict[str, Any] | None],
) -> None:
    tbl = Table(box=None, padding=(0, 1), show_header=False)
    tbl.add_column("sha", style="yellow", no_wrap=True)
    tbl.add_column("date", style="dim", no_wrap=True)
    tbl.add_column("provenance", no_wrap=True)
    tbl.add_column("author", style="dim", no_wrap=True)
    tbl.add_column("subject")

    for sha, author, date, subj in commits:
        rec = cache[sha]
        if rec:
            sid = str(rec.get("session") or "")
            if sid:
                color = _session_color(sid)
                badge = f"[{color}][agent:{short_session(sid)}][/{color}]"
            else:
                badge = "[magenta][agent:sealed][/magenta]"
        else:
            badge = "[dim][-][/dim]"
        tbl.add_row(sha[:8], date, badge, author[:16], subj)

    console.print(tbl)


def render_git_blame(
    lines: list[tuple[str, int, str, str]],
    cache: dict[str, dict[str, Any] | None],
    empty_sha: str,
) -> None:
    for sha, lineno, author, text in lines:
        rec = cache[sha]
        line = Text()
        line.append(f"{sha[:8]} ", style="yellow")
        if rec:
            sid = str(rec.get("session") or "")
            label = f"agent:{short_session(sid)}" if sid else "agent:sealed"
            line.append(f"({label:<16} ", style=_session_color(sid) if sid else "magenta")
        elif sha == empty_sha:
            line.append(f"({'uncommitted':<16} ", style="dim")
        else:
            line.append(f"({author[:16]:<16} ", style="dim")
        line.append(f"{lineno:>4}) ", style="dim")
        line.append(text)
        console.print(line)


def render_gh_list(
    kind: str,
    items: list[dict[str, Any]],
) -> None:
    tbl = Table(box=None, padding=(0, 1), show_header=True, header_style="dim")
    tbl.add_column("#", style="yellow", justify="right", no_wrap=True)
    tbl.add_column("state", style="dim", no_wrap=True)
    tbl.add_column("provenance", no_wrap=True)
    tbl.add_column("author", style="dim", no_wrap=True)
    tbl.add_column("title")

    for item in items:
        rec = item.get("provenance")
        if isinstance(rec, dict):
            unsealed = _as_dict(_as_dict(rec.get("local")).get("unsealed"))
            ext = _as_dict(rec.get("ext"))
            agent = unsealed.get("agent") or ext.get("agent")
            model = unsealed.get("model") or ext.get("model")
            sid = str(rec.get("session") or "")
            if agent and model:
                badge = f"[green]✓ {agent} · {_short_model(model)}[/green]"
            elif sid:
                color = _session_color(sid)
                badge = f"[{color}]✓ agent:{short_session(sid)}[/{color}]"
            else:
                badge = "[green]✓ agent-authored[/green]"
        else:
            badge = "[dim][-][/dim]"
        tbl.add_row(
            f"#{item['number']}",
            str(item.get("state") or kind),
            badge,
            f"@{item.get('author') or '?'}",
            str(item.get("title") or ""),
        )

    console.print(tbl)


def render_session_tree(session_id: str, records: list[dict[str, Any]]) -> None:
    color = _session_color(session_id)
    first = records[0] if records else {}
    local0 = _as_dict(first.get("local"))
    unsealed0 = _as_dict(local0.get("unsealed"))
    actor_parts = [unsealed0.get("agent"), _short_model(unsealed0.get("model"))]
    actor_str = " · ".join(str(p) for p in actor_parts if p)
    header = f"[{color} bold]session {session_id}[/{color} bold]"
    if actor_str:
        header += f"  [cyan]({actor_str})[/cyan]"

    tree = Tree(header)
    if unsealed0.get("rex_block"):
        tree.add(f"[dim]rex:[/dim] {unsealed0['rex_block']}")
    pi_meta = _as_dict(local0.get("pi"))
    if pi_meta.get("file"):
        tree.add(f"[dim]log:[/dim] [blue]{_tilde_path(str(pi_meta['file']))}[/blue]")

    entries_branch = tree.add(f"[bold]attestations ({len(records)})[/bold]")
    for r in records:
        sig = "[green]✓[/green]" if r["verified"] else "[red]✗[/red]"
        loc = _as_dict(r.get("local"))
        git_meta = _as_dict(loc.get("git"))
        event_desc = _describe_event(r, loc)
        if git_meta:
            desc = (
                f"[yellow]{str(git_meta['sha'])[:8]}[/yellow] {git_meta['subject']} "
                f"[dim]({git_meta['repo']})[/dim]"
            )
        elif event_desc:
            desc = event_desc
        else:
            desc = f"[dim]subject={str(r.get('subject') or '')[:14]}…[/dim]"
        node = entries_branch.add(
            f"{sig} [dim]{_short_ts(r['ts'])}[/dim]  [bold]{r['id'][:12]}[/bold]  {desc}"
        )
        for rel in r.get("relations") or []:
            if isinstance(rel, dict):
                node.add(f"[dim]↳ {rel.get('type')}: {str(rel.get('digest') or '')[:16]}…[/dim]")

    console.print(tree)


def render_doctor(info: dict[str, Any]) -> None:
    console.print("[bold]colo doctor[/bold]")
    tbl = _kv_table()

    tbl.add_row("cache", _tilde_path(str(info["db_path"])))
    remote_status = (
        "[green]reachable[/green]"
        if info["remote_ok"] is True
        else ("[red]unreachable[/red]" if info["remote_ok"] is False else "[dim]disabled[/dim]")
    )
    tbl.add_row("remote", f"{info['remote'] or '(disabled)'}  {remote_status}")

    signing_key = info.get("signing_key")
    key_display = _tilde_path(str(signing_key)) if signing_key else "[red]MISSING[/red]"
    policy_badge = (
        "  [green]✓ ok[/green]"
        if info.get("key_policy_ok") is True
        else (
            "  [red]✗ disallowed (P-256 or RSA < 3072)[/red]"
            if info.get("key_policy_ok") is False
            else ""
        )
    )
    tbl.add_row("signing key", f"{key_display}{policy_badge}")

    seal_pub = info.get("seal_public_key")
    seal_path = _tilde_path(str(info.get("seal_key_path") or ""))
    if seal_pub:
        tbl.add_row("seal key", f"[green]present[/green]  [dim]({seal_path})[/dim]")
    elif info.get("needs_seal_key"):
        tbl.add_row(
            "seal key",
            "[yellow]missing[/yellow]  [dim](agent/1Password SSH keys cannot decrypt age)[/dim]",
        )
    else:
        tbl.add_row("seal key", "[dim]using SSH key (optional: colo keys init)[/dim]")

    rcpt_count = info.get("recipients_count", 0)
    tbl.add_row("recipients", f"{rcpt_count} active  [dim](colo keys list)[/dim]")

    console.print(tbl)
