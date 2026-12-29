"""Tasteful Rich terminal rendering for Colophon (auto-plain when not a TTY)."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

console = Console(highlight=False)

_PALETTE = ("cyan", "magenta", "green", "yellow", "blue", "bright_cyan", "bright_magenta")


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


def _short_signer(signer: object) -> str:
    clean = str(signer or "").removeprefix("SHA256:")
    return f"{clean[:7]}…{clean[-4:]}" if len(clean) > 12 else clean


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
    for r in records:
        sig_badge = "[green]✓ verified[/green]" if r["verified"] else "[red]✗ UNVERIFIED[/red]"
        sealed_badge = " [magenta]· sealed[/magenta]" if r.get("sealed") else ""
        title = f"[bold]{target}[/bold]  [dim][{r['source']}][/dim]  {sig_badge}{sealed_badge}"

        tbl = Table.grid(padding=(0, 2))
        tbl.add_column(style="dim", justify="right", no_wrap=True)
        tbl.add_column()

        local = _as_dict(r.get("local"))
        event_desc = _describe_event(r, local)
        if event_desc:
            tbl.add_row("event", f"[bold]{event_desc}[/bold]")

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

        pi_meta = _as_dict(local.get("pi"))
        if pi_meta.get("prompt"):
            tbl.add_row("prompt", f"[italic]{pi_meta['prompt']}[/italic]")

        sid = r.get("session")
        if sid:
            color = _session_color(str(sid))
            tbl.add_row("session", f"[{color}]{sid}[/{color}]")
        else:
            tbl.add_row("session", "[dim](sealed)[/dim]")

        if unsealed.get("rex_block"):
            tbl.add_row("rex", f"[dim]{unsealed['rex_block']}[/dim]")
        if local.get("signer_identity"):
            tbl.add_row("identity", f"{local['signer_identity']} [dim](allowed_signers)[/dim]")
        if local.get("pi_session_file"):
            tbl.add_row("pi log", f"[blue]{local['pi_session_file']}[/blue]")

        for rel in r.get("related") or []:
            rsid = short_session(str(rel.get("session") or ""))
            tbl.add_row(
                f"via {rel['relation']}",
                f"[dim]entry={rel['id'][:10]}[/dim]  session={rsid or 'sealed'}",
            )

        tbl.add_row(
            "record",
            f"[dim]{r.get('ts') or '-'}  ·  entry {r['id'][:12]}  ·  "
            f"key {_short_signer(r['signer'])}[/dim]",
        )

        console.print(Panel(tbl, title=title, title_align="left", border_style="bright_black"))


def render_inspect(rec: dict[str, Any]) -> None:
    sig_badge = "[green]✓ verified[/green]" if rec["verified"] else "[red]✗ UNVERIFIED[/red]"
    title = f"[bold]entry {rec['id'][:16]}…[/bold]  [dim][{rec['source']}][/dim]  {sig_badge}"

    tbl = Table.grid(padding=(0, 2))
    tbl.add_column(style="dim", justify="right", no_wrap=True)
    tbl.add_column()

    tbl.add_row("entry", rec["id"])
    tbl.add_row("when", str(rec.get("ts") or "-"))
    tbl.add_row("signer", str(rec["signer"]))
    tbl.add_row("subject", str(rec.get("subject") or "-"))
    tbl.add_row("sealed", "yes" if rec.get("sealed") else "no")
    tbl.add_row("session", str(rec.get("session") or "(sealed)"))

    local = rec.get("local") or {}
    unsealed = local.get("unsealed")
    if isinstance(unsealed, dict) and unsealed.get("rex_block"):
        tbl.add_row("rex", f"[dim]{unsealed['rex_block']}[/dim]")
    if local.get("signer_identity"):
        tbl.add_row("identity", f"{local['signer_identity']} [dim](allowed_signers)[/dim]")
    pi_meta = local.get("pi")
    if isinstance(pi_meta, dict):
        tbl.add_row("pi log", f"[blue]{pi_meta['file']}[/blue]")
        if pi_meta.get("cwd"):
            tbl.add_row("pi cwd", str(pi_meta["cwd"]))
        if pi_meta.get("model"):
            tbl.add_row("pi model", f"[cyan]{pi_meta['model']}[/cyan]")
    git_meta = local.get("git")
    if isinstance(git_meta, dict):
        tbl.add_row("git repo", git_meta["repo"])
        tbl.add_row("git sha", f"[yellow]{git_meta['sha']}[/yellow]")
        tbl.add_row("git author", git_meta["author"])
        tbl.add_row("git subject", git_meta["subject"])

    console.print(Panel(tbl, title=title, title_align="left", border_style="bright_black"))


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
            unsealed = (rec.get("local") or {}).get("unsealed") or {}
            ext = rec.get("ext") or {}
            agent = unsealed.get("agent") or ext.get("agent")
            model = unsealed.get("model") or ext.get("model")
            sid = str(rec.get("session") or "")
            if agent and model:
                short_model = str(model).rsplit("/", 1)[-1]
                badge = f"[green]✓ {agent} · {short_model}[/green]"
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


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def render_session_tree(session_id: str, records: list[dict[str, Any]]) -> None:
    color = _session_color(session_id)
    first = records[0] if records else {}
    local0 = _as_dict(first.get("local"))
    unsealed0 = _as_dict(local0.get("unsealed"))
    actor_parts = [unsealed0.get("agent"), unsealed0.get("model")]
    actor_str = " · ".join(str(p) for p in actor_parts if p)
    header = f"[{color} bold]session {session_id}[/{color} bold]"
    if actor_str:
        header += f"  [cyan]({actor_str})[/cyan]"

    tree = Tree(header)
    if unsealed0.get("rex_block"):
        tree.add(f"[dim]rex:[/dim] {unsealed0['rex_block']}")
    pi_meta = _as_dict(local0.get("pi"))
    if pi_meta.get("file"):
        tree.add(f"[dim]pi log:[/dim] [blue]{pi_meta['file']}[/blue]")

    entries_branch = tree.add(f"[bold]attestations ({len(records)})[/bold]")
    for r in records:
        sig = "[green]✓[/green]" if r["verified"] else "[red]✗[/red]"
        loc = _as_dict(r.get("local"))
        git_meta = _as_dict(loc.get("git"))
        if git_meta:
            desc = (
                f"[yellow]{str(git_meta['sha'])[:8]}[/yellow] {git_meta['subject']} "
                f"[dim]({git_meta['repo']})[/dim]"
            )
        else:
            desc = f"[dim]subject={str(r.get('subject') or '')[:14]}…[/dim]"
        node = entries_branch.add(
            f"{sig} [dim]{r['ts']}[/dim]  [bold]{r['id'][:12]}[/bold]  {desc}"
        )
        for rel in r.get("relations") or []:
            if isinstance(rel, dict):
                node.add(f"[dim]↳ {rel.get('type')}: {str(rel.get('digest') or '')[:16]}…[/dim]")

    console.print(tree)


def render_doctor(info: dict[str, Any]) -> None:
    tbl = Table.grid(padding=(0, 2))
    tbl.add_column(style="dim", justify="right", no_wrap=True)
    tbl.add_column()

    tbl.add_row("cache db", str(info["db_path"]))
    remote_status = (
        "[green]reachable[/green]"
        if info["remote_ok"] is True
        else ("[red]unreachable[/red]" if info["remote_ok"] is False else "[dim]disabled[/dim]")
    )
    tbl.add_row("remote", f"{info['remote'] or '(disabled)'}  {remote_status}")
    if info.get("server_info"):
        algs = ", ".join(info["server_info"].get("algorithms") or [])
        tbl.add_row("algorithms", f"[dim]{algs}[/dim]")
    tbl.add_row("signing key", str(info["signing_key"] or "[red]MISSING[/red]"))
    tbl.add_row("signer", str(info["signer"] or "-"))
    if info.get("key_policy_ok") is False:
        tbl.add_row("key policy", "[red]DISALLOWED (P-256 or RSA < 3072)[/red]")
    elif info.get("key_policy_ok") is True:
        tbl.add_row("key policy", "[green]CNSA 2.0 floor ok[/green]")

    seal_pub = info.get("seal_public_key")
    seal_path = info.get("seal_key_path")
    if seal_pub:
        tbl.add_row("seal key", f"[green]{seal_pub[:24]}…[/green] [dim]({seal_path})[/dim]")
    elif info.get("needs_seal_key"):
        tbl.add_row(
            "seal key",
            "[yellow]missing[/yellow] [dim](agent/1Password SSH keys cannot decrypt age)[/dim]",
        )
    else:
        tbl.add_row("seal key", "[dim]using on-disk SSH key (optional: colo keys init)[/dim]")

    rcpt_count = info.get("recipients_count", 0)
    tbl.add_row("recipients", f"{rcpt_count} active [dim](colo keys list)[/dim]")

    console.print(
        Panel(
            tbl, title="[bold]colo doctor[/bold]", title_align="left", border_style="bright_black"
        )
    )
