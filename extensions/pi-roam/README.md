# Colophon

Colophon provenance for [Pi Roam](https://pi.dev) sessions. When a session's worker starts, the plugin gives its
shells the colophon env — `PI_ROAM_SESSION_ID` (the session's id), `COLOPHON_AGENT=pi-roam` and the colophon shims
directory (`$XDG_DATA_HOME/colophon/shims`, `~/.local/share/colophon/shims` by default) first on `PATH` — and adds a
prompt section telling the agents provenance is active.

With that, every `git commit` and `gh pr create` / `gh issue create` / `gh pr merge` a session's agents (and their
subagents, which share the session's worker) run goes through colophon's shims: the work is attested, sealed and
synced, and `colo who <ref>` finds it.

## Install

1. Install colophon and its shims (`colo install`; see the main README).
2. Add this plugin to Pi Roam: `pi-roam plugin install git:github.com/mattrobenolt/colophon`, or **Add plugin** on the
   Plugins page with the source `git:github.com/mattrobenolt/colophon`.

The plugin's folder is this one (`extensions/pi-roam`); the repository's root `package.json` lists it under
`chord.plugins` so Pi Roam finds it there.

## Scope

The env is set in the session's worker process, so it reaches commands on the machine the Pi runs on. Commands on
remote machines (SSH hosts, pi-env daemons) take the remote login shell's env, so the shims there do not see
`PI_ROAM_SESSION_ID` yet.

## Develop

```sh
npm install --ignore-scripts
npm run format
npm run check
npm test
```
