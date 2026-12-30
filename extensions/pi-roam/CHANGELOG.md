## [0.0.0]

### Added

- Session env: gives a session's shells `PI_ROAM_SESSION_ID`, `COLOPHON_AGENT=pi-roam`, `PI_ROAM_SESSION_URL` (the
  session's page, `http://localhost:<port>/at/w/<session>`) and the colophon shims dir first on `PATH`, plus a prompt
  section telling the agents provenance is active.
- Remote machines (SSH hosts, pi-env daemons): the bash tool is wrapped so every command's exec env gets the session
  env and a `PATH` with the colophon shims dir ahead of the machine's own.
