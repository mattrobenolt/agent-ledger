## [0.3.0]

### Added

- `PI_ROAM_SESSION_URL` (`http://localhost:<port>/at/w/<session>`, the port from the Pi's `port.json`): colophon
  records carry the session's page, and `colo open` opens it.

## [0.2.1]

### Fixed

- Remote machines: put the colophon shims dir on `PATH` by reading the machine's `PATH` with a probe command and
  setting it in the exec env, instead of `BASH_ENV` (bash ignores `BASH_ENV` when `SSH_CLIENT` is set and bash was
  built with ssh-session support, as NixOS's is).

## [0.2.0]

### Added

- Remote machines (SSH hosts, pi-env daemons): the bash tool is wrapped so every command's exec env gets
  `PI_ROAM_SESSION_ID`, `COLOPHON_AGENT` and the colophon shims dir ahead of the machine's `PATH`.

## [0.1.0]

### Added

- First version: gives a session's shells `PI_ROAM_SESSION_ID`, `COLOPHON_AGENT=pi-roam` and the colophon shims on
  `PATH`, and tells the agents in the prompt that provenance is active.
