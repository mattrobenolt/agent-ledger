## [0.2.0]

### Added

- Remote machines (SSH hosts, pi-env daemons): the bash tool is wrapped so every command's exec env gets
  `PI_ROAM_SESSION_ID` and `COLOPHON_AGENT`, plus `BASH_ENV` pointing at a small script written on the machine (once
  per env) that puts the colophon shims dir on `PATH`.

## [0.1.0]

### Added

- First version: gives a session's shells `PI_ROAM_SESSION_ID`, `COLOPHON_AGENT=pi-roam` and the colophon shims on
  `PATH`, and tells the agents in the prompt that provenance is active.
