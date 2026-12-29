"""Entrypoint for the `git` write-capture shim."""

from __future__ import annotations

from .modules.git import shim_main as main

if __name__ == "__main__":
    raise SystemExit(main())
