"""Entrypoint for the `gh` write-capture shim."""

from __future__ import annotations

from .modules.github import shim_main as main

if __name__ == "__main__":
    raise SystemExit(main())
