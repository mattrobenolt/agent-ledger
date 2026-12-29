# Format recipes. `just --list fmt` shows the recipes; run `just fmt` for every
# formatter, or `just fmt::<recipe>` for one.

set positional-arguments
set working-directory := '..'

import 'sources.just'

[private]
default: python js sh nix justfiles

[doc("Format Python code with ruff")]
[group("fmt")]
python:
    cd cli && uv run ruff format . ../extensions/claude/hooks

[doc("Format Markdown, JSON, YAML, TOML, HTML, CSS, and JS/TS sources with oxfmt")]
[group("fmt")]
js:
    oxfmt .

[doc("Format shell scripts with shfmt")]
[group("fmt")]
sh:
    shfmt -w -i 2 -ci {{ sh_scripts }}

[doc("Format Nix files with nix fmt")]
[group("fmt")]
nix:
    nix fmt

[doc("Format every justfile")]
[group("fmt")]
justfiles:
    @for f in {{ just_files }}; do just --fmt -f "$f" || exit $?; done
