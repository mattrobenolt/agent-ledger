# Lint recipes. `just --list lint` shows the recipes; run `just lint` for every
# check, or `just lint::<recipe>` for one.

set positional-arguments
set working-directory := '..'

import 'sources.just'

[private]
default: python js sh workflows nix justfiles

[doc("Check Python formatting, lint, and types with uv")]
[group("lint")]
python:
    cd cli && uv run ruff check . ../extensions/claude/hooks
    cd cli && uv run ruff format --check . ../extensions/claude/hooks
    cd cli && uv run ty check . ../extensions/claude/hooks

[doc("Check JS/TS formatting with oxfmt and lint with oxlint")]
[group("lint")]
js:
    oxfmt --check .
    oxlint --deny-warnings .

[doc("Check shell scripts with shellcheck and shfmt")]
[group("lint")]
sh:
    shellcheck {{ sh_scripts }}
    shfmt -d -i 2 -ci {{ sh_scripts }}

[doc("Check GitHub Actions workflows and pinned action SHAs")]
[group("lint")]
workflows:
    actionlint
    zizmor .
    pinact run --fix=false --no-api

[doc("Check Nix formatting with nix fmt")]
[group("lint")]
nix:
    nix fmt -- --ci

[doc("Check formatting of every justfile")]
[group("lint")]
justfiles:
    @for f in {{ just_files }}; do just --fmt --check -f "$f" || exit $?; done
