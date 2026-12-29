set minimum-version := "1.55.0"

default:
    @just --list

check: lint fmt-check typecheck test

lint:
    cd cli && ruff check . ../extensions/claude/hooks

fmt:
    cd cli && ruff format . ../extensions/claude/hooks

fmt-check:
    cd cli && ruff format --check . ../extensions/claude/hooks

typecheck:
    cd cli && ty check . ../extensions/claude/hooks

test: test-cli test-worker

test-cli:
    cd cli && uv run pytest

test-worker:
    cd worker && node --experimental-strip-types --test test/*.test.mjs

serve port="8787":
    cd cli && uv run colo serve --port {{ port }}

worker-dev:
    cd worker && wrangler dev

install bin_dir="~/.pi/agent/bin":
    cd cli && uv run colo install --bin-dir {{ bin_dir }}
