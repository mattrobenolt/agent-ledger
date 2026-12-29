set minimum-version := "1.55.0"

default:
    @just --list

check: lint fmt-check typecheck test

lint:
    ruff check .

fmt:
    ruff format .

fmt-check:
    ruff format --check .

typecheck:
    ty check .

test: test-py test-worker

test-py:
    uv run pytest

test-worker:
    cd worker && node --experimental-strip-types --test test/*.test.mjs

serve port="8787":
    uv run agent-ledger serve --port {{ port }}

worker-dev:
    cd worker && wrangler dev

install bin_dir="~/.pi/agent/bin":
    uv run agent-ledger install --bin-dir {{ bin_dir }}
