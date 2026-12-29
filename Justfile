default:
    @just --list

test: test-py test-worker

test-py:
    python3 -m unittest discover -s tests -v

test-worker:
    cd worker && node --experimental-strip-types --test test/*.test.mjs

serve port="8787":
    ./bin/agent-ledger serve --port {{ port }}

worker-dev:
    cd worker && wrangler dev

install bin_dir="~/.pi/agent/bin":
    ./bin/agent-ledger install --bin-dir {{ bin_dir }}
