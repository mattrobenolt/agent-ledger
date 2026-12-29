# Colophon: cryptographic provenance for AI-authored work. `just --list` shows the recipes.

set minimum-version := "1.55.0"

[doc("Lint recipes")]
mod lint 'just/lint.just'
[doc("Format recipes")]
mod fmt 'just/fmt.just'

[private]
default:
    @just --list

[doc("Everything CI runs: lint, format checks, type checks, and tests")]
[group("ci")]
check: lint::default test

[doc("Run the Python CLI, Worker, and browser extension test suites")]
[group("test")]
test: test-cli test-worker test-browser

[doc("Run the Python CLI test suite")]
[group("test")]
test-cli:
    cd cli && uv run pytest

[doc("Run the Cloudflare Worker WebCrypto tests")]
[group("test")]
test-worker:
    cd worker && node --experimental-strip-types --test test/*.test.mjs

[doc("Run the browser extension WebCrypto tests")]
[group("test")]
test-browser:
    cd extensions/browser && node --test test.mjs

[doc("Run the local Python reference server")]
[group("dev")]
serve port="8787":
    cd cli && uv run colo serve --port {{ port }}

[doc("Run the Cloudflare Worker locally with wrangler")]
[group("dev")]
worker-dev:
    cd worker && wrangler dev

[doc("Install the colo CLI binary and shims")]
[group("dev")]
install bin_dir="~/.pi/agent/bin":
    cd cli && uv run colo install --bin-dir {{ bin_dir }}
