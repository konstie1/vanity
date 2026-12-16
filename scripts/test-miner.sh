#!/usr/bin/env bash
# Checks the miner: format, lints, tests, then the cross-check against reference implementations
# on random keys (default 100 000; pass a smaller count for a quick run). Everything at nice 19
# with at most 4 build jobs; tests never run more than 4 search threads at once.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPO_DIR
readonly MINER="${REPO_DIR}/miner"
readonly COUNT="${1:-100000}"

[[ "${COUNT}" =~ ^[0-9]+$ ]] || { echo "usage: $0 [key count]" >&2; exit 2; }

# rustup installs into ~/.cargo/bin, which non-login shells may not have on PATH.
command -v cargo >/dev/null || PATH="${HOME}/.cargo/bin:${PATH}"
cd "${MINER}"
cargo fmt --check
nice -n 19 cargo clippy --locked -j 4 --all-targets -- -D warnings
nice -n 19 cargo test --locked -j 4 -- --test-threads=2
nice -n 19 cargo build --locked -j 4 --release --example addresses
nice -n 19 uv run --script --locked reference/cross_check.py \
    --miner "${MINER}/target/release/examples/addresses" --count "${COUNT}"
