#!/usr/bin/env bash
# Measures the miner's speed for every format with 1 and 4 threads at nice 19 (docs/bench.md).
# The miner refuses more than 4 threads; run this when the server is otherwise quiet.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPO_DIR
readonly SECONDS_EACH="${1:-15}"
readonly FORMATS=(btc-p2pkh btc-p2sh-p2wpkh btc-p2wpkh btc-p2tr eth tron)

[[ "${SECONDS_EACH}" =~ ^[0-9]+$ ]] || { echo "usage: $0 [seconds per run]" >&2; exit 2; }

# rustup installs into ~/.cargo/bin, which non-login shells may not have on PATH.
command -v cargo >/dev/null || PATH="${HOME}/.cargo/bin:${PATH}"
cd "${REPO_DIR}/miner"
nice -n 19 cargo build --locked -j 4 --release --bin vanity-miner
for threads in 1 4; do
    for format in "${FORMATS[@]}"; do
        nice -n 19 ./target/release/vanity-miner bench \
            --format "${format}" --threads "${threads}" --seconds "${SECONDS_EACH}"
    done
done
