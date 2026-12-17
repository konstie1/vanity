#!/usr/bin/env bash
# Tor v3 speed of vanity-miner against mkp224o (docs/bench.md, "Reference: mkp224o"), 1 and 4
# threads, at nice 19. mkp224o is cloned at a pinned release commit and built in a pinned GCC
# image with libsodium; it runs without network, read-only, all capabilities dropped. The
# result goes to out/bench-tor.txt. Keys mkp224o finds go to a tmpfs and vanish with it.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPO_DIR
readonly SECONDS_EACH="${1:-30}"
readonly MKP_URL="https://github.com/cathugger/mkp224o.git"
readonly MKP_TAG="v1.7.0"
readonly MKP_COMMIT="3e7aaf8a3a9cbbed56872afeef88c7a9d538d51a"
readonly GCC_IMAGE="gcc:14@sha256:ae5dd864170e7b0829922d8f25a9bf69443d304ef2b86aef6f86b858a4899779"
readonly IMAGE="vanity-bench-mkp224o:${MKP_TAG}"
# A start no key will reach in a run: both programs test every key and keep none.
readonly FILTER="aaaaaaaaaaaa"
readonly RESULT="${REPO_DIR}/out/bench-tor.txt"

[[ "${SECONDS_EACH}" =~ ^[0-9]+$ ]] || { echo "usage: $0 [seconds per run]" >&2; exit 2; }
command -v cargo >/dev/null || PATH="${HOME}/.cargo/bin:${PATH}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

git clone --quiet --depth 1 --branch "${MKP_TAG}" "${MKP_URL}" "${work}/mkp224o"
actual="$(git -C "${work}/mkp224o" rev-parse HEAD)"
[[ "${actual}" == "${MKP_COMMIT}" ]] || { echo "mkp224o ${MKP_TAG} is ${actual}, expected ${MKP_COMMIT}" >&2; exit 1; }

cat >"${work}/Dockerfile" <<EOF
FROM ${GCC_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends libsodium-dev autoconf \
    && rm -rf /var/lib/apt/lists/*
COPY mkp224o /src
WORKDIR /src
RUN ./autogen.sh && ./configure --enable-amd64-51-30k && make -j 4
EOF
docker build --quiet --tag "${IMAGE}" "${work}" >/dev/null

(cd "${REPO_DIR}/miner" && nice -n 19 cargo build --locked -j 4 --release --bin vanity-miner)
readonly MINER="${REPO_DIR}/miner/target/release/vanity-miner"

mkdir -p "${REPO_DIR}/out"
{
    echo "Tor v3 speed, $(date -u +%Y-%m-%dT%H:%MZ), ${SECONDS_EACH} s per run, nice 19"
    echo "mkp224o ${MKP_TAG} (${MKP_COMMIT}), --enable-amd64-51-30k"
    for threads in 1 4; do
        echo
        echo "## ${threads} thread(s)"
        echo "vanity-miner:"
        nice -n 19 "${MINER}" bench --format tor --threads "${threads}" --seconds "${SECONDS_EACH}"
        echo "mkp224o (last statistics lines; calc/sec is keys per second):"
        docker run --rm --network none --read-only --cap-drop ALL \
            --security-opt no-new-privileges:true --tmpfs /keys:size=16m --cpus "${threads}" \
            "${IMAGE}" timeout --signal INT "${SECONDS_EACH}" \
            nice -n 19 /src/mkp224o -q -s -j "${threads}" -d /keys "${FILTER}" 2>&1 | tail -n 3 || true
    done
} | tee "${RESULT}"
echo "written to ${RESULT}"
