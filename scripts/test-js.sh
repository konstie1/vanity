#!/usr/bin/env bash
# Checks the browser cryptography (static/vault.js with the vendored libsodium) in a throwaway
# Node container without network, against vectors PyNaCl makes for this run only.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPO_DIR
readonly NODE_IMAGE="node:22.12.0-alpine@sha256:51eff88af6dff26f59316b6e356188ffa2c422bd3c3b76f2556a2e7e89d080bd"
readonly STATIC="${REPO_DIR}/src/vanity/web/static"

work_dir="$(mktemp -d)"
trap 'rm -rf -- "${work_dir:?}"' EXIT
chmod 755 "${work_dir}"

(cd "${STATIC}/vendor" && sha256sum --quiet --strict --check SHA256SUMS) ||
    { echo "vendored files differ from SHA256SUMS (docs/vendor.md)" >&2; exit 1; }

(cd "${REPO_DIR}" && uv run --quiet python -I tests/js/make_vectors.py "${work_dir}/vectors.json")
chmod 644 "${work_dir}/vectors.json"

run_node() {
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
        --memory 1g \
        -v "${STATIC}:/static:ro" \
        -v "${REPO_DIR}/tests/js:/checks:ro" \
        -v "${work_dir}:/vectors:ro" \
        "${NODE_IMAGE}" "$@"
}

for script in "${STATIC}"/*.js; do
    run_node node --check "/static/$(basename "${script}")"
done
run_node node /checks/check_vault.js /static /vectors/vectors.json
run_node node --expose-gc /checks/check_live.js /static
