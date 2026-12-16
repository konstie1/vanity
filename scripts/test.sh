#!/usr/bin/env bash
# Runs the test suite against a throwaway PostgreSQL (tmpfs data, random one-off password file).
# By default tests run inside the `test` image stage. TEST_MODE=host runs pytest on the host.
#   scripts/test.sh [pytest args...]
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPO_DIR
readonly IMAGE="postgres:17.7-trixie@sha256:2006493727bd5277eece187319af1ef82b4cf82cf4fc1ed00da0775b646ac2a4"
readonly NAME="vanity-test-db-$$"
readonly NETWORK="vanity-test-$$"
readonly RUNNER="vanity-test-run-$$"
# Own image per run: another worktree must not replace it in the meantime.
readonly TEST_IMAGE="vanity-test:run-$$"
readonly MODE="${TEST_MODE:-container}"

work_dir="$(mktemp -d)"
cleanup() {
    docker rm -f "${RUNNER}" "${NAME}" >/dev/null 2>&1 || true
    docker network rm "${NETWORK}" >/dev/null 2>&1 || true
    docker image rm "${TEST_IMAGE}" >/dev/null 2>&1 || true
    rm -rf -- "${work_dir:?}"
}
trap cleanup EXIT
# Long containers run in the background with `wait`: only then does a signal (Ctrl+C, `timeout`)
# start the cleanup at once instead of after the container has finished.
trap 'exit 130' INT
trap 'exit 143' TERM

umask 077
python3 -I -c 'import secrets; print(secrets.token_urlsafe(24), end="")' >"${work_dir}/password"
chmod 755 "${work_dir}"      # traversable for container users; mktemp's parent is private anyway
chmod 644 "${work_dir}/password"

# Container mode: the test network has no outside access. Host mode needs a published
# loopback port, which an internal network cannot provide.
network_flags=(--internal)
publish=()
if [[ "${MODE}" == "host" ]]; then
    network_flags=()
    publish=(-p 127.0.0.1::5432)
fi
docker network create "${network_flags[@]}" "${NETWORK}" >/dev/null
docker run -d --name "${NAME}" --network "${NETWORK}" --network-alias db \
    --user 999:999 --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --tmpfs /var/lib/postgresql/data:uid=999,gid=999,mode=0700 \
    --tmpfs /var/run/postgresql:uid=999,gid=999 --tmpfs /tmp \
    -v "${work_dir}/password:/run/secrets/postgres_password:ro" \
    -e POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password \
    -e POSTGRES_USER=vanity -e POSTGRES_DB=vanity_test \
    "${publish[@]}" "${IMAGE}" >/dev/null

for _ in $(seq 1 60); do
    if docker exec "${NAME}" pg_isready -U vanity -d vanity_test -h 127.0.0.1 >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

cd "${REPO_DIR}"
if [[ "${MODE}" == "host" ]]; then
    port="$(docker port "${NAME}" 5432/tcp | head -n1 | sed 's/.*://')"
    VANITY_TEST_DB_HOST=127.0.0.1 VANITY_TEST_DB_PORT="${port}" \
        VANITY_TEST_DB_PASSWORD_FILE="${work_dir}/password" uv run pytest "$@"
else
    docker build -q --target test -t "${TEST_IMAGE}" . >/dev/null &
    wait "$!"
    docker run --rm --name "${RUNNER}" --network "${NETWORK}" \
        --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
        -v "${work_dir}/password:/run/test-db-password:ro" \
        -e VANITY_TEST_DB_HOST=db -e VANITY_TEST_DB_PORT=5432 \
        -e VANITY_TEST_DB_PASSWORD_FILE=/run/test-db-password \
        "${TEST_IMAGE}" "$@" &
    wait "$!"
fi
