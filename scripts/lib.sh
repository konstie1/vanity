#!/usr/bin/env bash
# Shared paths for the stand scripts. Sourced, not executed.
# Local state (encrypted secrets, config/local) lives in the main checkout, so every git worktree
# of the repository uses the same stand.

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPTS_DIR}/.." && pwd)"
STATE_DIR="$(cd "$(dirname "$(git -C "${REPO_DIR}" rev-parse --path-format=absolute --git-common-dir)")" && pwd)"
ENCRYPTED="${STATE_DIR}/secrets/dev.enc.yaml"
LOCAL_ENV="${STATE_DIR}/config/local/dev.env"
SECRETS_ROOT="/run/$(id -un)-secrets"
SECRETS_DIR="${SECRETS_ROOT}/vanity-dev"
# The stand's database volume: external, so `docker compose down -v` never removes it.
LIVE_VOLUME="vanity-dev_db-data"
# Dumps stay outside the repository; they hold only ciphertext of keys, but still accounts.
DUMP_DIR="${VANITY_DUMP_DIR:-${HOME}/.local/share/vanity-safety-dumps}"
SECRET_NAMES=(postgres_password app_db_password miner_db_password session_key data_key)
readonly SCRIPTS_DIR REPO_DIR STATE_DIR ENCRYPTED LOCAL_ENV SECRETS_ROOT SECRETS_DIR LIVE_VOLUME DUMP_DIR
readonly SECRET_NAMES
export VANITY_DB_VOLUME="${LIVE_VOLUME}"
export VANITY_SECRETS_DIR="${SECRETS_DIR}"

die() {
    echo "$*" >&2
    exit 1
}

compose() {
    docker compose --project-directory "${REPO_DIR}" --env-file "${LOCAL_ENV}" "$@"
}
