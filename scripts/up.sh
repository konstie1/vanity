#!/usr/bin/env bash
# Starts or updates the dev stand:
#   scripts/up.sh               update: a checked dump of the running database, migration, app
#   scripts/up.sh --first-run   only when there is no database yet: creates the empty volume
# Any failed step stops everything after it; the stand keeps running as before.
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

first_run=""
case "${1:-}" in
    "") ;;
    --first-run) first_run="yes" ;;
    *) die "использование: scripts/up.sh [--first-run]" ;;
esac

# No fallback to disk, /tmp or /run/user: only the owner's tmpfs from tmpfiles.d.
[[ -d "${SECRETS_ROOT}" ]] || die "нет ${SECRETS_ROOT} (tmpfiles.d владельца)"
command -v sops >/dev/null || die "нет sops в PATH"
[[ -f "${ENCRYPTED}" ]] || die "нет ${ENCRYPTED}: scripts/gen-secrets.sh"
[[ -f "${LOCAL_ENV}" ]] || die "нет ${LOCAL_ENV}: скопируй config/dev.env.example"

# A missing database volume is never created silently: that would start on an empty database
# while the real one, with the accounts' keys, is somewhere else.
if docker volume inspect "${LIVE_VOLUME}" >/dev/null 2>&1; then
    [[ -z "${first_run}" ]] || die "том ${LIVE_VOLUME} уже есть: запускай без --first-run"
else
    [[ -n "${first_run}" ]] || die "нет тома базы ${LIVE_VOLUME}. Если базы правда ещё не было,
запусти scripts/up.sh --first-run. Если она была, ничего не создавай и напиши разработчику."
fi

umask 077
rm -rf --one-file-system -- "${SECRETS_DIR}"
mkdir -m 700 -- "${SECRETS_DIR}"
for key in "${SECRET_NAMES[@]}"; do
    grep -q "^${key}:" "${ENCRYPTED}" || die "в ${ENCRYPTED} нет ${key}"
    # Straight from sops into a tmpfs file: not argv, not env, not stdout.
    sops decrypt --extract "[\"${key}\"]" "${ENCRYPTED}" >"${SECRETS_DIR}/${key}"
    # Containers run as other uids and read these through bind mounts; the 0700 directory
    # keeps them private on the host.
    chmod 644 -- "${SECRETS_DIR}/${key}"
done

commit="$(git -C "${REPO_DIR}" rev-parse --short=12 HEAD)"
[[ -z "$(git -C "${REPO_DIR}" status --porcelain)" ]] || commit="${commit}-dirty"
compose build app
docker image tag vanity-app:dev "vanity-app:${commit}"
echo "== образ vanity-app:${commit}"

if [[ -n "${first_run}" ]]; then
    docker volume create "${LIVE_VOLUME}" >/dev/null
    echo "== первый запуск: создан пустой том ${LIVE_VOLUME}; дамп пропущен, сохранять нечего"
else
    echo "== шаг 1/2: дамп работающей базы"
    compose up -d --wait db
    mkdir -p -- "${DUMP_DIR}"
    dump="${DUMP_DIR}/vanity-$(date -u +%Y%m%dT%H%M%SZ).dump"
    if ! compose exec -T db pg_dump -U vanity -d vanity --format=custom >"${dump}.part"; then
        rm -f -- "${dump}.part"
        die "СТОП на шаге 1/2 (дамп): миграция не запускалась, стенд работает как раньше."
    fi
    [[ -s "${dump}.part" ]] || die "СТОП на шаге 1/2 (дамп): пустой файл, миграция не запускалась."
    mv -- "${dump}.part" "${dump}"
    echo "== дамп: ${dump}"
fi

echo "== шаг 2/2: миграция"
if ! compose run --rm migrate >/dev/null 2>&1; then
    die "СТОП на шаге 2/2 (migrate): приложение не перезапускалось. Дамп до миграции: ${dump:-нет, первый запуск}"
fi
compose up -d --wait
compose ps
