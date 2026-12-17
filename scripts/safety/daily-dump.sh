#!/usr/bin/env bash
# The daily dump of the stand's database, started once a day by a system unit that runs as the
# owner (the unit is installed outside this repository):
#   scripts/safety/daily-dump.sh
# pg_dump -Fc of the running database, checked with pg_restore --list and sha256, into
# DUMP_DIR (0700, files 0600). Keeps the newest 14 daily and 8 weekly dumps (a weekly one is a
# hard link to a daily one, made when the newest weekly is older than six days) and touches no
# other file. Keys in the database are only ever ciphertext, so the dump holds no key in clear;
# sessions and speed samples are left out (not data). On failure: one short notification, no
# details; the journal has the step that failed, never data.
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly KEEP_DAILY=14 KEEP_WEEKLY=8 WEEK_SECONDS=$((6 * 24 * 3600))
readonly DAILY="vanity-dev-daily" WEEKLY="vanity-dev-weekly"

on_exit() {
    local status=$? notify="${VANITY_NOTIFY:-$(command -v tg-notify || true)}"
    rm -f -- "${partial:-}" "${partial:-}.sha256"
    [[ ${status} -ne 0 ]] || return 0
    if [[ -n "${notify}" ]]; then
        "${notify}" --as dev --to owner "vanity: ежедневный дамп не сделан, подробности в журнале" ||
            echo "уведомление не отправлено" >&2
    else
        echo "нет tg-notify: уведомление не отправлено" >&2
    fi
}
trap on_exit EXIT

# Tests name their own throwaway container; by default it is the stand's database.
db="${VANITY_DAILY_DB:-$(docker ps -q --filter "label=com.docker.compose.project=vanity-dev" \
    --filter "label=com.docker.compose.service=db" --filter status=running)}"
[[ -n "${db}" ]] || die "база стенда не запущена"

umask 077
mkdir -p -- "${DUMP_DIR}"
chmod 700 -- "${DUMP_DIR}"
revision="$(docker exec "${db}" psql -U vanity -d vanity -tAc 'SELECT version_num FROM alembic_version')" ||
    die "не удалось прочитать ревизию базы"
[[ "${revision}" =~ ^[0-9a-z_]+$ ]] || die "странная ревизия базы"
name="${DAILY}-${revision}-$(date -u +%Y%m%dT%H%M%SZ).dump"
partial="${DUMP_DIR}/${name}.partial"

docker exec "${db}" pg_dump -U vanity -d vanity -Fc \
    --exclude-table-data=web_session --exclude-table-data=miner_sample >"${partial}" ||
    die "pg_dump не удался"
tables="$(docker exec -i "${db}" pg_restore --list <"${partial}" | grep -c ' TABLE DATA ')" ||
    die "pg_restore --list не читает дамп"
[[ "${tables}" -gt 0 ]] || die "в дампе нет данных таблиц"
(cd "${DUMP_DIR}" && sha256sum -- "${name}.partial") | sed 's/\.partial$//' >"${partial}.sha256"
mv -n -- "${partial}" "${DUMP_DIR}/${name}"
mv -n -- "${partial}.sha256" "${DUMP_DIR}/${name}.sha256"
(cd "${DUMP_DIR}" && sha256sum --quiet -c -- "${name}.sha256") || die "sha256 не совпал после записи"
echo "revision ${revision}; tables with data ${tables}; DUMP ${name}"

# Dumps of one kind, newest first: the name ends in the UTC time, which sorts as text.
newest_first() {
    find "${DUMP_DIR}" -maxdepth 1 -type f -name "$1-*.dump" -printf '%f\n' |
        sed -E 's/^(.*-([0-9]{8}T[0-9]{6}Z)\.dump)$/\2 \1/' | sort -r | cut -d' ' -f2
}

latest_weekly="$(newest_first "${WEEKLY}" | head -n 1)"
if [[ -z "${latest_weekly}" ]] ||
    (($(date +%s) - $(stat -c %Y -- "${DUMP_DIR}/${latest_weekly}") > WEEK_SECONDS)); then
    weekly="${WEEKLY}${name#"${DAILY}"}"
    ln -- "${DUMP_DIR}/${name}" "${DUMP_DIR}/${weekly}"
    sed "s/  ${name}\$/  ${weekly}/" "${DUMP_DIR}/${name}.sha256" >"${DUMP_DIR}/${weekly}.sha256"
    (cd "${DUMP_DIR}" && sha256sum --quiet -c -- "${weekly}.sha256") || die "недельная копия не сошлась"
    echo "weekly ${weekly}"
fi

prune() {
    local kind="$1" keep="$2" file
    newest_first "${kind}" | tail -n +"$((keep + 1))" | while read -r file; do
        rm -f -- "${DUMP_DIR:?}/${file}" "${DUMP_DIR:?}/${file}.sha256"
    done
    echo "${kind}: kept $(newest_first "${kind}" | wc -l)"
}
prune "${DAILY}" "${KEEP_DAILY}"
prune "${WEEKLY}" "${KEEP_WEEKLY}"
