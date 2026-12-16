#!/usr/bin/env bash
# Accounts of the running stand (run by the operator, not by the application):
#   scripts/owner/account.sh create LOGIN    new account; prints a one-time first-sign-in code
#   scripts/owner/account.sh list            login, state, created, last sign-in, disabled, locked
#   scripts/owner/account.sh disable LOGIN   sign-in refused, sessions ended
#   scripts/owner/account.sh enable LOGIN
#   scripts/owner/account.sh reset LOGIN     new code; the account's stored keys become unreadable
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

usage() { die "использование: scripts/owner/account.sh create|list|disable|enable|reset [ЛОГИН]"; }

action="${1:-}"
case "${action}" in
    list) [[ $# -eq 1 ]] || usage ;;
    create | disable | enable | reset) [[ $# -eq 2 ]] || usage ;;
    *) usage ;;
esac
login="${2:-}"

[[ -f "${LOCAL_ENV}" ]] || die "нет ${LOCAL_ENV}: стенд не настроен"
[[ -n "$(compose ps -q app 2>/dev/null)" ]] || die "стенд не запущен: scripts/up.sh"

extra=()
if [[ "${action}" == "reset" ]]; then
    cat <<EOF
ВНИМАНИЕ: сброс аккаунта ${login}.
- Пароль и TOTP задаются заново по новому коду первого входа.
- Ключ аккаунта стирается. Все уже найденные ключи этого аккаунта станут нечитаемыми
  НАВСЕГДА: восстановить их не сможет никто, ни ты, ни разработчик.
EOF
    read -r -p "Чтобы подтвердить, введи логин ещё раз: " confirm
    [[ "${confirm}" == "${login}" ]] || die "логин не совпал — ничего не изменено"
    extra=(--confirm "${confirm}")
fi

args=(account "${action}")
[[ -z "${login}" ]] || args+=("${login}")
compose exec -T app vanity-admin "${args[@]}" "${extra[@]}"
