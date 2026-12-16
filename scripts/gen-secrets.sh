#!/usr/bin/env bash
# Creates the encrypted dev secrets file with random values: postgres_password, app_db_password,
# miner_db_password, session_key, data_key. Values go from the CSPRNG straight into `sops encrypt`
# via stdin — never to stdout, argv or disk. Requires .sops.yaml (age recipient) in the main checkout.
# Refuses to overwrite: a new data_key would make the stored TOTP seeds unreadable.
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

command -v sops >/dev/null || die "нет sops в PATH"
[[ -f "${STATE_DIR}/.sops.yaml" ]] || die "нет ${STATE_DIR}/.sops.yaml (age-получатель dev)"
[[ ! -e "${ENCRYPTED}" ]] || die "${ENCRYPTED} уже есть — не перезаписываю"

umask 077
mkdir -p -- "$(dirname "${ENCRYPTED}")"
cd "${STATE_DIR}"
python3 -I -c '
import json, secrets
print(json.dumps({
    "postgres_password": secrets.token_urlsafe(32),
    "app_db_password": secrets.token_urlsafe(32),
    "miner_db_password": secrets.token_urlsafe(32),
    "session_key": secrets.token_urlsafe(48),
    "data_key": secrets.token_urlsafe(48),
}))
' | sops encrypt --input-type json --output-type yaml \
    --filename-override "secrets/dev.enc.yaml" /dev/stdin >"${ENCRYPTED}.tmp"
grep -q '^data_key: ENC\[' "${ENCRYPTED}.tmp" || { rm -f -- "${ENCRYPTED}.tmp"; die "шифрование не удалось"; }
mv -- "${ENCRYPTED}.tmp" "${ENCRYPTED}"
echo "создан ${ENCRYPTED} (зашифрован)"
