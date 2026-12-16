#!/usr/bin/env bash
# Stops the dev stand and removes decrypted secrets from tmpfs. The data volume is external:
# compose never removes it, not even with -v.
set -euo pipefail
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

compose down
rm -rf --one-file-system -- "${SECRETS_DIR}"
