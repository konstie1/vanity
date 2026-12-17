#!/usr/bin/env bash
# Known-vulnerability and lint checks of the dependencies and scripts:
#   scripts/audit.sh
# pip-audit on the application lock and the cross-check reference lock; cargo audit and
# cargo deny on the miner, and shellcheck on the scripts, where those tools are installed
# (each missing tool is reported, and the script then fails, so a gap is never silent).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly REPO_DIR
work_dir="$(mktemp -d)"
trap 'rm -rf -- "${work_dir:?}"' EXIT
missing=()

cd "${REPO_DIR}"
echo "== pip-audit: application"
uv export --quiet --frozen --no-hashes --no-emit-project >"${work_dir}/app.txt"
uv run --quiet pip-audit --strict -r "${work_dir}/app.txt"
echo "== pip-audit: cross-check reference"
uv export --quiet --frozen --no-hashes --script miner/reference/cross_check.py >"${work_dir}/reference.txt"
# PYSEC-2026-1325 (Minerva, no fixed release): a timing leak when python-ecdsa signs or makes
# keys for an observer. The reference only multiplies points for keys made in the test, offline,
# and never runs in the application.
uv run --quiet pip-audit --strict --ignore-vuln PYSEC-2026-1325 -r "${work_dir}/reference.txt"

if command -v cargo-audit >/dev/null; then
    echo "== cargo audit"
    (cd miner && cargo audit --deny warnings)
else
    missing+=(cargo-audit)
fi
if command -v cargo-deny >/dev/null; then
    echo "== cargo deny"
    (cd miner && cargo deny check advisories bans sources)
else
    missing+=(cargo-deny)
fi
if command -v shellcheck >/dev/null; then
    echo "== shellcheck"
    find scripts -name '*.sh' -print0 | xargs -0 shellcheck -x
else
    missing+=(shellcheck)
fi

if ((${#missing[@]})); then
    echo "не установлены: ${missing[*]} — эти проверки не выполнены" >&2
    exit 1
fi
echo "== all checks passed"
