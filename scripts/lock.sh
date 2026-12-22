#!/bin/sh
# Every Python package ZOOMRIYA ID installs, at one exact version with its
# hashes: backend/requirements.lock. The OS package build (zoomriya-os
# packages/zoomriya-id/build) and deploy/install.sh install exactly that file
# (pip --require-hashes --no-deps, then pip check), so what ships is what was
# tested and a missing package fails the build.
#
#   scripts/lock.sh            after changing backend/requirements.txt or
#                              identity-py's dependencies
#   scripts/lock.sh --check    fails if the lock is out of date (CI)
#   scripts/lock.sh --upgrade  newest versions of what isn't pinned
#
# Resolved for the box: Python 3.13 on Linux x86-64. Needs uv.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
check=""
upgrade=""
case "${1:-}" in
    --check) check=1 ;;
    --upgrade) upgrade=--upgrade ;;
esac
command -v uv >/dev/null || { echo "ERROR: uv is not installed (pipx install uv)" >&2; exit 1; }

lock="$ROOT/backend/requirements.lock"
out="$(mktemp)"
# uv keeps the versions already in its output file: the lock changes only
# where the inputs changed, or with --upgrade.
[ -f "$lock" ] && cp "$lock" "$out"
(cd "$ROOT" && uv pip compile --quiet --no-header --generate-hashes $upgrade \
    --python-version 3.13 --python-platform x86_64-manylinux_2_28 \
    backend/requirements.txt identity-py/pyproject.toml -o "$out")
{
    echo "# Every package ZOOMRIYA ID installs (scripts/lock.sh; don't edit)."
    cat "$out"
} > "$out.full"
rm -f "$out"
if [ -n "$check" ]; then
    if ! cmp -s "$out.full" "$lock"; then
        rm -f "$out.full"
        echo "ERROR: backend/requirements.lock is out of date: run scripts/lock.sh" >&2
        exit 1
    fi
    rm -f "$out.full"
    echo "backend/requirements.lock is current"
else
    mv "$out.full" "$lock"
    echo "$(grep -c '^[a-z0-9]' "$lock") packages -> backend/requirements.lock"
fi
