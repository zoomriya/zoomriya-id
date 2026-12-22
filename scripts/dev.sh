#!/usr/bin/env bash
# Run ZOOMRIYA ID for development (the sign-in every app shares), on its
# socket as on the box: id.sock in $ZOOMRIYA_SOCKETS (default
# $XDG_RUNTIME_DIR/zoomriya), never a TCP port. Open the apps through the
# gateway (zoomriya-apps' platform/gateway/dev.sh), which gives it /id/, so
# the login cookies reach every app.
#
# Needs its own database once:
#   sudo -u postgres createdb -O zoomriya zoomriya_id
# and, on a machine whose Photos already has accounts, moves them over once:
#   cd backend && \
#     PHOTOS_DATABASE_URL=postgresql+psycopg://zoomriya:root@localhost:5432/zoomriya \
#     PHOTOS_LIBRARY_ROOT=<Photos' library> PHOTOS_SIGNING_KEY=<Photos' key> \
#     .zrvenv/bin/python -m app.import_from_photos
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
BACKEND="$HERE/backend"
VENV="$BACKEND/.zrvenv"
export ZOOMRIYA_SOCKETS="${ZOOMRIYA_SOCKETS:-${XDG_RUNTIME_DIR:-/tmp}/zoomriya}"
SOCKET="$ZOOMRIYA_SOCKETS/id.sock"
install -d -m 0700 "$ZOOMRIYA_SOCKETS"

if [ ! -x "$VENV/bin/python" ]; then
    echo "Creating ZOOMRIYA ID's virtualenv..."
    python3 -m venv "$VENV"
    # The versions that ship (scripts/lock.sh).
    "$VENV/bin/pip" install -q --require-hashes --no-deps -r "$BACKEND/requirements.lock"
    "$VENV/bin/pip" install -q --no-deps -e "$HERE/identity-py" \
        --config-settings editable_mode=compat
fi

# Where the family lives (shown as "Same as the family" on a member's own
# place), as the box service's dev server keeps it in a zoomriya-apps
# checkout beside this one, unless the box's is here.
if [ ! -d /data/zoomriya-box ]; then
    export ZOOMRIYA_PLACE_FILE="${ZOOMRIYA_PLACE_FILE:-$HERE/../zoomriya-apps/platform/zoomriya-box/data/place.json}"
fi

# Myira's digest secret, which its dev server makes (zoomriya-apps'
# myapps/myira/scripts/dev.sh): read at each request, so either may start first.
export MYIRA_SERVICE_KEY_FILE="${MYIRA_SERVICE_KEY_FILE:-$HERE/../zoomriya-apps/myapps/myira/dev-service.key}"

cd "$BACKEND"
"$VENV/bin/python" -m alembic upgrade head
# Development only: an empty development database gets admin / admin123, as
# before. An installed ZOOMRIYA ID has no default account or password.
printf '%s' admin123 | "$VENV/bin/python" -m app.first_admin --development admin 2>/dev/null || true
echo "ZOOMRIYA ID on $SOCKET (/id/)"
# One left by a run that was killed would stop uvicorn binding.
rm -f "$SOCKET"
# Only the code is watched: without watchfiles uvicorn polls every file
# under the folder, its virtualenv too (5,000 files, about a sixth of a core).
exec "$VENV/bin/python" -m uvicorn app.main:app --uds "$SOCKET" --reload --reload-dir app \
    --proxy-headers --forwarded-allow-ips '*'
