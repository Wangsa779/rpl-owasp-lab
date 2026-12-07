#!/usr/bin/env bash
# Single-container launcher for Render / Northflank / any platform that injects
# a public port through $PORT.
#
# It runs the six Flask apps on loopback (8000-8005), waits for all of them to
# answer, renders the nginx template with the platform's $PORT, and then keeps
# nginx in the foreground (daemon off) as the container's public entrypoint.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_ROOT="${LAB_DATA_ROOT:-/tmp/lab_data}"

# Render/Northflank always set PORT.  Default to 8080 (unprivileged) so a plain
# `docker run` without -e PORT=... still works and nginx never needs root.
PORT="${PORT:-8080}"
export PORT

export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1

# ── writable data directories ────────────────────────────────────────────────
# Everything lives on /tmp: free platforms give no persistent disk, and the
# multi-container deployment already treats lab data as throwaway.
mkdir -p \
    "$DATA_ROOT/gate" \
    "$DATA_ROOT/scoreboard" \
    "$DATA_ROOT/lab1" \
    "$DATA_ROOT/lab2" \
    "$DATA_ROOT/lab3" \
    "$DATA_ROOT/lab4"

# nginx scratch dirs and log files.  Everything nginx writes lives here, so the
# master and worker processes can run as appuser (no /var or /run access).
mkdir -p \
    /tmp/nginx/client_body \
    /tmp/nginx/proxy \
    /tmp/nginx/fastcgi \
    /tmp/nginx/uwsgi \
    /tmp/nginx/scgi
touch /tmp/nginx/access.log /tmp/nginx/error.log

# Be permissive inside the throwaway container regardless of the runtime UID.
chmod 0777 "$DATA_ROOT" "$DATA_ROOT"/* /tmp/nginx /tmp/nginx/* 2>/dev/null || true
chmod 0666 /tmp/nginx/access.log /tmp/nginx/error.log 2>/dev/null || true

export GATE_DATA_DIR="$DATA_ROOT/gate"
export SCORE_DATA_DIR="$DATA_ROOT/scoreboard"

# ── background process bookkeeping ───────────────────────────────────────────
APP_PIDS=()
NGINX_PID=""

cleanup() {
    trap - EXIT INT TERM
    echo "[entrypoint] shutting down background services..."
    if [[ -n "$NGINX_PID" ]] && kill -0 "$NGINX_PID" 2>/dev/null; then
        kill -TERM "$NGINX_PID" 2>/dev/null || true
    fi
    for pid in "${APP_PIDS[@]:-}"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
        fi
    done
    wait 2>/dev/null || true
}

on_signal() {
    cleanup
    exit 0
}

trap cleanup EXIT
trap on_signal INT TERM

# ── app launcher ─────────────────────────────────────────────────────────────
# start_app <name> <dir> <port> <data-env-var> <data-dir> <python-init-snippet>
start_app() {
    local name="$1"
    local dir="$2"
    local port="$3"
    local data_var="$4"
    local data_dir="$5"
    local init_snippet="$6"

    (
        cd "$dir"
        export "${data_var}=${data_dir}"

        # Gunicorn imports `app:app` but does not run Flask's __main__ block, so
        # create/seed the SQLite DB (and any secret files) here first.  Existing
        # DBs are kept; only a missing DB is initialized.
        python -c "$init_snippet"

        exec gunicorn \
            --workers 1 \
            --threads 4 \
            --worker-class gthread \
            --bind "127.0.0.1:${port}" \
            --timeout 120 \
            --graceful-timeout 30 \
            --access-logfile - \
            --error-logfile - \
            app:app
    ) &

    APP_PIDS+=("$!")
    echo "[entrypoint] started ${name} on 127.0.0.1:${port} (pid $!)"
}

echo "[entrypoint] data root: $DATA_ROOT"

# Scoreboard / landing page.
start_app "scoreboard" "/app/scoreboard" 8000 \
    "SCORE_DATA_DIR" "$DATA_ROOT/scoreboard" \
    "import app"

# Four labs.  Each gets its own LAB_DATA_DIR; the apps read it at import time.
start_app "lab1-shop" "/app/lab1-shop" 8001 \
    "LAB_DATA_DIR" "$DATA_ROOT/lab1" \
    "import os, app; os.path.exists(app.DB_PATH) or app.init(); app._write_secret_file()"

start_app "lab2-bank" "/app/lab2-bank" 8002 \
    "LAB_DATA_DIR" "$DATA_ROOT/lab2" \
    "import os, app; os.path.exists(app.DB_PATH) or app.init(); app._write_secrets()"

start_app "lab3-intranet" "/app/lab3-intranet" 8003 \
    "LAB_DATA_DIR" "$DATA_ROOT/lab3" \
    "import os, app; os.path.exists(app.DB_PATH) or app.init(); app._write_secret()"

# Login gateway / student CMS.  init_db() is idempotent and seeds the first user.
start_app "gate" "/app/gate" 8004 \
    "GATE_DATA_DIR" "$DATA_ROOT/gate" \
    "import app; app.init_db()"

start_app "lab4-tower" "/app/lab4-tower" 8005 \
    "LAB_DATA_DIR" "$DATA_ROOT/lab4" \
    "import os, app; os.path.exists(app.DB_PATH) or app.init(); app._write_secret()"

# ── wait for every app to answer HTTP before exposing nginx ──────────────────
echo "[entrypoint] waiting for all six apps on 127.0.0.1:8000-8005..."
python - <<'PY'
import http.client
import sys
import time

ports = [8000, 8001, 8002, 8003, 8004, 8005]
pending = set(ports)
deadline = time.time() + 120

while pending and time.time() < deadline:
    for port in sorted(pending):
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            conn.request("GET", "/")
            resp = conn.getresponse()
            resp.read(2048)
            conn.close()
            pending.discard(port)
        except Exception:
            pass
    if pending:
        time.sleep(0.5)

if pending:
    print(f"[entrypoint] ERROR: no response from ports: {sorted(pending)}", file=sys.stderr)
    sys.exit(1)

print("[entrypoint] all six apps are responding")
PY

# ── render nginx config and start the public server ──────────────────────────
# Only $PORT is substituted; nginx's own $variables must stay intact.
envsubst '$PORT' < "$SCRIPT_DIR/nginx.single.conf.template" > /etc/nginx/nginx.conf

nginx -t

echo "[entrypoint] starting nginx on 0.0.0.0:${PORT}"
# `daemon off` keeps nginx in the foreground of the container.  We background it
# just long enough to `wait`, so the shell stays alive to trap stop signals and
# clean up the six app processes.
nginx -g 'daemon off;' &
NGINX_PID=$!

wait "$NGINX_PID" || true
