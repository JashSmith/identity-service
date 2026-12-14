#!/usr/bin/env bash
# Stops the whole Identity Gateway system started by scripts/run-stack.sh.
# The persistent PostgreSQL container (identity-postgres) keeps running on purpose:
# it holds the Keycloak realm data.
#
# Usage: bash scripts/stop-stack.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

pid_file="${STACK_PID_FILE:-/tmp/identity-stack.pid}"
info() { printf '%s\n' "$*"; }

stopped=0

# 1. The AppHost process from the pid file.
if [ -f "$pid_file" ]; then
    pid="$(cat "$pid_file")"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        for _ in $(seq 1 30); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 1
        done
        kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
        stopped=1
    fi
    rm -f "$pid_file"
fi

# 2. Its children (gateway, console, AppHost) can survive the parent and keep their ports.
#    The patterns match the processes' own command lines, not this script.
for pattern in 'Identity\.AppHost' 'Identity\.Gateway' 'Identity\.Admin' 'Identity\.Setup'; do
    if pkill -f "$pattern" 2>/dev/null; then stopped=1; fi
done

# 3. Session containers stay behind when the AppHost is killed; they hold the fixed ports.
containers="$(docker ps -aq --filter 'name=^keycloak-' 2>/dev/null || true) $(docker ps -aq --filter 'name=^redis-' 2>/dev/null || true) $(docker ps -aq --filter 'name=^mailpit-' 2>/dev/null || true)"
if [ -n "${containers// /}" ]; then
    info "Removing session containers..."
    # shellcheck disable=SC2086
    docker rm -f $containers >/dev/null
    stopped=1
fi

if [ "$stopped" -eq 1 ]; then
    info "The system is stopped."
else
    info "Nothing was running."
fi
info "PostgreSQL (identity-postgres) keeps running with the Keycloak data."
