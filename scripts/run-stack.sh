#!/usr/bin/env bash
# Brings the whole Identity Gateway system up with one command:
# PostgreSQL -> Keycloak -> Redis -> gateway -> admin console (Aspire AppHost).
#
# Usage:
#   bash scripts/run-stack.sh              # build, start, wait for health
#   bash scripts/run-stack.sh --no-build   # start without building (after a good build)
#   bash scripts/run-stack.sh --status     # show whether the system is up
#   bash scripts/run-stack.sh --help
#
# Environment:
#   STACK_LOG              log file of the AppHost (default /tmp/identity-stack.log)
#   STACK_PID_FILE         pid file of the AppHost (default /tmp/identity-stack.pid)
#   STACK_TIMEOUT_SECONDS  how long to wait for health (default 300)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

log_file="${STACK_LOG:-/tmp/identity-stack.log}"
pid_file="${STACK_PID_FILE:-/tmp/identity-stack.pid}"
build_log_file="${log_file%.log}-build.log"
gateway_health="http://localhost:5080/health"
console_alive="http://localhost:5090/alive"
setup_url="http://localhost:5091"
tenant_store="identity-data/tenants.json"
timeout_seconds="${STACK_TIMEOUT_SECONDS:-900}"

info() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

print_urls() {
    info ""
    info "The system is up:"
    info "  admin console  http://localhost:5090     sign in with the administrator created in the setup wizard"
    info "  first-run setup $setup_url     only needed when no organization exists"
    info "  gateway        http://localhost:5080     API docs at /scalar/v1, health at /health"
    info "  Keycloak       https://localhost:18080"
    info "  Aspire         http://localhost:15140    open the login URL with the token printed in $log_file"
    info ""
    info "Stop it:     bash scripts/stop-stack.sh"
    info "Smoke test:  bash scripts/smoke-test.sh"
}

# The gateway reports 503 (Degraded) until its Keycloak bootstrap is done, so the code decides, not the body.
gateway_is_healthy() {
    [ "$(curl -s -o /dev/null -w '%{http_code}' -m 3 "$gateway_health" 2>/dev/null || true)" = "200" ]
}

console_is_alive() { curl -fsS -m 3 "$console_alive" >/dev/null 2>&1; }

port_is_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") >/dev/null 2>&1; }

case "${1:-}" in
    -h | --help) sed -n '2,16p' "$0"; exit 0 ;;
esac

build=1
for arg in "$@"; do
    case "$arg" in
        --no-build) build=0 ;;
        --status)
            if console_is_alive && gateway_is_healthy; then
                print_urls
                exit 0
            fi
            info "The system is not running (or not healthy yet)."
            exit 1
            ;;
        *) fail "Unknown option: $arg (use --no-build, --status or --help)" ;;
    esac
done

# 1. Docker must be up: PostgreSQL, Keycloak and Redis run in containers.
command -v docker >/dev/null 2>&1 || fail "Docker is not installed."
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 ||
    fail "Docker is not running. Start Docker Desktop and run this script again."

# 2. A second stack would fight the first one for the fixed ports.
if console_is_alive && gateway_is_healthy; then
    info "The system is already running. Nothing to do."
    print_urls
    exit 0
fi

busy=""
for port in 5080 5090 5091 18080; do
    port_is_busy "$port" && busy="$busy $port"
done
if [ -n "$busy" ]; then
    fail "Port(s)$busy are in use. Stop the other stack first: bash scripts/stop-stack.sh"
fi

# 3. Containers left behind by a killed AppHost are stopped; remove them so the new ones can bind the ports.
leftovers="$(docker ps -aq --filter 'name=^keycloak-' 2>/dev/null || true) $(docker ps -aq --filter 'name=^redis-' 2>/dev/null || true) $(docker ps -aq --filter 'name=^mailpit-' 2>/dev/null || true)"
if [ -n "${leftovers// /}" ]; then
    info "Removing containers left by an earlier run..."
    # shellcheck disable=SC2086
    docker rm -f $leftovers >/dev/null
fi

# 4. Build. The AppHost starts with --no-build, so a broken build must stop here, not inside Aspire.
if [ "$build" -eq 1 ]; then
    info "Building IdentityService.slnx (warnings are errors)..."
    if ! dotnet build IdentityService.slnx >"$build_log_file" 2>&1; then
        tail -n 40 "$build_log_file"
        fail "The build failed. Full log: $build_log_file"
    fi
fi
if ! ls keycloak/providers/*.jar >/dev/null 2>&1; then
    info "Warning: keycloak/providers has no jar, so the weekly schedule and the SMS sign-in steps do not work."
    info "         Build it once with: bash scripts/build-keycloak-extensions.sh"
fi

# 5. Start the AppHost in the background so the terminal stays usable. In its own session (setsid), so closing
#    the terminal or stopping the script does not take the system down with it.
: >"$log_file"
rm -f "$pid_file"
info "Starting the system. AppHost log: $log_file"
apphost_command=(dotnet run --project src/Hosts/Identity.AppHost --launch-profile http --no-build)
if command -v setsid >/dev/null 2>&1; then
    # The inner shell writes its own pid, then becomes the AppHost (same pid).
    nohup setsid bash -c 'echo $$ >"$0"; exec "$@"' "$pid_file" "${apphost_command[@]}" >"$log_file" 2>&1 &
else
    nohup "${apphost_command[@]}" >"$log_file" 2>&1 &
    echo $! >"$pid_file"
fi
for _ in $(seq 1 25); do
    [ -s "$pid_file" ] && break
    sleep 0.2
done
[ -s "$pid_file" ] || fail "Could not start the AppHost. Log: $log_file"
apphost_pid="$(cat "$pid_file")"

# 6. Wait for the gateway (Keycloak bootstrap done for every organization) and the console.
#    On the first run no organization exists yet: the setup service serves the wizard and the services wait for it.
if [ ! -s "$tenant_store" ]; then
    info ""
    info "First run: no organization exists yet."
    info "Open the setup wizard in a browser:  $setup_url"
    info "After you create the organization, the gateway and the console start by themselves."
fi
start=$SECONDS
gateway_ok=0
console_ok=0
while [ $((SECONDS - start)) -lt "$timeout_seconds" ]; do
    if ! kill -0 "$apphost_pid" 2>/dev/null; then
        tail -n 40 "$log_file"
        fail "The AppHost stopped. Log: $log_file"
    fi
    if grep -qE 'already in use|Distributed application failed|Unhandled exception|fail:' "$log_file"; then
        tail -n 40 "$log_file"
        fail "Startup failed. Log: $log_file"
    fi
    if [ "$gateway_ok" -eq 0 ] && gateway_is_healthy; then
        gateway_ok=1
        info "  gateway is healthy"
    fi
    if [ "$console_ok" -eq 0 ] && console_is_alive; then
        console_ok=1
        info "  console is alive"
    fi
    if [ "$gateway_ok" -eq 1 ] && [ "$console_ok" -eq 1 ]; then
        break
    fi
    sleep 2
done

if [ "$gateway_ok" -ne 1 ] || [ "$console_ok" -ne 1 ]; then
    tail -n 40 "$log_file"
    fail "Not healthy after ${timeout_seconds} s. The AppHost keeps running; log: $log_file"
fi

print_urls
