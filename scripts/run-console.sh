#!/usr/bin/env bash
# Runs only the admin console against an already running system (started by scripts/run-stack.sh).
# The AppHost normally passes the organization list and the OIDC client secret to the console. When the console
# runs alone, the organizations come from the shared tenant store and the secret from the AppHost user secrets.
#
# Usage: bash scripts/run-console.sh [--no-build]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# The gateway must be up: the console signs admins in through it and reads their permissions from it.
curl -fsS -m 3 http://localhost:5090/alive >/dev/null 2>&1 &&
    fail "The console is already running (http://localhost:5090). Stop it first."
if [ "$(curl -s -o /dev/null -w '%{http_code}' -m 3 http://localhost:5080/health || true)" != "200" ]; then
    fail "The gateway is not healthy. Start the whole system first: bash scripts/run-stack.sh"
fi

secret="$(dotnet user-secrets list --project src/Hosts/Identity.AppHost 2>/dev/null |
    sed -n 's/^Parameters:admin-console-client-secret *= *//p' | head -n 1)"
[ -n "$secret" ] ||
    fail "No admin-console client secret in the AppHost user secrets. Run 'bash scripts/run-stack.sh' once, so Aspire creates it."

build_args=()
[ "${1:-}" = "--no-build" ] && build_args+=(--no-build)

echo "Starting the console on http://localhost:5090 (organizations from identity-data/tenants.json)..."
Console__ClientSecret="$secret" \
Identity__TenantStore__Path="$PWD/identity-data/tenants.json" \
    dotnet run --project src/Hosts/Identity.Admin --launch-profile http "${build_args[@]}"
