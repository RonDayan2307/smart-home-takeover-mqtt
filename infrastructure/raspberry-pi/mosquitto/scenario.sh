#!/usr/bin/env bash
# Run on the Pi from ~/mosquitto. Switch the broker to a lab scenario.
#
#   ./scenario.sh list
#   ./scenario.sh up <name> [--fresh]  # stop current scenario, start <name>;
#                                      # --fresh wipes that scenario's data/log
#   ./scenario.sh down
#   ./scenario.sh status
#
# First start of a scenario creates data/<name>/dynamic-security.json with the
# dynsec admin (DYNSEC_ADMIN_USER / DYNSEC_ADMIN_PASSWORD, default admin /
# Sismaadmin123!).

set -euo pipefail
cd "$(dirname "$0")"

IMAGE="eclipse-mosquitto:2.1.2-alpine"
cmd="${1:-}"; name="${2:-}"

# labuser is not in the docker group on the Pi, so docker needs sudo.
dk() { sudo docker "$@"; }
compose() { dk compose --env-file "scenarios/$name/scenario.env" "$@"; }

case "$cmd" in
list)
    ls -1 scenarios | grep -v '\.md$'
    ;;
status)
    dk ps --filter name=^mosquitto$ --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'
    ;;
down)
    dk rm -f mosquitto >/dev/null 2>&1 || true
    ;;
up)
    [ -f "scenarios/$name/scenario.env" ] || { echo "unknown scenario: $name" >&2; exit 1; }
    dk rm -f mosquitto >/dev/null 2>&1 || true

    asroot() { dk run --rm --user 0 -v "$PWD:/w" "$IMAGE" "$@"; }

    if [ "${3:-}" = "--fresh" ]; then
        echo "Wiping data/$name and log/$name"
        asroot sh -c "rm -rf /w/data/$name /w/log/$name"
    fi
    asroot sh -c "mkdir -p /w/data/$name /w/log/$name && chown -R 1883:1883 /w/data/$name /w/log/$name"

    # data/ is 1883-owned (mode 750): labuser cannot see inside, so test as root.
    if ! asroot test -f "/w/data/$name/dynamic-security.json"; then
        echo "Creating dynsec admin '${DYNSEC_ADMIN_USER:-admin}' for '$name'"
        dk run --rm --user 1883:1883 -v "$PWD/data/$name:/mosquitto/data" "$IMAGE" \
            mosquitto_ctrl dynsec init /mosquitto/data/dynamic-security.json \
            "${DYNSEC_ADMIN_USER:-admin}" "${DYNSEC_ADMIN_PASSWORD:-Sismaadmin123!}"
    fi

    compose up -d --force-recreate
    ;;
*)
    sed -n '2,14p' "$0"; exit 1
    ;;
esac
