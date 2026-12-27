#!/usr/bin/env bash
# One command to switch the lab to a scenario, from the Mac:
#
#   scripts/lab.sh <ch1|ch2|ch3|ch4|ch5>      e.g. scripts/lab.sh ch2
#   (full names such as ch2-permissive-acl also work)
#
# 1. pushes compose.yaml, scenario.sh and scenarios/ to the Pi (never keys/data),
# 2. restarts the broker on that scenario with FRESH data (wipes only that
#    scenario's data/ and log/ on the Pi),
# 3. provisions users/roles/ACLs (scripts/dynsec-bootstrap.sh).
#
# PI_SSH overrides the Pi login (default labuser@pi5mqttserver.local).

set -euo pipefail

arg="${1:?usage: scripts/lab.sh <ch1|ch2|ch3|ch4|ch5>}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
src="$repo/infrastructure/raspberry-pi/mosquitto"
pi="${PI_SSH:-labuser@pi5mqttserver.local}"

# Short names ch1..ch5 map to the full scenario names.
case "$arg" in
    ch1) scenario=ch1-plaintext ;;
    ch2) scenario=ch2-permissive-acl ;;
    ch3) scenario=ch3-least-privilege ;;
    ch4) scenario=ch4-clientid-bound ;;
    ch5) scenario=ch5-hardened ;;
    *)   scenario="$arg" ;;
esac

[ -d "$src/scenarios/$scenario" ] || { echo "unknown scenario: $scenario" >&2; exit 1; }

echo "==> Syncing config to $pi"
rsync -a "$src/compose.yaml" "$src/scenario.sh" "$pi:mosquitto/"
rsync -a --delete "$src/scenarios/" "$pi:mosquitto/scenarios/"

echo "==> Starting $scenario on the Pi (fresh state)"
ssh -t "$pi" "cd ~/mosquitto && ./scenario.sh up $scenario --fresh"

case "$scenario" in
    ch1-plaintext|ch2-permissive-acl)
        echo "==> No ACL plugin for $scenario; password file already provisioned by scenario.sh"
        ;;
    *)
        echo "==> Provisioning"
        "$repo/scripts/dynsec-bootstrap.sh" "$scenario"
        ;;
esac
