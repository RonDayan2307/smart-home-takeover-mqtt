#!/usr/bin/env bash
# Creates the Mosquitto Dynamic Security roles, clients and ACLs for the
# ESP32 devices (led, buzzer, door, alarm), the household users (owner, viewer,
# guest), and a role-less "stranger" client (can connect, can do nothing; usable
# as an attacker stand-in).
#
# Run from the Mac AFTER the broker is up with the dynamic-security plugin
# enabled and the dynsec admin created (see infrastructure/raspberry-pi/README.md).
# The dynsec admin is for provisioning only: never use it on a device or app.
#
# Required environment (never commit these values):
#   MQTT_HOST              broker host/IP, must match the server cert SAN
#   MQTT_CAFILE            path to ca.crt
#   DYNSEC_ADMIN_USER      dynsec admin username
#   DYNSEC_ADMIN_PASSWORD  dynsec admin password
#   PW_OWNER PW_VIEWER PW_GUEST PW_STRANGER  household / guest / stranger passwords
#                          (use single quotes: export PW_OWNER='pa$$word!')
#
# Device usernames and passwords (led, buzzer, door, alarm) are read from
# firmware/esp32-clients/include/secrets.h (override the path with SECRETS_FILE).
#
# Optional: MQTT_PORT (default 8883); USER_<NAME> / PW_<NAME> override any
# value, including the ones read from secrets.h.
#
# Idempotent-ish: re-running reports "already exists" errors for existing
# objects; use `mosquitto_ctrl dynsec setClientPassword` to rotate passwords.

set -uo pipefail

: "${MQTT_HOST:?}" "${MQTT_CAFILE:?}" "${DYNSEC_ADMIN_USER:?}" "${DYNSEC_ADMIN_PASSWORD:?}"
# Device usernames/passwords are read from the firmware's secrets.h so the
# broker and the ESP32s cannot drift apart. An env var (USER_LED, PW_LED, ...)
# overrides the file. Limitation: the value is taken verbatim from between the
# quotes, so C escape sequences (\" or \\) in a password are not supported.
SECRETS_FILE="${SECRETS_FILE:-$(cd "$(dirname "$0")/.." && pwd)/firmware/esp32-clients/include/secrets.h}"

secret() { # <C identifier> -> string value from secrets.h (empty if missing)
    [ -r "$SECRETS_FILE" ] || return 0
    sed -nE "s/^[[:space:]]*(const|constexpr)[[:space:]]+char[[:space:]]+$1\[\][[:space:]]*=[[:space:]]*\"(.*)\";.*/\2/p" \
        "$SECRETS_FILE" | head -n 1
}

USER_LED="${USER_LED:-$(secret MQTT_LED_USERNAME)}"
USER_BUZZER="${USER_BUZZER:-$(secret MQTT_BUZZER_USERNAME)}"
USER_DOOR="${USER_DOOR:-$(secret MQTT_DOOR_USERNAME)}"
USER_ALARM="${USER_ALARM:-$(secret MQTT_ALARM_USERNAME)}"
PW_LED="${PW_LED:-$(secret MQTT_LED_PASSWORD)}"
PW_BUZZER="${PW_BUZZER:-$(secret MQTT_BUZZER_PASSWORD)}"
PW_DOOR="${PW_DOOR:-$(secret MQTT_DOOR_PASSWORD)}"
PW_ALARM="${PW_ALARM:-$(secret MQTT_ALARM_PASSWORD)}"

: "${USER_LED:?not in $SECRETS_FILE}" "${USER_BUZZER:?not in $SECRETS_FILE}"
: "${USER_DOOR:?not in $SECRETS_FILE}" "${USER_ALARM:?not in $SECRETS_FILE}"
: "${PW_LED:?not in $SECRETS_FILE}" "${PW_BUZZER:?not in $SECRETS_FILE}"
: "${PW_DOOR:?not in $SECRETS_FILE}" "${PW_ALARM:?not in $SECRETS_FILE}"
: "${PW_OWNER:?}" "${PW_VIEWER:?}" "${PW_GUEST:?}" "${PW_STRANGER:?}"

USER_OWNER="${USER_OWNER:-household-owner}"
USER_VIEWER="${USER_VIEWER:-household-viewer}"
USER_GUEST="${USER_GUEST:-guest}"
USER_STRANGER="${USER_STRANGER:-stranger}"

ctrl() {
    mosquitto_ctrl -h "$MQTT_HOST" -p "${MQTT_PORT:-8883}" --cafile "$MQTT_CAFILE" \
        -u "$DYNSEC_ADMIN_USER" -P "$DYNSEC_ADMIN_PASSWORD" dynsec "$@"
}

# A role may: publish to a topic (client -> broker) or receive from a topic
# (subscribe + broker -> client delivery). Both ACL types are needed to receive.
allow_pub() { ctrl addRoleACL "$1" publishClientSend "$2" allow 10; }
allow_sub() {
    ctrl addRoleACL "$1" subscribeLiteral "$2" allow 10
    ctrl addRoleACL "$1" publishClientReceive "$2" allow 10
}

make_client() { # <username> <password> [role]
    # No client id is enforced: devices connect as <prefix>-<MAC> (see mqtt_service.cpp).
    ctrl createClient "$1" -p "$2"
    if [ -n "${3:-}" ]; then
        ctrl addClientRole "$1" "$3" 1
    fi
}

# ------------------------------------------------------------------
# Default-deny: anything not granted by a role is refused.
# ------------------------------------------------------------------
for acl in publishClientSend publishClientReceive subscribe unsubscribe; do
    ctrl setDefaultACLAccess "$acl" deny
done

# ------------------------------------------------------------------
# Roles (topics mirror SUBSCRIPTIONS/PUBLICATIONS in src/devices/*.cpp)
# ------------------------------------------------------------------
for r in led-device buzzer-device door-device alarm-device household-viewer household-guest household-owner; do
    ctrl createRole "$r"
done

# led: receives commands, reports info
allow_sub led-device smarthome/led/actions
allow_pub led-device smarthome/led/info

# buzzer: receives commands, reports info
allow_sub buzzer-device smarthome/buzzer/actions
allow_pub buzzer-device smarthome/buzzer/info

# door: receives open/close (position) and lock/unlock, reports info and alerts
allow_sub door-device smarthome/door/position
allow_sub door-device smarthome/door/lock
allow_pub door-device smarthome/door/info
allow_pub door-device smarthome/door/alert

# alarm: receives arm/disarm and door alerts, reports info
allow_sub alarm-device smarthome/alarm/actions
allow_sub alarm-device smarthome/door/alert
allow_pub alarm-device smarthome/alarm/info

# household-viewer: read-only (state and alerts), no commands
for t in led/info buzzer/info alarm/info door/info door/alert; do
    allow_sub household-viewer "smarthome/$t"
done

# household-guest: may open/close the door and see its state. It cannot lock or
# unlock, nor touch the alarm, LED or buzzer. Opening a locked door makes the
# door device publish an alert, so a guest doing that sets off an armed alarm.
allow_pub household-guest smarthome/door/position
allow_sub household-guest smarthome/door/info

# household-owner: same visibility as the viewer, plus every command topic
# (including door open/close and lock/unlock and alarm arm/disarm).
for t in led/info buzzer/info alarm/info door/info door/alert; do
    allow_sub household-owner "smarthome/$t"
done
for t in led/actions buzzer/actions alarm/actions door/position door/lock; do
    allow_pub household-owner "smarthome/$t"
done

# ------------------------------------------------------------------
# Clients
# ------------------------------------------------------------------
make_client "$USER_LED"    "$PW_LED"    led-device
make_client "$USER_BUZZER" "$PW_BUZZER" buzzer-device
make_client "$USER_DOOR"   "$PW_DOOR"   door-device
make_client "$USER_ALARM"  "$PW_ALARM"  alarm-device
make_client "$USER_OWNER"  "$PW_OWNER"  household-owner
make_client "$USER_VIEWER" "$PW_VIEWER" household-viewer
make_client "$USER_GUEST"  "$PW_GUEST"  household-guest
make_client "$USER_STRANGER" "$PW_STRANGER" # no role: can connect, can do nothing

echo "Done. Verify with: mosquitto_ctrl ... dynsec listClients / getRole <name>"
