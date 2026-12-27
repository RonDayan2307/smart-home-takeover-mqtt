#!/usr/bin/env bash
# Provision the Mosquitto Dynamic Security roles, clients and ACLs for a lab
# scenario.
#   scripts/dynsec-bootstrap.sh <scenario>
#
# Scenarios (see infrastructure/raspberry-pi/mosquitto/scenarios/README.md):
#   ch1-plaintext        no TLS (port 1883)
#   ch2-permissive-acl   TLS, guest may do anything (INSECURE)
#   ch3-least-privilege  TLS, least-privilege ACLs, Client IDs not bound
#   ch4-clientid-bound   + device Client IDs bound to their accounts
#   ch5-hardened         same accounts as ch4
#
# LAB DEFAULTS. Every value can be overridden: USER_<X> / PW_<X>.
#   device users   led / door / alarm      password Sisma<led|door|alarm>123!
#   household      household-owner, household-viewer, guest, stranger
#                  password Sisma<owner|viewer|guest|stranger>123!
#   dynsec admin   admin                   password Sismaadmin123!
# The firmware (secrets.h) must use the same device passwords.
#

set -uo pipefail

SCENARIO="${1:-}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

case "$SCENARIO" in
    ch1-plaintext)       MQTT_TLS=0; ACL_PROFILE=least-privilege; BIND_CLIENT_IDS=0 ;;
    ch2-permissive-acl)  MQTT_TLS=1; ACL_PROFILE=permissive;      BIND_CLIENT_IDS=0 ;;
    ch3-least-privilege) MQTT_TLS=1; ACL_PROFILE=least-privilege; BIND_CLIENT_IDS=0 ;;
    ch4-clientid-bound|ch5-hardened)
                         MQTT_TLS=1; ACL_PROFILE=least-privilege; BIND_CLIENT_IDS=1 ;;
    *) sed -n '2,12p' "$0" >&2; exit 1 ;;
esac

MQTT_HOST="${MQTT_HOST:-192.168.0.16}"
MQTT_CAFILE="${MQTT_CAFILE:-$REPO/mac/ca/ca.crt}"
if [ "$MQTT_TLS" = 0 ]; then MQTT_PORT="${MQTT_PORT:-1883}"; else MQTT_PORT="${MQTT_PORT:-8883}"; fi
PI_SSH="${PI_SSH:-labuser@pi5mqttserver.local}"

DYNSEC_ADMIN_USER="${DYNSEC_ADMIN_USER:-admin}"
DYNSEC_ADMIN_PASSWORD="${DYNSEC_ADMIN_PASSWORD:-Sismaadmin123!}"

USER_LED="${USER_LED:-led}";        PW_LED="${PW_LED:-Sismaled123!}"
USER_DOOR="${USER_DOOR:-door}";     PW_DOOR="${PW_DOOR:-Sismadoor123!}"
USER_ALARM="${USER_ALARM:-alarm}";  PW_ALARM="${PW_ALARM:-Sismaalarm123!}"
USER_OWNER="${USER_OWNER:-household-owner}";   PW_OWNER="${PW_OWNER:-Sismaowner123!}"
USER_VIEWER="${USER_VIEWER:-household-viewer}"; PW_VIEWER="${PW_VIEWER:-Sismaviewer123!}"
USER_GUEST="${USER_GUEST:-guest}";             PW_GUEST="${PW_GUEST:-Sismaguest123!}"
USER_STRANGER="${USER_STRANGER:-stranger}";    PW_STRANGER="${PW_STRANGER:-Sismastranger123!}"

ctrl() {
    if [ "$MQTT_TLS" = 0 ]; then
        mosquitto_ctrl -h "$MQTT_HOST" -p "$MQTT_PORT" \
            -u "$DYNSEC_ADMIN_USER" -P "$DYNSEC_ADMIN_PASSWORD" dynsec "$@"
    else
        mosquitto_ctrl -h "$MQTT_HOST" -p "$MQTT_PORT" --cafile "$MQTT_CAFILE" \
            -u "$DYNSEC_ADMIN_USER" -P "$DYNSEC_ADMIN_PASSWORD" dynsec "$@"
    fi
}

# Wait for the broker (it may still be starting after a scenario switch).
printf 'Waiting for broker %s:%s' "$MQTT_HOST" "$MQTT_PORT"
for _ in $(seq 1 30); do
    ctrl listRoles >/dev/null 2>&1 && { echo " ready"; break; }
    printf '.'; sleep 1
done
ctrl listRoles >/dev/null 2>&1 || { echo; echo "Broker not reachable / admin login failed" >&2; exit 1; }

# Device Client ID = <prefix>-<MAC>. Take it from the environment, else from the
# connection lines in the Pi's broker logs: "... as led-AABBCC (p2, ..., u'led')".
discover_cid() { # <username>
    ssh -o BatchMode=yes "$PI_SSH" 'cat ~/mosquitto/log/*/mosquitto.log 2>/dev/null' \
        | sed -nE "s/.* as ([^ ]+) \(.*u'$1'\).*/\1/p" | tail -n 1
}

if [ "$BIND_CLIENT_IDS" = 1 ]; then
    CID_LED="${CID_LED:-$(discover_cid "$USER_LED")}"
    CID_DOOR="${CID_DOOR:-$(discover_cid "$USER_DOOR")}"
    CID_ALARM="${CID_ALARM:-$(discover_cid "$USER_ALARM")}"
    for v in CID_LED CID_DOOR CID_ALARM; do
        if [ -z "${!v}" ]; then
            echo "Cannot find the Client ID for $v. Connect that device once (e.g. in" >&2
            echo "ch3-least-privilege) so it shows in the broker log, or set $v=<prefix>-<MAC>." >&2
            exit 1
        fi
    done
    echo "Binding device Client IDs: led=$CID_LED door=$CID_DOOR alarm=$CID_ALARM"
fi

# A role may: publish to a topic (client -> broker) or receive from a topic
# (subscribe + broker -> client delivery). Both ACL types are needed to receive.
allow_pub() { ctrl addRoleACL "$1" publishClientSend "$2" allow 10; }
allow_sub() {
    ctrl addRoleACL "$1" subscribeLiteral "$2" allow 10
    ctrl addRoleACL "$1" publishClientReceive "$2" allow 10
}

make_client() { # <username> <password> [role] [client id to bind]
    # Unless a client id is given, none is enforced: devices connect as
    # <prefix>-<MAC> (see mqtt_service.cpp).
    if [ -n "${4:-}" ]; then
        ctrl createClient "$1" -c "$4" -p "$2"
    else
        ctrl createClient "$1" -p "$2"
    fi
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
for r in led-device door-device alarm-device household-viewer household-guest household-owner; do
    ctrl createRole "$r"
done

# led: receives commands, reports info
allow_sub led-device smarthome/led/actions
allow_pub led-device smarthome/led/info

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
for t in led/info alarm/info door/info door/alert; do
    allow_sub household-viewer "smarthome/$t"
done

# household-guest: may open/close the door and see its state. It cannot lock or
# unlock, nor touch the alarm or LED. Opening a locked door makes the
# door device publish an alert, so a guest doing that sets off an armed alarm.
allow_pub household-guest smarthome/door/position
allow_sub household-guest smarthome/door/info
if [ "$ACL_PROFILE" = permissive ]; then
    echo "WARNING: permissive ACLs, household-guest gets '#'" >&2
    allow_pub household-guest '#'
    allow_sub household-guest '#'
fi

# household-owner: same visibility as the viewer, plus every command topic
# (including door open/close and lock/unlock and alarm arm/disarm).
for t in led/info alarm/info door/info door/alert; do
    allow_sub household-owner "smarthome/$t"
done
for t in led/actions alarm/actions door/position door/lock; do
    allow_pub household-owner "smarthome/$t"
done

# ------------------------------------------------------------------
# unpinned: the dashboard connects with random IDs and admin is trusted.
# ------------------------------------------------------------------
if [ "$BIND_CLIENT_IDS" = 1 ]; then
    CID_OWNER="${CID_OWNER:-$USER_OWNER}";       CID_VIEWER="${CID_VIEWER:-$USER_VIEWER}"
    CID_GUEST="${CID_GUEST:-$USER_GUEST}";       CID_STRANGER="${CID_STRANGER:-$USER_STRANGER}"
    make_client "$USER_LED"    "$PW_LED"    led-device   "$CID_LED"
    make_client "$USER_DOOR"   "$PW_DOOR"   door-device  "$CID_DOOR"
    make_client "$USER_ALARM"  "$PW_ALARM"  alarm-device "$CID_ALARM"
    make_client "$USER_OWNER"  "$PW_OWNER"  household-owner  "$CID_OWNER"
    make_client "$USER_VIEWER" "$PW_VIEWER" household-viewer "$CID_VIEWER"
    make_client "$USER_GUEST"  "$PW_GUEST"  household-guest  "$CID_GUEST"
    make_client "$USER_STRANGER" "$PW_STRANGER" "" "$CID_STRANGER" # no role: can connect, can do nothing
    echo "Pinned Client IDs: owner=$CID_OWNER viewer=$CID_VIEWER guest=$CID_GUEST stranger=$CID_STRANGER"
else
    make_client "$USER_LED"    "$PW_LED"    led-device
    make_client "$USER_DOOR"   "$PW_DOOR"   door-device
    make_client "$USER_ALARM"  "$PW_ALARM"  alarm-device
    make_client "$USER_OWNER"  "$PW_OWNER"  household-owner
    make_client "$USER_VIEWER" "$PW_VIEWER" household-viewer
    make_client "$USER_GUEST"  "$PW_GUEST"  household-guest
    make_client "$USER_STRANGER" "$PW_STRANGER" # no role: can connect, can do nothing
fi

ctrl addClientRole "$DYNSEC_ADMIN_USER" household-owner 1
echo "Done: $SCENARIO provisioned. Verify with: mosquitto_ctrl ... dynsec listClients"
