#!/usr/bin/env bash
# Creates the Dynamic Security roles and the client the dashboard uses:
#
#   dashboard-service     role: may send Dynamic Security commands and read their
#                         responses. The dashboard uses this to look up each user's roles
#                         and ACLs. NOTE: dynsec has no per-command permissions, so any
#                         client that can send commands can create clients and change ACLs.
#                         This account is admin-equivalent: protect its password like one.
#   dashboard-log-reader  role: may subscribe to the broker's live log topics
#                         ($SYS/broker/log/#, published when mosquitto.conf has
#                         `log_dest topic`). Safe to give to any client that should see the log.
#
# The client `dashboard-service` (override with USER_DASHBOARD) gets both roles, so the
# dashboard backend can read the log feed. Remove the log-reader role from it with
# `dynsec removeClientRole dashboard-service dashboard-log-reader` if you don't want that.
#
# Run from the Mac AFTER scripts/dynsec-bootstrap.sh. The dynsec admin is used here for
# provisioning only; the dashboard itself never gets the admin credentials.
#
# Required environment (never commit these values):
#   MQTT_HOST              broker host/IP, must match the server cert SAN
#   MQTT_CAFILE            path to ca.crt
#   DYNSEC_ADMIN_USER      dynsec admin username
#   DYNSEC_ADMIN_PASSWORD  dynsec admin password
#   PW_DASHBOARD           password for the dashboard-service client
#                          (generate one: PW_DASHBOARD="$(openssl rand -base64 24)")
#
# Optional: MQTT_PORT (default 8883), USER_DASHBOARD (default dashboard-service).
#
# Then put the same values in dashboard/.env (git-ignored):
#   DASHBOARD_DYNSEC_USERNAME=dashboard-service
#   DASHBOARD_DYNSEC_PASSWORD=<PW_DASHBOARD>
#
# Idempotent-ish: re-running reports "already exists" errors for existing objects; use
# `mosquitto_ctrl dynsec setClientPassword` to rotate the password.

set -uo pipefail

: "${MQTT_HOST:?}" "${MQTT_CAFILE:?}" "${DYNSEC_ADMIN_USER:?}" "${DYNSEC_ADMIN_PASSWORD:?}"
: "${PW_DASHBOARD:?}"

USER_DASHBOARD="${USER_DASHBOARD:-dashboard-service}"

ctrl() {
    mosquitto_ctrl -h "$MQTT_HOST" -p "${MQTT_PORT:-8883}" --cafile "$MQTT_CAFILE" \
        -u "$DYNSEC_ADMIN_USER" -P "$DYNSEC_ADMIN_PASSWORD" dynsec "$@"
}

# ------------------------------------------------------------------
# dashboard-service: send dynsec commands, receive the responses.
# Topics are in single quotes so the shell does not expand $CONTROL / $SYS.
# ------------------------------------------------------------------
ctrl createRole dashboard-service
ctrl addRoleACL dashboard-service publishClientSend '$CONTROL/dynamic-security/v1' allow 10
ctrl addRoleACL dashboard-service subscribeLiteral '$CONTROL/dynamic-security/v1/response' allow 10
ctrl addRoleACL dashboard-service publishClientReceive '$CONTROL/dynamic-security/v1/response' allow 10

# ------------------------------------------------------------------
# dashboard-log-reader: read the live broker log (needs `log_dest topic`).
# subscribePattern (not Literal) so a client may subscribe to sub-filters such as
# $SYS/broker/log/M/# as well as the whole tree.
# ------------------------------------------------------------------
ctrl createRole dashboard-log-reader
ctrl addRoleACL dashboard-log-reader subscribePattern '$SYS/broker/log/#' allow 10
ctrl addRoleACL dashboard-log-reader publishClientReceive '$SYS/broker/log/#' allow 10

# ------------------------------------------------------------------
# Client
# ------------------------------------------------------------------
ctrl createClient "$USER_DASHBOARD" -p "$PW_DASHBOARD"
ctrl addClientRole "$USER_DASHBOARD" dashboard-service 1
ctrl addClientRole "$USER_DASHBOARD" dashboard-log-reader 1

echo "Done. Verify with: mosquitto_ctrl ... dynsec getClient $USER_DASHBOARD / getRole dashboard-service"
echo "Then set DASHBOARD_DYNSEC_USERNAME=$USER_DASHBOARD and DASHBOARD_DYNSEC_PASSWORD in dashboard/.env"