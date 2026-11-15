#!/usr/bin/env bash
# Run on Mac, from anywhere. Copies an ALLOWLIST of nonsecret files to this repo.
# Does not edit running Pi configuration, and never captures keys/password hashes.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mac_source="$HOME/mqtt-ca"
remote="labuser@pi5mqttserver.local"

mkdir -p "$repo/mac/ca" \
  "$repo/raspberry-pi/mosquitto/config/certs" \
  "$repo/raspberry-pi/history"

printf 'Checking public Mac CA files in %s\n' "$mac_source"
for name in ca.cnf ca.crt server.ext server.csr server.crt; do
  if [[ ! -f "$mac_source/$name" ]]; then
    printf 'Missing required Mac file: %s\n' "$mac_source/$name" >&2
    exit 1
  fi
done

for name in ca.cnf ca.crt server.ext server.csr server.crt; do
  cp "$mac_source/$name" "$repo/mac/ca/$name"
done
chmod 644 "$repo/mac/ca/"* 2>/dev/null || true

printf 'Connecting to Pi %s to copy approved config/public certificates...\n' "$remote"
# SCP only these explicit files. NEVER scp a directory recursively.
scp "$remote:mosquitto/compose.yaml" \
  "$repo/raspberry-pi/mosquitto/compose.yaml"
scp "$remote:mosquitto/config/mosquitto.conf" \
  "$repo/raspberry-pi/mosquitto/config/mosquitto.conf"
for name in ca.crt server.crt server.csr; do
  scp "$remote:mosquitto/config/certs/$name" \
    "$repo/raspberry-pi/mosquitto/config/certs/$name"
done

# Optional historical config; never used as the deployed source.
if ssh "$remote" 'test -r "$HOME/mosquitto/config/mosquitto.conf.pre-tls"'; then
  scp "$remote:mosquitto/config/mosquitto.conf.pre-tls" \
    "$repo/raspberry-pi/history/mosquitto.conf.pre-tls"
else
  printf 'Optional pre-TLS history not available; skipped.\n'
fi

printf '\nChecking certificate chain from captured copies...\n'
openssl verify -CAfile "$repo/mac/ca/ca.crt" -purpose sslserver \
  -verify_hostname pi5mqttserver.local \
  "$repo/raspberry-pi/mosquitto/config/certs/server.crt"
openssl verify -CAfile "$repo/mac/ca/ca.crt" -purpose sslserver \
  -verify_ip 192.168.0.16 \
  "$repo/raspberry-pi/mosquitto/config/certs/server.crt"

printf '\nSnapshot capture complete. No keys, MQTT password hashes, or runtime data were copied.\n'
printf 'Next: bash "%s/scripts/preflight-git.sh"\n' "$repo"
