#!/usr/bin/env bash
# Out-of-band resource monitor for the Pi's mosquitto container, meant to run
# alongside the availability flood tools.
#
# WHY THIS SCRIPT IS NEEDED?
#   The mosquitto log records events (connects, disconnects, "out of memory"),
#   not the RAM/CPU trend that *is* the exhaustion.
#
# HOW THIS STAYS INDEPENDENT:
#   It samples `docker stats` (and /proc/loadavg) on the Pi over a SINGLE SSH
#   session. That path is SSH + the Docker engine, not the MQTT message plane,
#
# Usage:
#   ./broker_monitor.sh
#   SSH_TARGET=labuser@192.168.0.16 ./broker_monitor.sh
#   INTERVAL=0.5 OUT=run1.csv ./broker_monitor.sh
#
# Stop with Ctrl+C; the remote loop dies with the SSH session.

set -euo pipefail

SSH_TARGET="${SSH_TARGET:-labuser@pi5mqttserver.local}"    # user@host for ssh
CONTAINER="${CONTAINER:-mosquitto}"                        # docker container_name
INTERVAL="${INTERVAL:-1}"                                  # seconds between samples
OUT="${OUT:-broker_monitor_$(date +%Y%m%d_%H%M%S).csv}"

echo "[monitor] target=$SSH_TARGET container=$CONTAINER interval=${INTERVAL}s" >&2
echo "[monitor] writing CSV to: $OUT" >&2

echo "epoch,iso,cpu_pct,mem_usage,mem_pct,net_io,block_io,pids,load1,status" > "$OUT"
trap 'echo >&2' EXIT

# Every row is appended in full to $OUT (the complete history), but the
# terminal only ever shows the latest sample, overwritten in place, labeled
# per field, so a long run doesn't scroll your screen full of CSV lines.
ssh -o ServerAliveInterval=15 -o ServerAliveCountMax=3 "$SSH_TARGET" \
    "CONTAINER='$CONTAINER' INTERVAL='$INTERVAL' bash -s" \
    <<'REMOTE' |
set -u
fmt='{{.CPUPerc}};{{.MemUsage}};{{.MemPerc}};{{.NetIO}};{{.BlockIO}};{{.PIDs}}'
last_err=""
while true; do
  err_file="$(mktemp)"
  line="$(sudo -n docker stats --no-stream --format "$fmt" "$CONTAINER" 2>"$err_file" || true)"
  err="$(tr '\n' ' ' < "$err_file" | sed 's/[[:space:]]*$//')"
  rm -f "$err_file"
  load="$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo NA)"
  epoch="$(date +%s)"
  iso="$(date -Iseconds 2>/dev/null || date +%Y-%m-%dT%H:%M:%S)"
  IFS=';' read -r cpu memu memp net blk pids <<< "$line"

  if [ -n "$line" ]; then
    status=ok
  else
    status="${err:-unknown_error}"
    if [ "$err" != "$last_err" ]; then
      echo "[monitor-remote] $iso stats failed: ${err:-<empty output, no stderr>}" >&2
      last_err="$err"
    fi
  fi
  echo "$epoch,$iso,${cpu:-NA},${memu:-NA},${memp:-NA},${net:-NA},${blk:-NA},${pids:-NA},$load,$status"
  sleep "$INTERVAL"
done
REMOTE

while IFS=, read -r epoch iso cpu memu memp net blk pids load status; do
  # Full history, unabridged, goes to the file.
  echo "$epoch,$iso,$cpu,$memu,$memp,$net,$blk,$pids,$load,$status" >> "$OUT"
  printf '\r\033[K[monitor] %-16s status=%-22s cpu=%-8s mem=%s (%s)  net=%-20s pids=%-3s load1=%s' \
    "${iso#*T}" "$status" "$cpu" "$memu" "$memp" "$net" "$pids" "$load" >&2
done
