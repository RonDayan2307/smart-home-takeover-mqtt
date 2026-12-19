#!/usr/bin/env bash
# broker_monitor.sh — LAB USE ONLY.
#
# Out-of-band resource monitor for the Pi's mosquitto container, meant to run
# alongside the availability flood tools.
#
# WHY NOT JUST READ THE BROKER LOGS / $SYS TOPICS:
#   The mosquitto log records events (connects, disconnects, "out of memory"),
#   not the RAM/CPU trend that *is* the exhaustion. And if you watch via MQTT
#   ($SYS or `log_dest topic`), your telemetry rides the very broker you are
#   attacking — it thins out exactly when things are worst, biasing the result.
#
# HOW THIS STAYS INDEPENDENT:
#   It samples `docker stats` (and /proc/loadavg) on the Pi over a SINGLE SSH
#   session. That path is SSH + the Docker engine, not the MQTT message plane,
#   so a broker DoS cannot throttle the measurements. One SSH connection is
#   opened once and streams CSV back; no per-sample reconnect overhead.
#
# Usage:
#   ./broker_monitor.sh                         # defaults below
#   SSH_TARGET=labuser@192.168.0.16 ./broker_monitor.sh
#   INTERVAL=0.5 OUT=run1.csv ./broker_monitor.sh
#   DOCKER='sudo docker' ./broker_monitor.sh    # if labuser needs sudo for docker
#
# Stop with Ctrl+C; the remote loop dies with the SSH session.

set -euo pipefail

SSH_TARGET="${SSH_TARGET:-labuser@pi5mqttserver.local}"   # user@host for ssh
CONTAINER="${CONTAINER:-mosquitto}"                        # docker container_name
INTERVAL="${INTERVAL:-1}"                                  # seconds between samples
DOCKER="${DOCKER:-docker}"                                 # or 'sudo docker'
OUT="${OUT:-broker_monitor_$(date +%Y%m%d_%H%M%S).csv}"

echo "[monitor] target=$SSH_TARGET container=$CONTAINER interval=${INTERVAL}s" >&2
echo "[monitor] writing CSV to: $OUT" >&2

# Header (truncates/creates the file). Fields with internal spaces/slashes
# (mem_usage, net_io, block_io) are single, comma-free columns straight from
# docker's format, so the CSV stays well-formed.
echo "epoch,iso,cpu_pct,mem_usage,mem_pct,net_io,block_io,pids,load1" | tee "$OUT"

# The remote loop runs on the Pi; env vars are passed through to `bash -s`, and
# the quoted heredoc (<<'REMOTE') keeps all $expansion on the remote side.
ssh -o ServerAliveInterval=15 -o ServerAliveCountMax=3 "$SSH_TARGET" \
    "CONTAINER='$CONTAINER' INTERVAL='$INTERVAL' DOCKER='$DOCKER' bash -s" \
    <<'REMOTE' | tee -a "$OUT"
set -u
fmt='{{.CPUPerc}};{{.MemUsage}};{{.MemPerc}};{{.NetIO}};{{.BlockIO}};{{.PIDs}}'
while true; do
  line="$($DOCKER stats --no-stream --format "$fmt" "$CONTAINER" 2>/dev/null || true)"
  load="$(cut -d' ' -f1 /proc/loadavg 2>/dev/null || echo NA)"
  epoch="$(date +%s)"
  iso="$(date -Iseconds 2>/dev/null || date +%Y-%m-%dT%H:%M:%S)"
  IFS=';' read -r cpu memu memp net blk pids <<< "$line"
  # Empty fields => container down / docker unreachable: still emit a row so the
  # gap is visible in the data rather than silently missing.
  echo "$epoch,$iso,${cpu:-NA},${memu:-NA},${memp:-NA},${net:-NA},${blk:-NA},${pids:-NA},$load"
  sleep "$INTERVAL"
done
REMOTE
