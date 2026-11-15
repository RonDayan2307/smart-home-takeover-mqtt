# Raspberry Pi 5 — Secure MQTT server

**Snapshot date:** 2026-11-15  
**Broker:** Eclipse Mosquitto 2.1.2 in Docker Compose  
**Status at snapshot:** broker container started and listened on TLS port 8883; client-to-broker tests still pending.

This repository documents the Mac-managed private certificate authority (CA), the Raspberry Pi MQTT broker, verified installation milestones, and next tasks. The source of truth for running configuration remains the two devices; use the included capture script to import *approved, non-secret* files into this repository.

## Topology

```text
Mac (macOS)                            Raspberry Pi 5 (Debian 13 Trixie / ARM64)
~/mqtt-ca/                             /home/labuser/mosquitto/
  ca.key [SECRET: NEVER COMMIT]          compose.yaml
  ca.crt [public]                        config/mosquitto.conf
  ca.cnf                                 config/passwords [SECRET: NEVER COMMIT]
  server.ext                             config/certs/server.key [SECRET]
  server.csr [public CSR]                config/certs/server.crt [public]
  server.crt [public]                    config/certs/ca.crt [public]
                                           data/ [runtime, never commit]
                                           log/  [runtime, never commit]
```

The Mac CA signs certificates but is not required online for MQTT operation. Client devices trust the CA's **public** certificate. The broker presents `server.crt` and proves possession of `server.key`. MQTT clients authenticate using username/password over TLS.

## Repository layout

- `mac/`: Mac CA workflow and **public** certificate materials; private key deliberately excluded.
- `raspberry-pi/`: deployment configuration and Pi-specific setup; MQTT password database, server key, data, and logs deliberately excluded.
- `docs/`: checkpoint, decisions, verification, and outstanding work.
- `scripts/capture-current-state.sh`: Mac-side collection of the approved files from the actual Mac and Pi.
- `scripts/preflight-git.sh`: sanity check before committing/publishing.

## Create a living snapshot from your devices

On the Mac, after this folder has been extracted to `~/Desktop/pi5-mqtt-project`, run:

```bash
cd ~/Desktop/pi5-mqtt-project
bash scripts/capture-current-state.sh
bash scripts/preflight-git.sh
```

The capture script uses SSH/SCP to read **only allowlisted public/configuration files** from the Pi. It never copies a private key, password database, or runtime messages. It does not change the running broker. Inspect resulting files carefully, especially `mosquitto.conf` and `compose.yaml`, before GitHub publication.

See `docs/START-HERE.md` for the exact sequence and `docs/GITHUB.md` for publishing as a private GitHub repository.

> Treat the repo as documentation and deployment configuration, **not** a complete disaster-recovery backup. Recovering the working broker additionally requires safe offline backups of private TLS keys and MQTT credentials, handled separately.
