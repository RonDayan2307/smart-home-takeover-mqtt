# Raspberry Pi 5 — Mosquitto broker

**Host:** `pi5mqttserver.local`  
**Pi LAN IP at snapshot:** `192.168.0.16` (interface `wlan0`)  
**OS:** Debian 13 Trixie / ARM64  
**Docker Engine:** 29.9.3 (in transcript)  
**Compose:** v5.7.1 (in transcript)  
**Broker image:** `eclipse-mosquitto:2.1.2-alpine`  
**Host-published port:** `192.168.0.16:8883`  
**Restart:** `unless-stopped`

**Actual running source on Pi:** `/home/labuser/mosquitto/`. The repository's `mosquitto/` directory is an *approved public/configuration snapshot*. It is not a complete runnable copy because private keys/passwords and runtime directories are omitted.

To capture the actual nonsecret configuration, run the capture script from the Mac. Until it is run, any files ending `.example` are **illustrative samples**, not proof of actual Pi state.

The Pi additionally holds these deliberately excluded files:

- `config/certs/server.key` — server private key, owned by UID 1883, permission 600.
- `config/passwords` — MQTT user password hashes, owned by UID 1883, permission 640.
- `data/`, `log/` — runtime broker data and logs.

These private materials need separate secure backup/recovery procedures; **never** add them to the Git history.
