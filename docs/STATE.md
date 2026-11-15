# Durable state — checkpoint 2026-11-15

## Proven by shared terminal transcripts

- Pi: Raspberry Pi 5, Debian 13 Trixie, ARM64/aarch64; hostname `pi5MQTTserver`; local `wlan0` reported `192.168.0.16/24`.
- SSH from Mac to `labuser@pi5mqttserver.local` worked.
- Docker's **Debian Trixie ARM64** official APT repository was configured after an unsuccessful attempt using the Ubuntu URL.
- Docker Engine `29.9.3` and Docker Compose `v5.7.1` were installed; `docker.service` enabled and running.
- `~/mosquitto/config`, `~/mosquitto/data`, `~/mosquitto/log` were created on the Pi.
- Password-file authentication configured; account `mqttuser` created. Password is **not** present in the repository.
- CA created on Mac at `~/mqtt-ca`: encrypted 3072-bit RSA private key (`ca.key`), public certificate (`ca.crt`), CA config (`ca.cnf`). **Do not commit ca.key.**
- Server 3072-bit RSA key and CSR created **on Pi**. Certificate signed using Mac CA. Server certificate subject `CN=pi5mqttserver.local`, SANs `DNS:pi5mqttserver.local`, `IP:192.168.0.16`.
- `openssl verify` passed for both hostname and IP; signed certificate public key matched server private key.
- From Mac transcript: CA certificate validity **2026-11-15 through 2036-11-12 (GMT)**, server certificate **2026-11-15 through 2027-11-15 (GMT)**. Renew before expiry.
- Mosquitto configured for TLS only with `listener 8883`, `tls_version tlsv1.2`, `require_certificate false` (username/password over TLS), `listener_allow_anonymous false` and password-file plugin.
- Docker Compose brought up `eclipse-mosquitto:2.1.2-alpine`; startup logs reported `mosquitto version 2.1.2 running`, password plugin loaded, and opening IPv4/IPv6 listener sockets on port `8883` **inside the container**.
- Docker published host `192.168.0.16:8883 -> container 8883/tcp`; Docker restart policy inspected as `unless-stopped`.

## Not yet established / do not claim complete

- No end-to-end MQTT subscriber/publisher test over TLS has been shown.
- No negative test of anonymous/wrong-password rejection has been shown.
- No traffic capture or firewall verification of true LAN-only network reachability.
- No MQTT ACLs: intentionally deferred until device roles and wiring are known.
- No full reboot/recovery test of broker, or health check/hang recovery test.
- No confirmation that IP is reserved in router DHCP, or that router has no port forwarding.
- No confirmed off-device backup/restore test of broker server private key, password database or MQTT persistence data.

## Notes

Docker's `compose ps` output showed `1883/tcp` in the container IMAGE metadata, **not** a host-published `1883` port. The host-published mapping was `192.168.0.16:8883->8883/tcp`.

Older Pi terminal warnings included locale mismatch and Docker cgroup memory/swap limit support; neither prevented the broker from starting. These are not necessarily current blockers.

This document is a dated snapshot from transcripts, not a continuous live monitor. Refresh via `scripts/capture-current-state.sh` and inspect current `docker compose ps` on Pi.
