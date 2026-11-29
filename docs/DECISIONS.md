# Architecture & security decisions

1. **Local broker:** Raspberry Pi 5 runs the Mosquitto MQTT broker in Docker Compose.
2. **Certificate authority:** The Mac holds the encrypted CA signing key. It need not be online for normal MQTT traffic. Its public certificate is distributed to clients out of band.
3. **Server key stays on Pi:** The signing request left the Pi; the server private key did not.
4. **TLS over 8883:** No plaintext MQTT listener was configured in Mosquitto. Clients must validate the signed certificate and its hostname/IP SAN. Never turn off certificate verification to work around trust errors.
5. **Authentication:** MQTT username/password over TLS; client certificates (mTLS) not currently required.
6. **ACLs via Dynamic Security:** Authentication and topic authorization use the Mosquitto Dynamic Security plugin instead of the password file. Default-deny; least-privilege role per device (`led-device`, `buzzer-device`, `door-device`, `alarm-device`), `household-owner` (all commands + visibility), `household-viewer` (read-only), `household-guest` (open/close the door and read its state; no lock/unlock, alarm, LED or buzzer), and a role-less `stranger`. The dynsec admin is separate from every runtime client and used only for provisioning. Topic convention: `smarthome/<device>/actions` inbound commands, `/info` outbound state, `smarthome/door/alert` for door alerts (only `door-device` may publish it; the alarm trusts it).
7. **Network restriction:** Docker publishes on Pi's LAN address. This alone is not a strong network firewall; verify router forwarding, network segmentation, and host/firewall rules before production use.
8. **Restart:** Docker Compose uses `restart: unless-stopped`. That restarts process exits and restores service after reboot unless intentionally stopped. It **does not detect a hung but still-running process** without additional monitoring.
9. **GitHub:** Start private, exclude all secrets and runtime state, version safe configuration and operational decisions.
