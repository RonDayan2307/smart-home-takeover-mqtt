# Verification checklist (commands)

## On Raspberry Pi

```bash
cd ~/mosquitto
hostname -I
docker compose ps
docker compose logs --tail=50
docker inspect mosquitto --format '{{.HostConfig.RestartPolicy.Name}}'
sudo systemctl is-enabled docker
```

Expected from November 15 transcript: published `192.168.0.16:8883->8883/tcp`, `unless-stopped`, broker listening on 8883. Do not expose plaintext port 1883 on host.

## Validate certs on Mac (public files only)

```bash
cd ~/mqtt-ca
openssl verify -CAfile ca.crt -purpose sslserver -verify_hostname pi5mqttserver.local server.crt
openssl verify -CAfile ca.crt -purpose sslserver -verify_ip 192.168.0.16 server.crt
openssl x509 -in server.crt -noout -dates -subject -issuer -ext subjectAltName
```

## HTTPS-style certificate probe, **not** an MQTT application test

On a machine with `openssl` and the CA certificate:

```bash
openssl s_client -connect 192.168.0.16:8883 -servername pi5mqttserver.local -CAfile ~/mqtt-ca/ca.crt -verify_return_error </dev/null
```

Look for `Verify return code: 0 (ok)`. Server `openssl s_client` output can be noisy; this checks TLS trust but not MQTT username/password authorization or actual messaging.

## Actual MQTT tests pending

Use Mosquitto client utilities or another MQTT client configured for TLS and `ca.crt`; test publish/subscriber and invalid-credential cases. Detailed commands should be added when chosen client utilities are installed and verified.
