# Start here — 2026-11-15 project snapshot

## Step 1 — Extract on the Mac Desktop

Extract the downloaded archive so the path is `~/Desktop/pi5-mqtt-project/` (not an archive nested in another similarly named folder).

## Step 2 — Capture actual approved files

```bash
cd ~/Desktop/pi5-mqtt-project
bash scripts/capture-current-state.sh
```

This requires Mac's `~/mqtt-ca/` directory and an SSH connection to `labuser@pi5mqttserver.local`. The script does not transfer secrets. It preserves/updates your documentation copy, not the running Raspberry Pi configuration.

If it fails because the Pi is unreachable, check that both devices share the network and try `ssh labuser@pi5mqttserver.local`. If a CA file is missing, examine `~/mqtt-ca` before changing anything.

## Step 3 — Review

```bash
find mac raspberry-pi docs -type f | sort
cat raspberry-pi/mosquitto/compose.yaml
cat raspberry-pi/mosquitto/config/mosquitto.conf
bash scripts/preflight-git.sh
```

Verify there is **no** CA private key, server private key, hashed password file, runtime log, plaintext token, or embedded credential in the folder.

## Step 4 — Publish (when reviewed)

Use `docs/GITHUB.md` for `git init`, a private GitHub repository, and a deliberate initial commit.

## Continue the technical project

See `docs/STATE.md` and `docs/NEXT-STEPS.md`. The next planned work is to verify client TLS / authentication / MQTT publish-subscribe, then define hardware wiring, topics, and ACLs.
