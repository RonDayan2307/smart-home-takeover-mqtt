# Security — read before GitHub publication

## Never commit

- Mac `~/mqtt-ca/ca.key` — encrypted Root CA private signing key (still highly sensitive).
- Pi `~/mosquitto/config/certs/server.key` — unencrypted TLS server private key.
- Pi `~/mosquitto/config/passwords` — hashed MQTT credentials; hashes can still be attacked offline.
- Environment files with credentials, SSH keys, tokens, private messages, `data/`, `log/`, raw device dumps.

The capture script uses **allowlisted filenames only**. Do not use recursive `scp -r ~/mqtt-ca` or `scp -r ~/mosquitto` to populate GitHub.

## TLS trust and privacy

- Root CA `ca.crt` is public; client verification uses it offline. The CA signing key is *not* needed during MQTT communication.
- `server.crt` is public, but `server.key` must remain secret.
- MQTT port 8883 is TLS encrypted; the broker itself can read payloads. MQTT persistence is not automatically encrypted at rest.
- Topic ACLs are enforced by the Mosquitto Dynamic Security plugin (default-deny; one role per device, plus `household-owner`, `household-viewer`, `household-guest` and a role-less `stranger`). See `scripts/dynsec-bootstrap.sh`. The dynsec admin is for provisioning only and must never be used on a device or app. `door/lock` is owner-only. `door/position` (open/close) may be published by `household-owner` and `household-guest`; opening a locked door makes the door device publish an alert that sets off an armed alarm, so the lock acts as a tripwire, not a barrier.
- Not covered by ACLs: a stolen password (auth is password-only over TLS; consider per-device client certificates), replay of captured commands (payloads are not authenticated), retained messages, and message flooding.
- `data/dynamic-security.json` holds all clients, password hashes and ACLs: never commit it, and back it up privately.
- IP-bound Docker port publishing is not the same as a full firewall; keep router forwarding disabled and verify LAN reachability policy.

## Repository status and disclosure

Make the initial repo **private**. Even public certs or configs may reveal LAN hostnames and topology. Keep separate offline backups of secrets with controlled access. GitHub is for versioned documentation and safely shareable configuration only.

`.gitignore` and `scripts/preflight-git.sh` help prevent mistakes, but are not a complete secret scanner. Review `git diff --cached` before committing. If a secret is accidentally pushed, rotate/revoke it immediately; removing a file in a later commit does not erase Git history.
