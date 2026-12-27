# Lab scenarios

One Mosquitto broker on the Pi, switched between five states that follow the
five chapters. Each chapter's "vulnerable" state is the previous chapter's
"fixed" state,:

| Scenario | Port | Chapter role | Broker config | Provisioning|
|---|---|---|---|---|
| `ch1-plaintext` | 1883 | Ch1 vulnerable (no TLS) | plaintext listener | no TLS |
| `ch2-permissive-acl` | 8883 | Ch1 fixed, Ch2 vulnerable | TLS | guest gets `#` |
| `ch3-least-privilege` | 8883 | Ch2 fixed, Ch3 vulnerable | TLS | least-privilege, Client IDs unbound |
| `ch4-clientid-bound` | 8883 | Ch3 fixed, Ch4 vulnerable | TLS, no limits | all accounts pinned to one Client ID (admin excluded) |
| `ch5-hardened` | 8883 | Ch4 fixed, Ch5 baseline | TLS + limits | same as ch4 |

## What is separate, what is shared

Per scenario: `scenarios/<name>/mosquitto.conf`,
`data/<name>/` (dynamic-security.json with clients, hashes and ACLs, plus
persistence) and `log/<name>/`.

Shared by all scenarios: `config/certs/` (server key and cert, CA cert),
mounted read-only. `server.key` exists only on the Pi and never goes in git.

Only one scenario runs at a time (one container named `mosquitto`).

## Workflow (from the Mac, one command)

```bash
scripts/lab.sh ch2     # ch1 .. ch5 (full names like ch2-permissive-acl also work)
```

This syncs the config to the Pi, restarts the broker on that scenario with
fresh data (only that scenario's `data/` and `log/` are wiped) and provisions
all users, roles and ACLs. Nothing to export or type.


| Account | Password |
|---|---|
| `led` / `door` / `alarm` (devices) | `Sismaled123!` / `Sismadoor123!` / `Sismaalarm123!` |
| `household-owner` / `household-viewer` / `guest` / `stranger` | `Sismaowner123!` / `Sismaviewer123!` / `Sismaguest123!` / `Sismastranger123!` |
| dynsec admin `admin` | `Sismaadmin123!` |

The firmware (`secrets.h`) must use the same device passwords.

ch4/ch5 bind each device to its Client ID. The script finds them in the Pi's
broker logs, so each device must have connected once on an earlier scenario
(e.g. ch3).

Devices and clients must use the scenario's port (1883 for ch1, no TLS/CA).

Manual alternative on the Pi: `./scenario.sh up <name> [--fresh]`, then
`scripts/dynsec-bootstrap.sh <name>` from the Mac.
