# Lab scenarios

One Mosquitto broker on the Pi, switched between five states that follow the
five chapters. Each chapter's "vulnerable" state is the previous chapter's
"fixed" state,:

| Scenario | Port | Chapter role | Broker config | Provisioning|
|---|---|---|---|---|
| `ch1-plaintext` | 1883 | Ch1 vulnerable (no TLS) | plaintext listener, password file, no ACLs | password file |
| `ch2-permissive-acl` | 8883 | Ch1 fixed, Ch2 vulnerable | TLS, password file, no ACLs | password file |
| `ch3-least-privilege` | 8883 | Ch2 fixed, Ch3 vulnerable | TLS, dynsec | least-privilege, Client IDs unbound |
| `ch4-clientid-bound` | 8883 | Ch3 fixed, Ch4 vulnerable | TLS, dynsec, no limits | all accounts pinned to one Client ID (admin excluded) |
| `ch5-hardened` | 8883 | Ch4 fixed, Ch5 baseline | TLS, dynsec + limits | same as ch4 |

`ch1`/`ch2` load no ACL plugin at all: a classic `password_file`, no
`acl_file` so any authenticated client has full pub/sub. Authorization (the
dynamic-security plugin, roles, ACLs) is introduced starting at `ch3`.

## What is separate, what is shared

Per scenario: `scenarios/<name>/mosquitto.conf`, `data/<name>/` (for ch1/ch2,
a `passwordfile`; for ch3+, `dynamic-security.json` with clients, hashes and
ACLs, plus persistence) and `log/<name>/`.

Shared by all scenarios: `config/certs/` (server key and cert, CA cert),
mounted read-only. `server.key` exists only on the Pi and never goes in git.

Only one scenario runs at a time (one container named `mosquitto`).

## Workflow (from the Mac, one command)

```bash
scripts/lab.sh ch2     # ch1 .. ch5 (full names like ch2-permissive-acl also work)
```

This syncs the config to the Pi, restarts the broker on that scenario with
fresh data (only that scenario's `data/` and `log/` are wiped), and
provisions accounts: a password file for ch1/ch2, or dynsec users/roles/ACLs
for ch3+. Nothing to export or type.


| Account | Password |
|---|---|
| `led` / `door` / `alarm` (devices) | `Sismaled123!` / `Sismadoor123!` / `Sismaalarm123!` |
| `household-owner` / `household-viewer` / `guest` / `stranger` | `Sismaowner123!` / `Sismaviewer123!` / `Sismaguest123!` / `Sismastranger123!` |
| dynsec admin `admin` (ch3+ only) | `Sismaadmin123!` |

The firmware (`secrets.h`) must use the same device passwords.

ch4/ch5 bind each device to its Client ID. The script finds them in the Pi's
broker logs, so each device must have connected once on an earlier scenario
(e.g. ch3).

Devices and clients must use the scenario's port (1883 for ch1, no TLS/CA).

Manual alternative on the Pi: `./scenario.sh up <name> [--fresh]` (also
creates the password file for ch1/ch2, or the dynsec admin for ch3+), then
for ch3+ only, `scripts/dynsec-bootstrap.sh <name>` from the Mac.
