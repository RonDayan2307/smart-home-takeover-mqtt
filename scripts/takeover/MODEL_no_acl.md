# Threat model — no-ACL house takeover (TLS intact)

**Scenario:** `config_no_acl` — TLS on `8883`, password auth, but **no ACLs**
(flat `mosquitto_password_file.so`, no `acl_file`).
**Tool:** `no_acl_takeover.py`.
**Impact class:** confidentiality + integrity → full house compromise.

## Attacker model

On the LAN; TLS to `8883`; trusts the public CA; holds **one valid credential**
of **any** role; not the broker admin; no firmware or physical access.

Because TLS is intact, credentials **cannot** be sniffed — there is no capture
phase. The attacker is assumed to already hold a credential. Realistic sources:

- a **guest** password handed out for limited use ("open the door only");
- a **device** credential extracted from a stolen / second-hand ESP32's
  `secrets.h`.

## The gap

**No authorization.** On the hardened broker (`config_no_identity_binding`,
dynamic-security) each identity is ACL-boxed: a guest may only open/close the
door, a device may only touch its own topics. On `config_no_acl` the password
file is flat and there is no `acl_file`, so **every authenticated client has
full pub/sub to every topic**. The intended privilege separation is fiction.

## Attack steps

1. **Connect** over TLS with the one credential (any role).
2. **Read** `smarthome/#` (all household state) and `$SYS/#` (broker internals)
   — none of which that identity should see.
3. **Actuate** `DISARM → UNLOCK → OPEN`. Disarm first: opening a *locked* door
   trips the alarm (`firmware/esp32-clients/src/devices/door.cpp`).

## Impact

- **Confidentiality:** a low-privilege credential reads all state, telemetry and
  broker internals.
- **Integrity / control:** that same credential disarms the alarm and unlocks
  and opens the door — full physical compromise from an account that was never
  meant to do any of it.

## Preconditions

- Broker running the `config_no_acl` scenario on `tcp/8883`.
- The attacker holds any one valid credential.
- The attacker trusts the broker's CA (public `ca.crt`).

## What stops it

- **ACLs / dynamic-security** close the gap — the credential is confined to its
  role and cannot command the house. See `config_no_identity_binding` (hardened
  baseline).
- TLS alone does **not** help here: it protects the credential in transit but
  does nothing about what the credential is allowed to do. (Contrast
  `MODEL_no_tls.md` / `config_no_tls`, where *dropping* TLS is what exposes the
  credential in the first place.)

## Safety / undo

Reading is the default and harmless. Actuation (`--takeover` / `--restore`) is
gated behind `--arm`. `--restore --arm` reverses the break-in
(`CLOSE → LOCK → ARM → LED OFF`). The credential is never written to disk.

## Honest limitations

- The attacker must already possess a valid credential; this tool does not
  obtain one (TLS prevents sniffing — that is the whole difference from the
  no-TLS scenario).
- `$SYS/#` content depends on broker build/version; it is read opportunistically
  within the `--read-timeout` window.
