# Threat model — no-TLS + no-ACL house takeover

**Scenario:** `config_no_tls` — plaintext listener on `1883`, password auth, but
**no ACLs** (flat `mosquitto_password_file.so`, no `acl_file`).
**Tool:** `open_broker_takeover.py`.
**Impact class:** confidentiality + integrity → full house compromise.

## Attacker model

On the LAN; **no TLS**; holds **no credentials**; not the broker admin; no
firmware or physical access. One extra assumption: the attacker is positioned to
observe broker traffic — running on the Pi, on a mirror/SPAN port, or as an
ARP-spoofed man-in-the-middle. The tool does **not** perform that positioning.

## The two gaps, composed

1. **No TLS.** Every MQTT `CONNECT` crosses the wire in cleartext, so a passive
   capture on `tcp/1883` yields a real `username:password` (see `parse_connect`).
2. **No ACL.** Authorization is off, so *any* authenticated client may
   publish/subscribe to *every* topic.

Composed, a single sniffed credential — **any** device or user account, not just
a privileged one — is enough to read all household state and issue every command.
(Contrast with ACLs enabled, where a sniffed low-privilege cred is limited to
that identity's grants.)

## Attack steps

1. **Sniff** a `CONNECT` on `tcp/1883`; extract `user:pass`.
2. **Connect** to the broker over plaintext with those creds.
3. **Read** `smarthome/#` — door/lock/alarm/LED state plus any retained values.
4. **Actuate** `DISARM → UNLOCK → OPEN`. Disarm first: opening a *locked* door
   trips the alarm (`firmware/esp32-clients/src/devices/door.cpp`).

## Impact

- **Confidentiality:** all household state and telemetry is readable.
- **Integrity / control:** alarm disarmed, door unlocked and opened, LED driven —
  a physical intrusion with the alarm silenced.

## Preconditions

- Broker running the `config_no_tls` scenario on `tcp/1883`.
- A device or user `CONNECT`s while the attacker is capturing.
- The attacker can observe that traffic.

## What stops it

- **TLS** (listener `8883`) closes gap #1 — credentials are no longer sniffable.
  See `config_no_acl` for the no-ACL posture *with* TLS.
- **ACLs / dynamic-security** close gap #2 — a sniffed low-privilege credential
  can no longer command the house. See `config_no_identity_binding` (hardened
  baseline).
- Both together is the intended posture.

## Safety / undo

Reading is the default and is harmless. Actuation (`--takeover` / `--restore`)
is gated behind `--arm`. `--restore --arm` reverses the break-in
(`CLOSE → LOCK → ARM → LED OFF`). Credentials are never written to disk.

## Honest limitations

- No ARP spoofing / interface setup is performed; you must already be able to
  see the victim's packets.
- Live sniff needs root (raw sockets).
- `parse_connect` handles MQTT 3.1 / 3.1.1 `CONNECT` (PubSubClient, paho); an
  MQTT 5 `CONNECT` (with a properties field) is not parsed.
- A `CONNECT` split across multiple TCP segments is not reassembled (lab device
  `CONNECT`s fit in one packet).
