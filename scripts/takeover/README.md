# no-TLS + no-ACL house takeover — LAB USE ONLY

`open_broker_takeover.py` demonstrates, against the `config_no_tls` scenario
(plaintext `1883`, password auth, **no ACLs**), that a same-LAN attacker can
(1) **sniff** a credential off the cleartext wire and (2) **take over** the
house: read all state, disarm the alarm, unlock and open the door.

Threat model, impact and defenses: see [`MODEL.md`](MODEL.md).

## Prerequisites

- Broker running the **`config_no_tls`** scenario on `tcp/1883`. It uses a flat
  password file, so create one first (on the Pi, gitignored):
  ```bash
  mosquitto_passwd -c configs/config_no_tls/passwords <user>
  docker compose up -d mosquitto_no_tls
  ```
- A device/dashboard/client that `CONNECT`s while you capture (that is what gets
  sniffed). With no ACLs, **any** captured credential works.
- To see a victim's traffic you must be positioned for it (on the Pi, a
  mirror/SPAN port, or an ARP-spoofed MITM). This tool does **not** do that.

## Install (isolated venv)

```bash
cd scripts/takeover
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

Live sniffing needs **root**, and root must use the venv's interpreter (plain
`sudo python3` would miss `scapy`/`paho`):

```bash
# read-only: sniff a credential, connect, dump smarthome/# state (safe)
sudo .venv/bin/python open_broker_takeover.py --iface en0

# full break-in (actuates; gated): DISARM -> UNLOCK -> OPEN
sudo .venv/bin/python open_broker_takeover.py --iface en0 --takeover --arm

# undo: CLOSE -> LOCK -> ARM -> LED OFF (no root needed with --user)
.venv/bin/python open_broker_takeover.py --user <user> --restore --arm
```

`--user` skips sniffing and reads the password from `$MQTT_TAKEOVER_PASSWORD`
(or prompts), so it needs no root.

### Offline alternative (no root, no live capture)

```bash
sudo tcpdump -i en0 'tcp port 1883' -w mqtt.pcap     # capture separately
.venv/bin/python open_broker_takeover.py --pcap mqtt.pcap --takeover --arm
```

## Safety

Reading is the default and harmless. Actuation (`--takeover` / `--restore`) is
gated behind `--arm`; `--restore --arm` reverses the break-in. Credentials are
never written to disk.

## Tests

```bash
python3 -m unittest test_parse_connect -v   # MQTT CONNECT parser (stdlib only)
```

Other knobs: `--count N`, `--sniff-timeout SECS`, `--read-timeout SECS`.
Run `--help` for the full list.
