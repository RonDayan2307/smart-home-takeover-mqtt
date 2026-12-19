#!/usr/bin/env python3
"""occupancy_profiler.py — LAB USE ONLY. attack2 (confidentiality), INTELLIGENCE layer.

passive_snoop.py / lock_state_oracle.py capture the leak; this turns the leak
into intelligence. It consumes the smarthome/door/info event stream (live, as an
authenticated guest, or offline by replaying a SNOOP_LOG CSV) and derives a
behavioural profile of the household:

  - current posture: SECURED/AWAY (sustained CLOSED_LOCKED), ACTIVE/HOME
    (recent open/unlock), or VULNERABLE (UNLOCKED / OPEN);
  - an occupancy timeline: arrivals (UNLOCK), departures (LOCK), opens/closes;
  - an activity-by-hour histogram -> the reliably-empty window (when the home is
    consistently secured with no activity: the burglary window);
  - device (re)connects, which leak as a 'connected' door/info event -> a
    power/network-outage and uptime side channel.

The point for the writeup: the door/info leak is not one field, it is *when the
home is empty*. Topic-level ACLs expose the whole behavioural dossier.

Attacker model: authenticated guest, on-LAN, no TLS break, not admin — see
scripts/confidentiality/MODEL.md. Password: $MQTT_GUEST_PASSWORD or prompted; never stored.

Usage:
  live:   [MQTT_GUEST_PASSWORD=...] python3 occupancy_profiler.py
  replay: python3 occupancy_profiler.py path/to/snoop.csv        (no broker/creds)
          (CSV produced by passive_snoop.py via SNOOP_LOG=path.csv)
Env: AWAY_SECONDS (default 300) = quiet CLOSED_LOCKED span before flagging AWAY.
"""

import csv
import getpass
import json
import os
import ssl
import sys
import threading
import time
from datetime import datetime

import paho.mqtt.client as mqtt

# ── CONFIG ──────────────────────────────────────────────────────────────
BROKER_IP    = "192.168.0.16"
HOSTNAME     = "pi5mqttserver.local"   # cert SAN covers this name and the IP
PORT         = 8883
USER         = "guest"
CA_FILE      = os.path.expanduser("~/mqtt-ca/ca.crt")

SUB_TOPIC    = "smarthome/door/info"   # guest: subscribe allowed
QOS          = 1
AWAY_SECONDS = int(os.environ.get("AWAY_SECONDS", "300"))  # quiet CLOSED_LOCKED -> AWAY


def get_password():
    return os.environ.get("MQTT_GUEST_PASSWORD") or \
        getpass.getpass(f"MQTT password for '{USER}': ")


def make_client(cid, password):
    """paho MQTT 3.1.1 client with TLS + auth."""
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                    client_id=cid, clean_session=True,
                    reconnect_on_failure=False)
    c.username_pw_set(USER, password)
    c.tls_set(ca_certs=CA_FILE, cert_reqs=ssl.CERT_REQUIRED)
    return c


# ── PREFLIGHT (verify-once, MQTT 3.1.1: CONNACK + SUBACK) ─────────────────
def preflight(password, sub_topic):
    state = {"conn": None, "sub": None}
    ev = {"conn": threading.Event(), "sub": threading.Event()}

    def on_connect(client, userdata, flags, reason_code, properties):
        state["conn"] = reason_code
        ev["conn"].set()

    def on_subscribe(client, userdata, mid, reason_codes, properties):
        state["sub"] = reason_codes[0]
        ev["sub"].set()

    c = make_client("preflight", password)
    c.on_connect = on_connect
    c.on_subscribe = on_subscribe
    try:
        c.connect(HOSTNAME, PORT)
    except Exception as e:
        print(f"[preflight] FAILED to connect: {type(e).__name__}: {e}",
              file=sys.stderr, flush=True)
        return False
    c.loop_start()
    try:
        if not ev["conn"].wait(10):
            print("[preflight] no CONNACK within 10s", file=sys.stderr, flush=True)
            return False
        if state["conn"].is_failure:
            print(f"[preflight] authentication REFUSED: {state['conn']}",
                  file=sys.stderr, flush=True)
            return False
        print(f"[preflight] authenticated OK ({state['conn']}).",
              file=sys.stderr, flush=True)
        c.subscribe(sub_topic, qos=QOS)
        if not ev["sub"].wait(10):
            print(f"[preflight] no SUBACK for {sub_topic}", file=sys.stderr, flush=True)
            return False
        if state["sub"].is_failure:
            print(f"[preflight] NOT authorized to subscribe {sub_topic}: "
                  f"{state['sub']}", file=sys.stderr, flush=True)
            return False
        print(f"[preflight] subscribe {sub_topic} authorized ({state['sub']}).",
              file=sys.stderr, flush=True)
        return True
    finally:
        c.loop_stop()
        try:
            c.disconnect()
        except Exception:
            pass


# ── ANALYZER ──────────────────────────────────────────────────────────────
def _fmt_dur(seconds):
    s = int(seconds)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


class Analyzer:
    """Derives posture + occupancy intelligence from the door/info stream.
    Drives everything off each event's timestamp, so it works identically for
    live capture and for CSV replay."""

    def __init__(self):
        self.lock_conf = threading.Lock()   # guards the fields below
        self.events = 0
        self.first_ts = None
        self.last_ts = None
        self.door = None
        self.lockstate = None
        self.state = None
        self.led_ready = None
        self.n_lock = self.n_unlock = self.n_open = self.n_close = 0
        self.n_connected = self.n_other = 0
        self.hour_activity = [0] * 24     # state_commanded count per hour-of-day
        self.timeline = []                # (datetime, kind, detail)
        self.reconnects = []              # (datetime, state)
        self.secured_since = None
        self.longest_secured = 0.0
        self.longest_secured_start = None

    def observe(self, ts, event, door, lock, state, led_ready):
        with self.lock_conf:
            self.events += 1
            if self.first_ts is None:
                self.first_ts = ts
            self.last_ts = ts
            if led_ready is not None:
                self.led_ready = led_ready

            prev_door, prev_lock = self.door, self.lockstate

            # Lock transition = arrival/departure signal.
            if lock in ("LOCKED", "UNLOCKED"):
                if prev_lock is not None and lock != prev_lock:
                    if lock == "UNLOCKED":
                        self.n_unlock += 1
                        self.timeline.append((ts, "UNLOCK",
                                              "someone present / arrival"))
                    else:
                        self.n_lock += 1
                        self.timeline.append((ts, "LOCK",
                                              "secured (departure or night)"))
                self.lockstate = lock

            # Door transition = physical presence.
            if door in ("OPEN", "CLOSED"):
                if prev_door is not None and door != prev_door:
                    if door == "OPEN":
                        self.n_open += 1
                        self.timeline.append((ts, "OPEN", "physical presence"))
                    else:
                        self.n_close += 1
                        self.timeline.append((ts, "CLOSE", ""))
                self.door = door

            if state and state != "?":
                self.state = state

            if event == "connected":
                self.n_connected += 1
                self.reconnects.append((ts, state))
                self.timeline.append((ts, "RECONNECT",
                                      "device power/network event"))
            elif event == "state_commanded":
                # The only event the firmware emits for a real change.
                self.hour_activity[ts.hour] += 1
            elif event not in ("state_unchanged",):
                self.n_other += 1

            # Track contiguous secured (CLOSED_LOCKED) intervals.
            is_secured = (self.door == "CLOSED" and self.lockstate == "LOCKED")
            if is_secured:
                if self.secured_since is None:
                    self.secured_since = ts
                span = (ts - self.secured_since).total_seconds()
                if span > self.longest_secured:
                    self.longest_secured = span
                    self.longest_secured_start = self.secured_since
            else:
                self.secured_since = None

    def posture(self, now=None):
        with self.lock_conf:
            if self.door is None and self.lockstate is None:
                return "UNKNOWN (no event yet)"
            if self.door == "OPEN":
                return "VULNERABLE (door OPEN)"
            if self.lockstate == "UNLOCKED":
                return "VULNERABLE (UNLOCKED — likely occupied)"
            if self.lockstate == "LOCKED" and self.door == "CLOSED":
                ref = now or self.last_ts
                quiet = (ref - self.secured_since).total_seconds() \
                    if self.secured_since else 0
                if quiet >= AWAY_SECONDS:
                    return f"AWAY/SECURED (quiet {_fmt_dur(quiet)})"
                return "SECURED"
            return "UNKNOWN"

    def report(self):
        with self.lock_conf:
            lines = []
            A = lines.append
            A("=" * 60)
            A(" OCCUPANCY / BEHAVIOURAL DOSSIER (from door/info leak)")
            A("=" * 60)
            if self.first_ts:
                span = (self.last_ts - self.first_ts).total_seconds()
                A(f" capture span : {self.first_ts:%Y-%m-%d %H:%M:%S} -> "
                  f"{self.last_ts:%H:%M:%S}  ({_fmt_dur(span)}), {self.events} events")
            A(f" last state   : {self.state}  (door={self.door} lock={self.lockstate} "
              f"led_ready={self.led_ready})")
        # posture reads its own lock
        A(f" posture      : {self.posture()}")
        with self.lock_conf:
            A(f" activity     : {self.n_unlock} unlock / {self.n_lock} lock, "
              f"{self.n_open} open / {self.n_close} close, "
              f"{self.n_connected} reconnect")
            if self.longest_secured > 0 and self.longest_secured_start:
                end = self.longest_secured_start.timestamp() + self.longest_secured
                A(f" empty window : longest secured (quiet CLOSED_LOCKED) = "
                  f"{_fmt_dur(self.longest_secured)}, from "
                  f"{self.longest_secured_start:%H:%M:%S} to "
                  f"{datetime.fromtimestamp(end):%H:%M:%S}")
            total = sum(self.hour_activity)
            if total:
                spark = _spark(self.hour_activity)
                A(f" by-hour      : {spark}")
                A(f"                {'0   4   8   12  16  20  '}")
                busy = max(range(24), key=lambda h: self.hour_activity[h])
                quiet_hours = [h for h in range(24) if self.hour_activity[h] == 0]
                A(f" busiest hour : {busy:02d}:00 ({self.hour_activity[busy]} changes)")
                if quiet_hours:
                    A(f" quiet hours  : {_ranges(quiet_hours)}  <- inferred empty/"
                      f"asleep window (illustrative; needs multi-day capture)")
            if self.timeline:
                A(" occupancy timeline (most recent 12):")
                for ts, kind, detail in self.timeline[-12:]:
                    d = f"  {detail}" if detail else ""
                    A(f"   {ts:%m-%d %H:%M:%S}  {kind:<9}{d}")
            A("=" * 60)
        return "\n".join(lines)


def _spark(counts):
    bars = "▁▂▃▄▅▆▇█"
    mx = max(counts) or 1
    out = []
    for v in counts:
        if not v:
            out.append("·")
        else:
            out.append(bars[min(len(bars) - 1, int((v / mx) * (len(bars) - 1)))])
    return "".join(out)


def _ranges(hours):
    """Compact a sorted list of ints into '2-6,9,22-23'."""
    if not hours:
        return ""
    hours = sorted(hours)
    parts, start, prev = [], hours[0], hours[0]
    for h in hours[1:]:
        if h == prev + 1:
            prev = h
            continue
        parts.append(f"{start:02d}" if start == prev else f"{start:02d}-{prev:02d}")
        start = prev = h
    parts.append(f"{start:02d}" if start == prev else f"{start:02d}-{prev:02d}")
    return ",".join(parts)


# ── MESSAGE / RECORD HANDLING ──────────────────────────────────────────────
ANALYZER = Analyzer()


def _ingest(ts, d):
    event = str(d.get("event", "?"))
    door = str(d.get("door", "?"))
    lock = str(d.get("lock", "?"))
    state = str(d.get("state", "?"))
    lr = d.get("led_ready")
    led_ready = None if lr is None else (lr if isinstance(lr, bool) else str(lr))
    ANALYZER.observe(ts, event, door if door != "?" else None,
                     lock if lock != "?" else None,
                     state if state != "?" else None, led_ready)
    return event, door, lock, state


def on_message(client, userdata, msg):
    ts = datetime.now()
    try:
        d = json.loads(msg.payload.decode("utf-8", "replace"))
    except Exception:
        return
    if not isinstance(d, dict):
        return
    before = ANALYZER.posture()
    event, door, lock, state = _ingest(ts, d)
    after = ANALYZER.posture()
    flag = f"   POSTURE: {before} -> {after}" if before != after else ""
    print(f"{ts:%H:%M:%S}  event={event:<16} door={door:<7} [LEAK] "
          f"lock={lock:<9} state={state}{flag}", file=sys.stderr, flush=True)


# ── REPLAY (offline, no broker/credentials) ────────────────────────────────
def replay(path):
    print(f"[replay] reading {path} (offline; no broker/credentials used)",
          file=sys.stderr, flush=True)
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            iso = row.get("iso") or row.get("time") or row.get("ts")
            try:
                ts = datetime.fromisoformat(iso)
            except Exception:
                continue
            _ingest(ts, {k: row.get(k) for k in
                         ("event", "door", "lock", "state", "led_ready")})
    print(ANALYZER.report(), file=sys.stderr, flush=True)


# ── MAIN ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) > 1:
        replay(sys.argv[1])
        sys.exit(0)

    password = get_password()
    print("=" * 56, file=sys.stderr, flush=True)
    print(" attack2/confidentiality — OCCUPANCY PROFILER (live)", file=sys.stderr, flush=True)
    print(f" Target : {BROKER_IP} (as {HOSTNAME}), topic {SUB_TOPIC}", file=sys.stderr, flush=True)
    print(" Deriving: posture, arrivals/departures, empty-window, reconnects", file=sys.stderr, flush=True)
    print("=" * 56, file=sys.stderr, flush=True)

    if not preflight(password, SUB_TOPIC):
        print("[ABORT] Fix network / cert / credentials / ACLs.", file=sys.stderr, flush=True)
        sys.exit(1)

    c = make_client("", password)
    c.on_message = on_message
    c.connect(HOSTNAME, PORT, keepalive=60)
    c.subscribe(SUB_TOPIC, qos=QOS)
    c.loop_start()
    print("[active] profiling door/info. Door reports only on events; trigger one "
          "(or run lock_state_oracle.py) to populate. Ctrl+C for the dossier.",
          file=sys.stderr, flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n", file=sys.stderr, flush=True)
        c.loop_stop()
        try:
            c.disconnect()
        except Exception:
            pass
        print(ANALYZER.report(), file=sys.stderr, flush=True)
