# Draft vectors (Attack 1 — Availability)

> **LAB USE ONLY.** Same target/model as [`../README.md`](../README.md) and
> [`../MODEL.md`](../MODEL.md). These three tools are implemented, runnable, and
> have each been exercised against the real broker — but none is confirmed
> as an effective **standalone** availability hit, so they're kept separate
> from the main vector table rather than presented as proven findings.

## `oversized_payload_flood.py`

**Hypothesis:** `message_size_limit` is unset in mosquitto.conf (default 0 =
unlimited), so the broker must buffer arbitrarily large messages in full
before routing them — a cheap guest-authorized publish to
`smarthome/door/position` should force expensive broker-side buffering.

**Measured result:** ~198MB of 1MB-payload publishes delivered over 4 minutes
(confirmed via `net_io` delta in `broker_monitor.sh`'s CSV) cost mosquitto
~0.8% CPU and no measurable memory growth. Eclipse Mosquitto routes large
payloads cheaply; raw size alone does not translate into broker stress here.

**Status:** not promoted to the main table. Possible next steps if revisited:
pair with an already-stressed broker (see `combined_flood.py`), or rework to
chase bandwidth saturation instead of CPU/memory (the current implementation's
per-publish `wait_for_publish()` block serializes each worker's throughput
well below what the LAN/Pi could otherwise sustain).

## `command_amplification.py`

**Hypothesis:** the one write `guest` is authorized to make —
`smarthome/door/position` — forces the door device to emit a
`smarthome/door/info` reply for every publish, which the broker then fans out
to every subscriber (owner, viewer, guest). A tiny permitted write is thus
leveraged into device compute + N-way broker egress.

**Measured result:** a clean run (`--rate 20 --duration 15`) showed a `1.00`
reflection ratio (300/300 forced replies) and a `6.8x` byte amplification
measured from a single subscriber's view — but the broker stayed at
`status=ok` throughout per `broker_monitor.sh`, i.e. this run didn't move the
needle on CPU/memory the way `connection_exhaustion.py` does.

**Status:** mechanism is proven (100% success forcing the reflection), but
measured broker-side impact at the tested rate/duration was negligible. Not
promoted to the main table until pushed harder (higher/unbounded `--rate`,
longer `--duration`, and/or the true subscriber-count-multiplied fan-out
figure is confirmed) or shown to matter as leverage on top of another vector.
Structurally safe regardless of rate: default payload is invalid, so the
firmware never reaches `changeState()`.

---

## `retained_message_flood.py`

**Hypothesis:** `persistence` is enabled in mosquitto.conf, so every retained
publish to `smarthome/door/position` forces a write to the on-disk persistence
DB — hammering retained updates should cost the broker disk-I/O, not just
memory, amplifying the cost of each cheap guest-authorized publish.

**Measured result:** a ~3m11s run at `RATE_HZ=200`/worker showed CPU at
`1–2%` and memory doing a mild sawtooth (`22MB → 44MB`, repeating) — modest,
not runaway. But the column that actually tests the hypothesis, `block_io` in
`broker_monitor.sh`'s CSV, stayed essentially flat (`17.1MB/2.56MB` →
`17.1MB/2.61MB`, ~0.05MB over the whole run) despite hundreds of "persistence
writes"/sec supposedly happening.

**Root cause, confirmed:** checked `mosquitto.conf` on the Pi directly —
`autosave_interval 1800` (the Mosquitto default, never tuned for this lab).
Mosquitto buffers retained/session state in memory and only flushes it to
disk every 30 minutes (or on clean shutdown), not synchronously per publish.
A short flood just overwrites the one key in memory repeatedly; it never
reaches a disk write at all. The docstring's "disk-I/O amplification" claim
is **not actually exercised** by a run shorter than the autosave interval.

**Status:** not promoted to the main table. The hypothesis is still plausible
in principle but untested as-is. To properly test it: fix the same
`wait_for_publish()`-per-message serialization bottleneck seen in
`oversized_payload_flood.py` (this script has it too), then run past the
30-minute boundary and watch `block_io` at that moment — or accept that a
30-minute single-vector run isn't a compelling standalone finding and leave
this as memory-churn-only, consistent with the other two drafts.

---

All three tools remain good evidence for the write-up either way: even where
the broker itself didn't buckle, they demonstrate that a least-privilege ACL
(`guest` restricted to one publish + one subscribe topic) does not bound
*amplification*, *bandwidth*, or *disk-I/O* risk, only *which* operations an
attacker may use to attempt it.
