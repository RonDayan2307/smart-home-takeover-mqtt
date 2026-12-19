# Availability attacks (Attack 1 — זמינות / Denial of Service)

> **LAB USE ONLY.** כלים אלו תוקפים את ה-Broker **שלך** (Raspberry Pi, `pi5mqttserver.local`
> ב-`192.168.0.16:8883`) במעבדה מבוקרת בלבד. המודל המלא: [`MODEL.md`](MODEL.md).

## עברית

מדגים שמדיניות הרשאות מינימליות (ACLs) כשלעצמה אינה מגינה על **זמינות**: גורם מאומת
בעל הרשאות `guest` בלבד יכול לשבש את השירות על-ידי מיצוי משאבים או הגברה, מפני שה-Broker
רץ ללא הגבלות משאבים מפורשות.

**דרישות מוקדמות (לכל הכלים):** Python 3 עם `paho-mqtt`; תעודת CA ב-`~/mqtt-ca/ca.crt`;
סיסמת ה-`guest` במשתנה הסביבה `MQTT_GUEST_PASSWORD` (או תתבקש אינטראקטיבית); MQTT 3.1.1.
רוב הכלים מכוונים דרך קבועים בראש הקובץ (אין `argparse`), למעט `command_amplification.py`.

| קובץ | וקטור | כיוונון |
|---|---|---|
| `connection_exhaustion.py` | מיצוי חיבורים / הצפת TLS Handshakes | קבועים בראש הקובץ |
| `oversized_payload_flood.py` | הצפת הודעות גדולות ל-Topic המותר | קבועים בראש הקובץ |
| `retained_message_flood.py` | הצפת הודעות `retained` / כתיבות `persistence` | קבועים; `CLEANUP=True` לניקוי ההודעות השמורות |
| `slow_reader.py` | מנוי שאינו קורא (Queue Buildup) | קבועים בראש הקובץ |
| `combined_flood.py` | כלי משולב (Publish Flood + Slow Reader) | קבועים בראש הקובץ |
| `command_amplification.py` | **הגברה/רפלקציה**: Publish ל-`door/position` מאלץ `door/info`, שמפוזר לכל המנויים | `--rate --duration --count --payload --arm` |
| `broker_monitor.sh` | **ניטור** Out-of-Band מעל SSH + `docker stats` (אינו עובר ב-MQTT) | ראה כותרת הקובץ |

**בטיחות:** `command_amplification.py` שולח כברירת-מחדל Payload לא-חוקי, ולכן הוא **אינו**
יכול לפתוח את הדלת או להפעיל אזעקה. `retained_message_flood.py` משאיר הודעות שמורות —
הרץ אותו עם `CLEANUP=True` בסיום. הרץ את `broker_monitor.sh` במקביל כדי למדוד את ההשפעה.

## English

Demonstrates that a least-privilege ACL policy does not protect **availability**: an
authenticated actor holding only `guest` rights can disrupt service via resource
exhaustion or amplification, because the broker runs with no explicit resource limits.

**Prerequisites (all tools):** Python 3 with `paho-mqtt`; CA cert at `~/mqtt-ca/ca.crt`;
the `guest` password in `MQTT_GUEST_PASSWORD` (or you are prompted); MQTT 3.1.1. Most
tools are tuned via constants at the top of each file (no `argparse`); the exception is
`command_amplification.py`.

```bash
# amplification: 20 msg/s for 15 s (safe invalid payload; cannot actuate the door)
MQTT_GUEST_PASSWORD=... python3 command_amplification.py --rate 20 --duration 15

# retained flood, then clean up the retained messages afterwards
MQTT_GUEST_PASSWORD=... CLEANUP=True python3 retained_message_flood.py

# run the out-of-band monitor on another terminal while attacking
./broker_monitor.sh
```

See [`MODEL.md`](MODEL.md) for the attacker model, the vector table, and mitigations.
`broker_monitor.sh` measures impact out-of-band (SSH + `docker stats`) so the attack
cannot throttle its own measurement.

---

**Attack suite (C-I-A + auth):** [availability](../availability/README.md) · [confidentiality](../confidentiality/README.md) · [integrity](../integrity/README.md) · [social](../social/README.md). Full system model: [availability/MODEL.md](../availability/MODEL.md).
