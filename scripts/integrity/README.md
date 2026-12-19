# Integrity attacks (Attack 3 — שלמות)

> **LAB USE ONLY.** המודל המלא: [`MODEL.md`](MODEL.md).

## עברית

ה-Broker מאשר Publish ברמת ה-**Topic** בלבד, ואין ב-MQTT אימות או קשירת-מקור להודעה.
לכן פקודת `OPEN` של `guest` זהה בייטים ובסמכות לזו של ה-owner, והדלת מצייתת לכל מפרסם
מורשה-Topic. בנוסף, דגל ה-`retain` אינו מוגבל — פקודה שמורה שורדת אתחולים.

**דרישות מוקדמות:** Python 3 עם `paho-mqtt`; CA ב-`~/mqtt-ca/ca.crt`; `MQTT_GUEST_PASSWORD`
(או הזנה אינטראקטיבית); MQTT 3.1.1.

| קובץ | וקטור | השפעה על שלמות |
|---|---|---|
| `command_forge.py` | `guest` מפרסם פקודות מיקום סמכותיות ל-`door/position` | הפעלה בלתי-מורשית; אילוץ `OPEN_LOCKED` למרות הנעילה |
| `retained_command_poison.py` | `guest` מפרסם פקודה **Retained** ל-`door/position` | הדלת מבצעת את הפקודה אוטומטית בכל אתחול; שורד אתחול Broker |

**בטיחות (הכלים מפעילים חומרה אמיתית):**
- `command_forge.py` — ברירת-מחדל: שידור חוזר של המיקום הנוכחי (ללא שינוי). כל פקודה
  משנת-מצב (`--pos` / `--intrusion`) דורשת `--arm`; מצב `--intrusion` מדפיס אזהרה וחלון
  ביטול של 3 שניות לפני אילוץ `OPEN_LOCKED` (מפעיל אזעקה דרוכה).
- `retained_command_poison.py` — שתילה דורשת `--arm`; **הרץ `--cleanup` בסיום** כדי
  לנקות את הפקודה השמורה, אחרת הדלת תמשיך להיפתח בכל אתחול.

## English

The broker authorizes publishes at **topic** granularity only, and MQTT carries no
message authentication or origin binding. So a guest `OPEN` is byte-identical to, and as
authoritative as, the owner's, and the door obeys any topic-authorized publisher.
The `retain` flag is also ungated — a retained command survives reboots.

**Prerequisites:** Python 3 with `paho-mqtt`; CA at `~/mqtt-ca/ca.crt`;
`MQTT_GUEST_PASSWORD` (or prompted); MQTT 3.1.1.

```bash
# non-intrusive proof: re-assert current position (no physical change)
MQTT_GUEST_PASSWORD=... python3 command_forge.py

# force OPEN while LOCKED -> OPEN_LOCKED (noisy: trips an armed alarm)
MQTT_GUEST_PASSWORD=... python3 command_forge.py --intrusion --arm

# plant a retained OPEN (persists across reboots), then clean it up
MQTT_GUEST_PASSWORD=... python3 retained_command_poison.py --payload OPEN --arm
MQTT_GUEST_PASSWORD=... python3 retained_command_poison.py --cleanup
```

**Safety (these tools actuate real hardware):** nothing state-changing runs by default.
`command_forge.py` requires `--arm` for any real command and gives a 3-second abort
window before an intrusion. `retained_command_poison.py` requires `--arm` to plant;
**run `--cleanup` when done** or the door keeps auto-opening on every reboot. See
[`MODEL.md`](MODEL.md) for the full model and mitigations.

---

**Attack suite (C-I-A + auth):** [availability](../availability/README.md) · [confidentiality](../confidentiality/README.md) · [integrity](../integrity/README.md) · [social](../social/README.md). Full system model: [availability/MODEL.md](../availability/MODEL.md).
