# Confidentiality attacks (Attack 2 — סודיות)

> **LAB USE ONLY.** המודל המלא: [`MODEL.md`](MODEL.md).

## עברית

ACL ברמת ה-**Topic** אינו יכול לסנן שדות בתוך ה-Payload: ל-`guest` מותר להאזין ל-
`smarthome/door/info`, אך ה-Firmware משדר שם את **כל** המצב — כולל שדה ה-`lock`
(מידע של owner בלבד). מכאן נגזר גם פרופיל נוכחות התנהגותי של הבית.

**דרישות מוקדמות:** Python 3 עם `paho-mqtt`; CA ב-`~/mqtt-ca/ca.crt`; `MQTT_GUEST_PASSWORD`
(או הזנה אינטראקטיבית); MQTT 3.1.1. מצב ה-**Replay** של הפרופיילר אינו דורש רשת/סיסמה.

| קובץ | וקטור | מה דולף |
|---|---|---|
| `passive_snoop.py` | האזנה פסיבית ל-`door/info` | מצב הנעילה, `led_ready`, אירועי `connected`, ציר-זמן (CSV דרך `SNOOP_LOG`) |
| `lock_state_oracle.py` | Oracle אקטיבי: Publish "תמים" ל-`door/position` מאלץ חשיפה | מצב הנעילה לפי דרישה (`ORACLE_MODE=stealth\|steady\|oneshot`) |
| `occupancy_profiler.py` | שכבת מודיעין מעל הזרם (חי או Replay) | מצב נוכחי, הגעות/עזיבות, היסטוגרמת פעילות, חלון-ריק, אתחולים |
| `sample/door_info_week.csv` | **נתוני דמה** — לכידה סינתטית של שבוע שלם | קלט לדוגמה לניתוח לפי זמן |
| `sample/occupancy_report.txt` | הדוסייה שהפרופיילר הפיק על נתוני הדמה | פלט לדוגמה (חלון-ריק של ~8 שעות וכו') |

**בטיחות:** `lock_state_oracle.py` לעולם אינו שולח `OPEN` אלא אם הדלת כבר פתוחה — אינו
יכול לפתוח דלת נעולה או להפעיל אזעקה.

## English

A topic-level ACL cannot filter payload fields: `guest` may subscribe to
`smarthome/door/info`, but the firmware broadcasts the **entire** state there —
including the owner-only `lock` field. From the event stream a behavioural occupancy
profile of the home is also derived.

**Prerequisites:** Python 3 with `paho-mqtt`; CA at `~/mqtt-ca/ca.crt`;
`MQTT_GUEST_PASSWORD` (or prompted); MQTT 3.1.1. The profiler's **replay** mode needs
no network or credentials.

```bash
# passive capture to a CSV timeline
SNOOP_LOG=snoop.csv MQTT_GUEST_PASSWORD=... python3 passive_snoop.py

# force an on-demand lock-state disclosure, print it, exit
ORACLE_MODE=oneshot MQTT_GUEST_PASSWORD=... python3 lock_state_oracle.py

# OFFLINE analysis of the bundled 7-day sample (no broker/creds needed)
python3 occupancy_profiler.py sample/door_info_week.csv
```

The `sample/` folder bundles a synthetic 7-day `door/info` capture
(`door_info_week.csv`) and the dossier the profiler derives from it
(`occupancy_report.txt`) — a reproducible, offline demonstration of the time-based
occupancy inference (arrivals/departures, busiest hour, and the ~8-hour reliably-empty
window). See [`MODEL.md`](MODEL.md) for the full model and mitigations.

---

**Attack suite (C-I-A + auth):** [availability](../availability/README.md) · [confidentiality](../confidentiality/README.md) · [integrity](../integrity/README.md) · [social](../social/README.md). Full system model: [availability/MODEL.md](../availability/MODEL.md).
