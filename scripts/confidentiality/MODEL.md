# מודל התקיפה — פגיעה בסודיות (Attack 2 — Confidentiality)

> תיקייה זו (`scripts/confidentiality/`) מממשת תקיפה על **סודיות** (Confidentiality).
> מודל המערכת המלא מתואר ב-`scripts/availability/MODEL.md`; כאן מובאים רק הפרטים
> הרלוונטיים לסודיות, ולאחריהם מודל התוקף והחולשה המנוצלת.

---

## עברית

### חלק א' — מודל המערכת (רלוונטי לסודיות)

ההרשאות ב-Broker נאכפות ברמת ה-**Topic** בלבד, באמצעות ACLs מסוג `subscribeLiteral`
(ללא Wildcards) ומדיניות Default Deny. חשבון ה-`guest` (תפקיד household-guest) מורשה
בדיוק לשניים אלה (scripts/dynsec-bootstrap.sh):

- Publish אל `smarthome/door/position` (פתיחה/סגירה של הדלת).
- Subscribe אל `smarthome/door/info` (לראות את "מצב הדלת").

כוונת ה-ACL היא שה-`guest` יראה את **מיקום** הדלת (OPEN/CLOSED) בלבד, ולא את מצב
ה**נעילה** (LOCKED/UNLOCKED) — פעולות הנעילה שמורות ל-owner. אולם ה-Firmware של
הדלת (firmware/esp32-clients/src/devices/door.cpp, הפונקציה `getInfo()`) מפרסם אל
`smarthome/door/info` מטען (Payload) המכיל את **כל** המצב הפנימי:

```json
{"event":"state_commanded","state":"CLOSED_LOCKED","door":"CLOSED","lock":"LOCKED","led_ready":true}
```

כלומר שדה ה-`lock` (וכן ה-`state` המלא) משודרים ב-Topic ש-`guest` מורשה לקרוא.

### חלק ב' — מודל התוקף (Attacker Model)

זהה למודל של Attack 1: גורם **מאומת בעל הרשאות מינימום** המחזיק בפרטי הזדהות תקינים
של חשבון `guest`, נמצא ברשת המקומית עם נגישות ל-Broker ביציאת TLS‏ 8883, ומחזיק
בתעודת ה-CA הציבורית. התוקף **אינו** שובר TLS, **אינו** Admin, **אינו** קורא פרטי
הזדהות של אחרים, ו**אינו** תוקף את הדשבורד. מטרתו כאן: לקרוא מידע חסוי שאינו מורשה לו.

### חלק ג' — החולשה והתקיפה

**החולשה:** ההרשאה נאכפת ברמת ה-Topic, אך מידע רגיש (מצב הנעילה — מידע של owner
בלבד) ממוקם בתוך ה-Payload של Topic ש-`guest` מורשה לקרוא. ACL ברמת Topic אינו יכול
לסנן שדות בתוך Payload. בנוסף, פעולת ה-Publish היחידה המותרת ל-`guest` משמשת כ-Oracle:
כל פקודת מיקום גורמת ל-Firmware לפרסם `door/info` מחדש (אפילו פקודה שאינה משנה דבר
מחזירה `state_unchanged` עם שדה ה-`lock`).

התוקף מפיק מכך:
- את **מצב הנעילה החסוי** של הבית (LOCKED/UNLOCKED).
- **ציר-זמן התנהגותי / פרופיל נוכחות**: כל אירוע פתיחה/סגירה/נעילה, עם חותמות זמן →
  זיהוי הגעות (UNLOCK) ועזיבות (LOCK), סיווג מצב ("מאובטח/ריק", "פעיל/מאוכלס",
  "פגיע"), והיסק של **חלון-הזמן שבו הבית ריק באופן עקבי** (חלון הפריצה).
- **ערוץ-צד של אתחולי המכשיר**: ה-Firmware מפרסם `door/info` עם מצב מלא (כולל `lock`)
  בכל התחברות מחדש (האירוע `connected`, door.cpp) — תמונת-מצב נעילה ללא Probe, וגם
  סימן ל-Reset / נפילת-חשמל / תקלת-רשת ולזמן-פעולה (Uptime) של המכשיר.

הערה טכנית: `door/info` **אינו Retained** (publishInfo קורא ל-mqttPublish ללא דגל
Retain), כך ש-Subscriber חדש אינו מקבל תמונת-מצב מיידית — הוא ממתין לאירוע הבא, או
מאלץ אותו באמצעות ה-Oracle. אוצר-המילים של האירועים הגלויים ל-`guest`:‏ `connected`,
`state_commanded`, `state_unchanged`, `lock_rejected_door_open`, `invalid_command`,
`error` (האירוע `alert` יוצא ל-`door/alert` שאינו מורשה ל-`guest`).

**שלושה כלים:**
1. **האזנה פסיבית** (`passive_snoop.py`) — Subscribe ל-`door/info`, קריאה וחילוץ
   שדות ה-`lock`/`state`/`led_ready`, סימון אירועי `connected`, ובניית ציר-זמן גולמי
   (CSV אופציונלי דרך `SNOOP_LOG`).
2. **Oracle אקטיבי** (`lock_state_oracle.py`) — Publish "תמים" ל-`door/position`
   (שידור חוזר של המיקום הנוכחי → `state_unchanged`, ללא שינוי פיזי) כדי לאלץ חשיפה
   מיידית של מצב הנעילה. מצבי `ORACLE_MODE`: `stealth` (Probe רק לאחר שקט — טביעת-רגל
   מזערית), `steady`, `oneshot` (חשיפה אחת ויציאה). מדידת זמן-תגובה כאינדיקטור חיות
   של המכשיר. **מגן בטיחות מבני:** הכלי לעולם אינו שולח `OPEN` אלא אם הדלת כבר פתוחה,
   כך שלא ניתן לפתוח דלת נעולה ולהפעיל את האזעקה.
3. **מעבד-מודיעין** (`occupancy_profiler.py`) — ממיר את הזרם לפרופיל התנהגותי: מצב
   נוכחי, הגעות/עזיבות, היסטוגרמת פעילות לפי שעה, חלון-ריק, ואתחולים. רץ חי (כ-`guest`)
   או במצב Replay על קובץ ה-CSV של ה-snoop (ללא רשת/סיסמה).

### חלק ד' — הקלה (Mitigation) — למסקנות

- להפריד מידע רגיש ל-Topics נפרדים עם ACL ייעודי: למשל `smarthome/door/lock/info`
  שרק owner מורשה לקרוא, ולהשאיר ב-`door/info` (שה-`guest` רואה) רק את המיקום.
- עקרון ההרשאות המינימליות גם ברמת ה-**שדה/Payload**, לא רק ברמת ה-Topic.
- ה-Oracle האקטיבי מראה שגם הרשאת כתיבה "תמימה" יכולה לאלץ חשיפה — יש לצמצם את המידע
  שה-Firmware מחזיר בתגובה לפקודות (למשל להחזיר רק את השדה שהשתנה, לא את כל המצב).
- לא לפרסם מצב מלא ב-`connected`/`state_unchanged` ל-Topic הגלוי ל-`guest`; ולהגביל
  קצב (Rate-limit) של פרסום חוזר שאינו משקף שינוי אמיתי כדי לצמצם את ערוץ ה-Oracle.

---

## English

### Part A — System Model (confidentiality-relevant)

Broker permissions are enforced at **Topic** granularity only, via `subscribeLiteral`
ACLs (no wildcards) under a Default-Deny policy. The `guest` account (household-guest
role) is allowed exactly two things (scripts/dynsec-bootstrap.sh):

- Publish to `smarthome/door/position` (open/close the door).
- Subscribe to `smarthome/door/info` (to "see the door's state").

The ACL's intent is that `guest` sees the door **position** (OPEN/CLOSED) only, not
the **lock** state (LOCKED/UNLOCKED), which is owner-only. However the door firmware
(firmware/esp32-clients/src/devices/door.cpp, `getInfo()`) publishes a payload to
`smarthome/door/info` containing the **entire** internal state:

```json
{"event":"state_commanded","state":"CLOSED_LOCKED","door":"CLOSED","lock":"LOCKED","led_ready":true}
```

So the `lock` field (and the full `state`) is broadcast on a topic `guest` may read.

### Part B — Attacker Model

Identical to Attack 1: an **authenticated, least-privileged** actor holding valid
`guest` credentials, on the local network with reachability to the Broker's TLS port
8883, and holding the public CA certificate. The attacker does **not** break TLS, is
**not** an Admin, **cannot** read others' credentials, and does **not** target the
dashboard. Goal here: read confidential information it is not authorized to see.

### Part C — The Vulnerability and the Attack

**Vulnerability:** authorization is enforced per Topic, but sensitive data (the lock
state — owner-only) is co-located in the payload of a topic `guest` may read. A
topic-level ACL cannot filter payload fields. Additionally, the one publish `guest`
is allowed acts as an **oracle**: any position command makes the firmware re-publish
`door/info` (even a no-op returns `state_unchanged` with the `lock` field).

The attacker thereby obtains:
- the home's **confidential lock state** (LOCKED/UNLOCKED);
- a **behavioural timeline / occupancy profile**: every open/close/lock event with
  timestamps → arrivals (UNLOCK), departures (LOCK), a posture classification
  (SECURED/AWAY, ACTIVE/HOME, VULNERABLE), and the inferred **reliably-empty window**
  (the burglary window); and
- a **device-restart side channel**: the firmware publishes full state (incl.
  `lock`) to `door/info` on every reconnect (the `connected` event, door.cpp) — an
  unprompted lock snapshot *and* a signal of resets / power loss / network blips and
  the device's uptime.

Technical note: `door/info` is **not retained** (publishInfo calls mqttPublish with no
retain flag), so a *fresh* subscriber gets no immediate snapshot — it waits for the
next event, or manufactures one with the oracle. The event vocabulary visible to
`guest`: `connected`, `state_commanded`, `state_unchanged`, `lock_rejected_door_open`,
`invalid_command`, `error` (the `alert` event goes to `door/alert`, which `guest`
cannot read).

**Three tools:**
1. **Passive snoop** (`passive_snoop.py`) — subscribe to `door/info`, read it, and
   extract `lock`/`state`/`led_ready`, flag `connected` events, build a raw timeline
   (optional CSV via `SNOOP_LOG`).
2. **Active oracle** (`lock_state_oracle.py`) — a benign publish to `door/position`
   (re-asserting the current position → `state_unchanged`, no physical change) forces
   an on-demand disclosure. `ORACLE_MODE`: `stealth` (probe only after silence —
   minimal footprint), `steady`, `oneshot` (one disclosure then exit); records
   probe→response latency as a device-liveness signal. **Structural safety guard:** it
   never sends `OPEN` unless the door is already open, so it cannot open a locked door
   or trip the alarm.
3. **Intelligence layer** (`occupancy_profiler.py`) — turns the stream into the
   behavioural profile above (posture, arrivals/departures, by-hour histogram,
   empty-window, reconnects). Runs live (as `guest`) or replays the snoop CSV offline
   (no network/credentials).

### Part D — Mitigation (for the writeup)

- Split sensitive data into separate topics with their own ACL: e.g. an owner-only
  `smarthome/door/lock/info`, leaving only the position in the guest-readable
  `door/info`.
- Apply least privilege at the **field/payload** level, not only the topic level.
- The active oracle shows that even a "benign" write permission can coerce disclosure,
  so minimise what the firmware echoes back in response to commands (e.g. return only
  the field that changed, not the full state).
- Do not broadcast full state on `connected`/`state_unchanged` to a guest-readable
  topic, and rate-limit re-publishes that reflect no real change, to shrink the oracle.

### Tools

| File | Vector | What it leaks |
|---|---|---|
| `passive_snoop.py` | Passive subscription to `door/info` | Lock state, `led_ready`, `connected`-event snapshots + raw timeline (CSV) |
| `lock_state_oracle.py` | Active: force `door/info` via an allowed `door/position` write | Lock state on demand (stealth / steady / oneshot; device-liveness latency) |
| `occupancy_profiler.py` | Intelligence layer over the stream (live or CSV replay) | Posture, arrivals/departures, by-hour empty-window, device reconnects |
