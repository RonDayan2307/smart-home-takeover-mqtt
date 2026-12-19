# מודל התקיפה — פגיעה בשלמות (Attack 3 — Integrity)

> תיקייה זו (`scripts/integrity/`) מממשת תקיפה על **שלמות** (Integrity).
> מודל המערכת המלא מתואר ב-`scripts/availability/MODEL.md`; כאן מובאים רק הפרטים
> הרלוונטיים לשלמות, ולאחריהם מודל התוקף והחולשות המנוצלות.

---

## עברית

### חלק א' — מודל המערכת (רלוונטי לשלמות)

ההרשאות ב-Broker נאכפות ברמת ה-**Topic** בלבד (Default Deny + ACLs). חשבון ה-`guest`
(תפקיד household-guest) מורשה בדיוק לשניים (scripts/dynsec-bootstrap.sh):

- Publish אל `smarthome/door/position` (ערכים `OPEN` / `CLOSED`).
- Subscribe אל `smarthome/door/info`.

אין במערכת שום אימות ברמת ההודעה ואין קשירת-מקור (Origin) לפקודה: מרגע ש-`guest`
מורשה לפרסם ל-`door/position`, פקודת ה-`OPEN` שלו זהה בייטים ובסמכות לזו של ה-owner.
מכשיר הדלת (firmware/esp32-clients/src/devices/door.cpp) מציית לכל מפרסם שה-Broker
התיר — הוא אינו מבדיל בין `guest` ל-owner.

מתצורת ה-Broker (infrastructure/raspberry-pi/mosquitto/config/mosquitto.conf):
`retain_available` בברירת-מחדל = true, ו-`persistence true`. ב-dynsec אין ACL נפרד
עבור דגל ה-Retain. כלומר `guest` יכול לפרסם הודעת **Retained** ל-`door/position`,
וההודעה נשמרת לדיסק ושורדת אתחול של ה-Broker.

### חלק ב' — מודל התוקף (Attacker Model)

זהה למודל של Attack 1/2: גורם **מאומת בעל הרשאות מינימום** עם פרטי הזדהות תקינים של
`guest`, ברשת המקומית מול יציאת TLS‏ 8883, ובידו תעודת ה-CA הציבורית. אינו שובר TLS,
אינו Admin, ואינו יכול לפרסם ל-`door/info` (אין לו publishClientSend שם). מטרתו כאן:
לשנות מצב/לזייף פקודות שאינן מורשות לו.

### חלק ג' — החולשות והתקיפה

**שלושה ממצאי שלמות, כולם בתוך ה-ACL של ה-`guest`:**

1. **אין שלמות של מקור-הפקודה.** פקודת `guest` נאכפת כסמכותית בדיוק כמו של ה-owner;
   הדלת מצייתת לכל מפרסם מורשה-Topic. הענקת ה"נוחות" ל-`guest` הופכת אותו בפועל
   למפקד מהימן של הדלת.
2. **הנעילה אינה אוכפת שלמות מול מי ששולט במיקום.** `guest` שאינו יכול לנעול/לשחרר
   (אין לו `door/lock`) עדיין יכול לאלץ `OPEN` כאשר הדלת `LOCKED` → `OPEN_LOCKED`,
   המצב ששמור לפריצה. ה-Firmware מפרסם אז `door/alert` שוב ושוב (ש-`guest` אינו
   מורשה לקרוא) ואזעקה דרוכה מופעלת. הנעילה לא נתנה שום ערובת-שלמות.
3. **הרעלה מתמשכת באמצעות Retained.** `guest` מפרסם `OPEN` עם דגל Retain ל-
   `door/position`. בכל התחברות של מכשיר הדלת ה-Broker משחזר את ההודעה השמורה →
   הדלת נפתחת אוטומטית בכל אתחול, שורדת גם אתחול של המכשיר וגם של ה-Broker
   (`persistence true`), ומאריכה-ימים מעבר ל-Session של התוקף. (סייג: תקף כל עוד
   ה-Broker לא הוגדר מחדש עם `retain_available false`.)

**מחוץ להיקף (ביושר):** `guest` אינו יכול לפרסם ל-`door/info`, לכן **זיוף הטלמטריה**
אינו אפשרי — הפגיעה בשלמות היא בצד ה**הפעלה/פקודה**, לא בקריאת-המצב. Replay מתכסה ממילא
(התוקף יכול לזייף את ה-Payload ישירות).

**שני כלים:**
1. **זיוף פקודות** (`command_forge.py`) — שולח פקודת מיקום סמכותית וקורא
   `door/info` כהוכחה שהמכשיר ציית. בטוח כברירת-מחדל (שידור חוזר של המיקום הנוכחי,
   ללא שינוי); פעולה משנת-מצב דורשת `--arm`; `--intrusion` מדגים `OPEN_LOCKED`.
2. **הרעלת Retained** (`retained_command_poison.py`) — שותל פקודה שמורה להתמדה על-פני
   אתחולים (דורש `--arm`), כולל מצב `--cleanup` לניקוי (פרסום Retained באורך אפס).

### חלק ד' — הקלה (Mitigation) — למסקנות

- **לאמת/לקשור מקור לפקודות** (חתימה/הצפנה ברמת ההודעה, או פקודות חתומות), כדי שלא כל
  מפרסם מורשה-Topic ייחשב סמכותי.
- **לא להעניק ל-`guest` הרשאת הפעלה** לדלת; הפרדה בין "צפייה" ל"שליטה".
- **להפוך את הנעילה לאוכפת-שלמות**: ה-Firmware צריך לדחות שינוי-מיקום הסותר נעילה
  (לדחות `OPEN` כאשר `LOCKED`), כפי שהוא כבר דוחה `LOCK` כשהדלת פתוחה.
- **לבטל Retain בנושאי-פקודה** (או להגדיר `retain_available false` / ACL ייעודי),
  ומכשירים לא צריכים לבצע פקודות שהתקבלו כ-Retained בעת התחברות.
- אכיפת-הרשאה פר-פקודה, ולא רק פר-Topic.

---

## English

### Part A — System Model (integrity-relevant)

Broker permissions are enforced at **Topic** granularity only (Default-Deny + ACLs).
The `guest` account (household-guest role) is allowed exactly two things
(scripts/dynsec-bootstrap.sh):

- Publish to `smarthome/door/position` (values `OPEN` / `CLOSED`).
- Subscribe to `smarthome/door/info`.

There is no message-level authentication and no command origin binding: once `guest`
is allowed to publish `door/position`, its `OPEN` is byte-identical to, and as
authoritative as, the owner's. The door device
(firmware/esp32-clients/src/devices/door.cpp) obeys any topic-authorized publisher —
it cannot tell `guest` from owner.

From the broker config (infrastructure/raspberry-pi/mosquitto/config/mosquitto.conf):
`retain_available` defaults to true and `persistence true` is set, and dynsec has no
retain-specific ACL. So `guest` can publish a **retained** message to
`door/position`, and that message is written to disk and survives a broker restart.

### Part B — Attacker Model

Identical to Attack 1/2: an **authenticated, least-privileged** actor with valid
`guest` credentials, on the LAN against TLS port 8883, holding the public CA. Does
not break TLS, is not Admin, and cannot publish to `door/info` (no publishClientSend
there). Goal here: change state / forge commands it is not authorized to.

### Part C — The Vulnerabilities and the Attack

**Three integrity findings, all inside the guest ACL:**

1. **No command-origin integrity.** A guest command is treated as authoritative,
   exactly like the owner's; the door obeys any topic-authorized publisher. The
   "convenience" grant silently makes the guest a trusted commander of the door.
2. **The lock is not integrity-enforcing against a position actuator.** A guest that
   cannot lock/unlock (no `door/lock` grant) can still force `OPEN` while `LOCKED` →
   `OPEN_LOCKED`, the state reserved for a break-in. The firmware then publishes
   repeated `door/alert` (guest cannot read it) and an armed alarm trips. The lock
   gave no integrity guarantee.
3. **Persistent poisoning via a retained publish.** The guest publishes a retained
   `OPEN` to `door/position`. On every door-device (re)connect the broker replays the
   retained message → the door auto-opens on every reboot, surviving device *and*
   broker restarts (`persistence true`) and outliving the attacker's session.
   (Caveat: holds unless the broker is reconfigured with `retain_available false`.)

**Out of scope, honestly:** guest cannot publish `door/info`, so **telemetry spoofing**
is unavailable — the integrity break is on the **actuation/command** side, not the
readout. Replay is subsumed (the attacker can forge the payload directly).

**Two tools:**
1. **Command forge** (`command_forge.py`) — sends an authoritative position
   command and reads `door/info` to prove the device obeyed. Safe by default
   (re-asserts the current position, no change); a state-changing command needs
   `--arm`; `--intrusion` demonstrates `OPEN_LOCKED`.
2. **Retained poison** (`retained_command_poison.py`) — plants a retained command for
   reboot-persistence (needs `--arm`), with a `--cleanup` mode to clear it
   (zero-length retained publish).

### Part D — Mitigation (for the writeup)

- **Authenticate / bind command origin** (message-level signing/encryption, or signed
  commands) so not every topic-authorized publisher is trusted as authoritative.
- **Do not grant `guest` actuation** of the door; separate "view" from "control".
- **Make the lock integrity-enforcing**: firmware should reject a position change that
  contradicts the lock (reject `OPEN` while `LOCKED`), just as it already rejects
  `LOCK` while the door is open.
- **Disable retain on command topics** (or set `retain_available false` / a retain ACL),
  and devices should not execute retained commands replayed on connect.
- Enforce authorization per-command, not only per-topic.

### Tools

| File | Vector | Integrity impact |
|---|---|---|
| `command_forge.py` | Guest publishes authoritative `door/position` commands | Unauthorized actuation; forced `OPEN_LOCKED` intrusion despite the lock |
| `retained_command_poison.py` | Guest publishes a *retained* `door/position` command | Door auto-executes the command on every reboot; persists across broker restarts |
