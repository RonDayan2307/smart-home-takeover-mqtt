# מודל התקיפה — פגיעה בזמינות (Attack 1 — Availability)

> תיקייה זו (`scripts/availability/`) מממשת תקיפה על **זמינות** המערכת (Availability),
> והיא גם **מודל-הייחוס** של הפרויקט: מודל המערכת המלא מתואר כאן. שאר משפחות-התקיפה:
> **סודיות** (`scripts/confidentiality/`), **שלמות** (`scripts/integrity/`),
> ו-**הנדסה-חברתית / אימות** (`scripts/social/`).

---

## עברית

### חלק א' — מודל המערכת (System Model)

קיים פיצול של Topics בהתאם לרמות ההרשאה ולסוג הפעולה. לדוגמה, משתמש מסוג Guest בעל הרשאה לביצוע פעולות OPEN/CLOSE של הדלת אינו בעל הרשאה לביצוע פעולות LOCK/UNLOCK, ולכן פעולות אלו מתבצעות בשני Topics נפרדים.

כל מכשיר מתחבר ל-Broker באמצעות משתמש ייעודי שפרטי ההזדהות שלו צרובים ב-ESP32. שינוי פרטי ההזדהות של המכשיר מחייב צריבה מחדש של ה-Firmware.

הרשאות המשתמשים והמכשירים מוגדרות באמצעות Roles ו-ACLs ב-Broker (באמצעות ה-Dynamic Security plugin), בהתאם לעקרון ההרשאות המינימליות (Principle of Least Privilege).

מדיניות ההרשאות מבוססת על Default Deny. כל פעולת Publish או Subscribe שלא הותרה במפורש באמצעות ACL נדחית.

כל מכשיר מבצע אימות של תוכן הפקודות (Payload) והתאמתן ל-Topic שבו התקבלו. במקרה של חוסר התאמה, הפקודה נדחית.

המכשירים נועדו לדמות מכשור בית חכם סטנדרטי. במסגרת מודל זה מניחים כי רכיבי החומרה, ספריות התקשורת והמנגנונים הקריפטוגרפיים תקינים (חולשות Zero-Day, חולשות חומרה ותקיפות פיזיות אינן בתחום).

התעבורה במערכת מוצפנת באמצעות TLS 1.2. הלקוחות מאמתים את זהות ה-Broker באמצעות תעודת שרת שנחתמה על ידי Private Trusted CA.

זיהוי המשתמשים והמכשירים במערכת מתבצע באמצעות שם משתמש וסיסמה הנשלחים במסגרת בקשת MQTT CONNECT המוגנת באמצעות TLS. אין שיתוף של פרטי הזדהות בין משתמשים ובין מכשירים.

הודעות MQTT הנשלחות ומתקבלות על ידי רכיבי ה-ESP32 משתמשות ברמת QoS 0, ללא אישור קבלה ברמת פרוטוקול MQTT וללא הבטחת מסירת ההודעה.

זיהוי הלקוחות וה-Sessions ב-Broker מתבצע באמצעות Client ID. מזהה הלקוח של כל מכשיר מורכב מקידומת המייצגת את סוג המכשיר ומכתובת ה-MAC שלו. ה-Client ID משמש לזיהוי החיבור ואינו משמש אמצעי לאימות זהות המכשיר.

המערכת אינה כוללת מנגנון לאימות טריות (Freshness), סדר (Ordering) וייחודיות (Uniqueness) של הודעות ברמת האפליקציה.

הדשבורד משמש להצגת מצב המערכת, הרשאות המשתמשים ותעבורת ה-MQTT, ואינו חלק ממשטח התקיפה.

**הקשר רלוונטי לזמינות:** ה-Broker (mosquitto 2.1.2 בתוך Docker על ה-Raspberry Pi) מופעל ללא הגבלות משאבים מפורשות — ללא `max_connections`, ללא `memory_limit` וללא `message_size_limit` — ומנגנון ה-`persistence` פעיל. חלות אפוא רק ברירות המחדל של ה-Broker (למשל `max_queued_messages = 1000` ו-`max_inflight_messages = 20` לכל לקוח). היעדר הגבלות אלו הוא תנאי הרקע שמודל התקיפה מנצל.

### חלק ב' — מודל התוקף (Attacker Model)

**סוג התוקף:** גורם **מאומת בעל הרשאות מינימום** — התוקף מחזיק בפרטי הזדהות תקינים של חשבון `guest` (לדוגמה אורח שקיבל גישה לגיטימית לבית, או לקוח `guest` שנפרץ). אין מדובר ב-Admin.

**מיקום ונגישות:** התוקף נמצא ברשת המקומית ויש לו נגישות רשתית אל ה-Broker ביציאת ה-TLS‏ 8883. ברשותו תעודת ה-CA הציבורית (`ca.crt`) הדרושה לביסוס חיבור TLS ולאימות זהות ה-Broker.

**הנחות (בהתאם למודל 1 — מודל הייחוס):** התוקף **אינו** שובר TLS, **אינו** מנצל חולשות Zero-Day, **אין לו** גישה פיזית או גישה לחומרה, **אינו** יכול לקרוא את פרטי ההזדהות של משתמשים או מכשירים אחרים, **אינו** Admin ולכן אינו משנה ACLs, Roles או את תצורת ה-Broker, **ואינו** תוקף את הדשבורד.

**יכולות התוקף:**
- לפתוח מספר רב של חיבורי MQTT אל ה-Broker (בכפוף לאימות כ-`guest`), או לבצע churn מהיר של Handshakes מסוג TLS.
- לבצע Publish ו-Subscribe **אך ורק** בתחום ה-ACL של חשבון ה-`guest` (Publish ל-`smarthome/door/position`, Subscribe ל-`smarthome/door/info`).
- לשלוח Payload בכל **תוכן ובכל גודל** ל-Topic המותר, לקבוע את דגל ה-`retain` ואת רמת ה-QoS.
- להחזיק חיבורים פתוחים ללא קריאה מהם (Slow Reader), ובכך לגרום להצטברות תורים בצד ה-Broker.

**מטרת התקיפה (Attack 1):** פגיעה ב**זמינות** (Denial of Service) של ה-Broker באמצעות **מיצוי משאבים**, תוך ניצול היעדר הגבלות המשאבים ב-Broker — ובאמצעות פעולות המותרות ל-`guest` בלבד (וכן עלות ה-TLS Handshake המשולמת עוד **לפני** שלב האימות).

**המסקנה שהתקיפה מדגימה:** מדיניות הרשאות מינימליות (ACLs) כשלעצמה אינה מגינה על **זמינות** המערכת. ללא הגבלות משאבים ב-Broker, גם גורם בעל ההרשאות הנמוכות ביותר יכול לשבש את השירות.

### חלק ג' — היקף התיקייה והכלים (Scope & Tools)

| קובץ | וקטור | משאב מותקף |
|---|---|---|
| `connection_exhaustion.py` | מיצוי חיבורים / הצפת TLS Handshakes | קבצי תיאור (FD), זיכרון, CPU |
| `oversized_payload_flood.py` | הצפת הודעות גדולות ל-Topic מותר | זיכרון, רוחב-פס |
| `retained_message_flood.py` | הצפת הודעות `retained` / כתיבות `persistence` | זיכרון, דיסק (I/O) |
| `slow_reader.py` | מנוי שאינו קורא (Queue Buildup) — הווקטור החלש ביותר כאן | זיכרון (חסום ע"י `max_queued_messages`) |
| `combined_flood.py` | כלי משולב (Publish Flood + Slow Reader) | זיכרון, CPU |
| `command_amplification.py` | **הגברה / רפלקציה**: כל Publish ל-`door/position` מאלץ את מכשיר הדלת לפרסם `door/info` (גם Payload לא-חוקי → `invalid_command`), וה-Broker מפזר אותו לכל המנויים (owner/viewer/guest) | CPU של המכשיר + רדיו, רוחב-פס ו-Fan-out בצד ה-Broker |
| `broker_monitor.sh` | **ניטור** Out-of-Band מעל SSH + `docker stats` (אינו עובר דרך ה-MQTT, כדי שהתקיפה לא תשבש את המדידה) | — |

**הערה על ההגברה (`command_amplification.py`):** בקשה זעירה אחת של `guest` (פעולת ה-Publish
היחידה המותרת לו) ממונפת ל: עבודה על ה-ESP32 + שידור `door/info` יוצא, ואז פיזור של ההודעה
לכל מנויי `door/info`. מכפיל-ההגברה הוא ביחס `גודל-תגובה / גודל-בקשה` כפול מספר המנויים.
**מגן בטיחות מבני:** ברירת-המחדל היא Payload לא-חוקי, ולכן ה-Firmware לעולם אינו מגיע ל-
`changeState()` — הכלי אינו יכול לפתוח את הדלת או להפעיל אזעקה.

---

## English

### Part A — System Model

Topics are split according to permission level and operation type. For example, a Guest user authorized to OPEN/CLOSE the door is not authorized to LOCK/UNLOCK it, so these operations are carried out on two separate Topics.

Each device connects to the Broker using a dedicated account whose credentials are burned into the ESP32. Changing a device's credentials requires re-flashing its Firmware.

User and device permissions are defined via Roles and ACLs on the Broker (using the Dynamic Security plugin), following the Principle of Least Privilege.

The permission policy is Default Deny. Any Publish or Subscribe operation not explicitly allowed by an ACL is rejected.

Each device validates command content (Payload) against the Topic on which it was received. On a mismatch, the command is rejected.

The devices are intended to emulate standard smart-home equipment. Within this model we assume the hardware components, communication libraries, and cryptographic mechanisms are sound (Zero-Day, hardware vulnerabilities, and physical attacks are out of scope).

Traffic is encrypted with TLS 1.2. Clients verify the Broker's identity via a server certificate signed by a Private Trusted CA.

Users and devices are identified by a username and password sent inside the MQTT CONNECT request, protected by TLS. Credentials are not shared between users or between devices.

MQTT messages sent and received by the ESP32 components use QoS 0 — no protocol-level delivery acknowledgement and no delivery guarantee.

Clients and Sessions on the Broker are identified by a Client ID. Each device's Client ID is composed of a prefix representing the device type plus its MAC address. The Client ID identifies the connection and is **not** a means of authenticating the device's identity.

The system has no application-level mechanism for message Freshness, Ordering, or Uniqueness.

The dashboard displays system state, user permissions, and MQTT traffic, and is **not** part of the attack surface.

**Availability-relevant context:** The Broker (mosquitto 2.1.2 inside Docker on the Raspberry Pi) runs with no explicit resource limits — no `max_connections`, no `memory_limit`, no `message_size_limit` — and `persistence` is enabled. Only the Broker's defaults apply (e.g. `max_queued_messages = 1000` and `max_inflight_messages = 20` per client). The absence of these limits is the background condition this attack model exploits.

### Part B — Attacker Model

**Attacker type:** An **authenticated, least-privileged** actor — the attacker holds valid credentials for the `guest` account (e.g. a guest legitimately granted access to the home, or a compromised `guest` client). The attacker is **not** an Admin.

**Position & reachability:** The attacker is on the local network with network reachability to the Broker's TLS port 8883. The attacker possesses the public CA certificate (`ca.crt`) required to establish TLS and verify the Broker's identity.

**Assumptions (per Model 1 — the reference model):** The attacker does **not** break TLS, does **not** exploit Zero-Day vulnerabilities, has **no** physical or hardware access, **cannot** read other users'/devices' credentials, is **not** an Admin (so does not modify ACLs, Roles, or Broker configuration), and does **not** target the dashboard.

**Attacker capabilities:**
- Open a large number of MQTT connections to the Broker (subject to authenticating as `guest`), or rapidly churn TLS handshakes.
- Publish and Subscribe **only** within the `guest` account's ACL scope (Publish to `smarthome/door/position`, Subscribe to `smarthome/door/info`).
- Send a Payload of **any content and any size** to the allowed Topic, and set the `retain` flag and QoS level.
- Hold connections open without reading from them (Slow Reader), causing server-side queue buildup.

**Attack goal (Attack 1):** Harm the **Availability** (Denial of Service) of the Broker through **resource exhaustion**, exploiting the Broker's lack of resource limits — using only `guest`-authorized actions (plus the TLS-handshake cost paid **before** the authentication stage).

**What the attack demonstrates:** A least-privilege permission policy (ACLs) alone does not protect the system's **Availability**. Without Broker-side resource limits, even the lowest-privileged actor can disrupt the service.

### Part C — Scope & Tools

| File | Vector | Resource targeted |
|---|---|---|
| `connection_exhaustion.py` | Connection exhaustion / TLS-handshake flood | File descriptors, memory, CPU |
| `oversized_payload_flood.py` | Oversized-message flood on an allowed Topic | Memory, bandwidth |
| `retained_message_flood.py` | `retained` flood / `persistence` write amplification | Memory, disk I/O |
| `slow_reader.py` | Non-reading subscriber (queue buildup) — weakest vector here | Memory (bounded by `max_queued_messages`) |
| `combined_flood.py` | Combined tool (publish flood + slow reader) | Memory, CPU |
| `command_amplification.py` | **Amplification / reflection**: every publish to `door/position` forces the door device to emit a `door/info` (even an invalid payload → `invalid_command`), which the broker fans out to all subscribers (owner/viewer/guest) | Device CPU + radio, bandwidth, broker-side fan-out |
| `broker_monitor.sh` | **Monitoring** — out-of-band over SSH + `docker stats` (does not traverse MQTT, so the attack cannot throttle the measurement) | — |

**On amplification (`command_amplification.py`):** one tiny guest request — the single
publish the guest is allowed — is leveraged into: work on the ESP32 + one outbound
`door/info`, then a fan-out of that message to every `door/info` subscriber. The
amplification factor is `response size / request size` times the subscriber count.
**Structural safety:** the default payload is *invalid*, so the firmware never reaches
`changeState()` — the tool cannot open the door or trip the alarm by construction.
