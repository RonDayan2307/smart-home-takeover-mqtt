# מודל התקיפה — הנדסה חברתית / אימות (Attack 4 — Social / Authentication)

> תיקייה זו (`scripts/social/`) מממשת תקיפה על **האימות** (Authentication) של ה-Broker:
> ניחוש מקוון של פרטי-הזדהות בסדר מונחה-מודיעין (OSINT). פריצת חשבון בעל-הרשאות
> גבוהות (ברירת-מחדל `household-owner`) היא פגיעה מלאה ב-C-I-A.
> מודל המערכת המלא: `scripts/availability/MODEL.md`.

---

## עברית

### חלק א' — מודל המערכת (רלוונטי לאימות)

ה-Broker מזהה לקוחות באמצעות שם-משתמש וסיסמה בתוך בקשת ה-MQTT CONNECT (מעל TLS).
ב-MQTT 3.1.1 **קוד התשובה ב-CONNACK גלוי ללקוח**: ‏0 = התקבל, ‏4/5 = פרטי-הזדהות
שגויים / לא-מורשה. לפיכך הצלחת/כישלון האימות ניתנים לבדיקה ודאית בצד הלקוח (בניגוד
להרשאת Publish, שאינה ניתנת לאימות ב-3.1.1).

מ-mosquitto ותוסף ה-Dynamic Security (infrastructure/raspberry-pi/mosquitto/config/
mosquitto.conf) **אין בברירת-מחדל מנגנון נעילה, האטה (throttle) או התראה** על כשלי
אימות חוזרים. אין הגבלה על מספר ניסיונות ה-CONNECT.

### חלק ב' — מודל התוקף (שונה מ-Attacks 1–3)

התוקף נמצא ברשת המקומית עם נגישות ל-TLS‏ 8883 ובידו תעודת ה-CA הציבורית, אך
**אינו מחזיק בפרטי-ההזדהות של היעד** (זה בדיוק מה שהוא תוקף). הוא אינו שובר TLS,
אינו Admin, ואינו זקוק לחשבון `guest`. מטרתו: להשיג חשבון בעל-הרשאות גבוהות.

**מרכיב ההנדסה החברתית:** תוקף אמיתי אינו מנחש אקראית אלא משתמש ב-OSINT. סדר הניסיונות:
- **שכבה 0 — זרעי הקשר/OSINT** על המערכת הזו (`smarthome`, `pi5mqttserver`, `owner`,
  `door`/`led`/`alarm` ...) ועל היעד (שם, ארגון, שנה — נמסרים דרך `--name/--org/--extra`),
  כשכל זרע עובר "מנגול" (אותיות גדולות, leet, הוספת `123`/`!`/שנה וכו').
- **שכבה 1 — סיסמאות נפוצות** (רשימה מובנית).

### חלק ג' — החולשה והתקיפה

**החולשה:** צירוף של (א) קוד CONNACK הגלוי כ-Oracle לאימות, ו-(ב) היעדר נעילה/האטה —
מאפשר ניסיונות ניחוש מקוונים בלתי-מוגבלים. **היעדר ההגבלה הוא הממצא**, ולא הבטחה לפצח
כל סיסמה. ניחוש מקוון (TLS Handshake מלא לכל ניסיון) מצליח רק מול סיסמאות חלשות /
ניתנות-לניחוש / נגזרות-הקשר — ולכן התיקון הוא **גם** הגבלת-קצב **וגם** סיסמאות חזקות.

הכלי אוסף ראיות לדוח: מספר ניסיונות וקצב, זמן-עד-הצלחה והשכבה/המיקום שהצליח, התפלגות
קודי ה-CONNACK (לבדיקת **Oracle למניית שמות-משתמש** — האם "משתמש לא קיים" שונה מ"סיסמה
שגויה"?), והכותרת: N ניסיונות ללא שום נעילה.

**סייג כן:** התקיפה **רועשת** — כל כישלון הוא שורת כשל-אימות ביומן ה-Broker, ולכן היא
ניתנת לזיהוי מיידי ע"י מי שמנטר יומנים.

### חלק ד' — הקלה (Mitigation) — למסקנות

- **הגבלת-קצב / נעילה** על כשלי אימות (למשל `fail2ban` מעל יומן ה-mosquitto, או
  Reverse-Proxy / תוסף שמגביל ניסיונות לכל IP/משתמש).
- **סיסמאות חזקות ובעלות אנטרופיה גבוהה** — מבטלות את רשימת-המילים.
- **התראות** על פרצי כשלי-אימות (ניטור יומנים / SIEM).
- לשקול **אימות דו-כיווני ב-TLS** (תעודת-לקוח, `require_certificate true`) כך שסיסמה
  לבדה אינה מספיקה.
- **סגמנטציה של הרשת** כך שמכשירים לא-מהימנים ברשת אינם מגיעים כלל ל-8883.

### כלים

| קובץ | וקטור | השפעה |
|---|---|---|
| `credential_guess.py` | ניחוש מקוון מונחה-OSINT (Tier 0 הקשר → Tier 1 נפוצות) מול ה-CONNACK, ללא נעילה | פריצת חשבון (ברירת-מחדל owner) = פגיעה מלאה ב-C-I-A |

---

## English

### Part A — System Model (authentication-relevant)

The broker identifies clients by a username+password inside the MQTT CONNECT
(over TLS). In MQTT 3.1.1 the **CONNACK return code is client-observable**:
`0` = accepted, `4/5` = bad credentials / not authorized. So authentication
success/failure is definitively checkable client-side (unlike publish authz,
which 3.1.1 cannot confirm).

mosquitto + the Dynamic Security plugin
(infrastructure/raspberry-pi/mosquitto/config/mosquitto.conf) have **no default
failed-auth lockout, throttling, or alerting**, and no cap on CONNECT attempts.

### Part B — Attacker Model (changed vs Attacks 1–3)

On the LAN with reachability to TLS 8883 and holding the public CA, but **does
NOT hold the target's credentials** (that is the thing under attack). Does not
break TLS, is not admin, and needs no `guest` account. Goal: obtain a
high-privilege account.

**Social-engineering component:** a real attacker uses OSINT, not random brute
force. Attempt order:
- **Tier 0 — context/OSINT seeds** about this rig (`smarthome`, `pi5mqttserver`,
  `owner`, `door`/`led`/`alarm`, ...) and the target (name, org, year — supplied
  via `--name/--org/--extra`), each mangled (Caps, leet, `+123`/`!`/year, ...).
- **Tier 1 — common passwords** (built-in list).

### Part C — The Vulnerability and the Attack

**Vulnerability:** (a) the CONNACK return code acts as an authentication oracle,
and (b) there is no lockout/throttle — together they allow unlimited online
guessing. **The absence of rate-limiting is the finding**, not a promise to crack
any password. Online guessing (a full TLS handshake per attempt) only beats weak
/ guessable / context-derived passwords — so the fix is **both** rate-limiting
**and** strong passwords.

The tool captures evidence: attempt count and rate; time-to-hit and which
tier/index won; the CONNACK code distribution (to check for a **username-
enumeration oracle** — is "unknown user" answered differently from "wrong
password"?); and the headline: N attempts with no lockout.

**Honest caveat:** the attack is **loud** — every miss is an auth-failure line in
the broker log, so it is trivially detectable by anyone watching logs.

### Part D — Mitigation (for the writeup)

- **Rate-limit / lockout** failed auth (e.g. `fail2ban` over the mosquitto log,
  or a reverse-proxy / plugin that throttles per IP/user).
- **Strong, high-entropy passwords** — defeat the wordlist.
- **Alert** on bursts of auth failures (log monitoring / SIEM).
- Consider **mutual TLS** (client certificates, `require_certificate true`) so a
  password alone is insufficient.
- **Network segmentation** so untrusted LAN devices cannot even reach 8883.

### Tools

| File | Vector | Impact |
|---|---|---|
| `credential_guess.py` | OSINT-ordered online guessing (Tier 0 context → Tier 1 common) against the CONNACK oracle, no lockout | Account takeover (default owner) = full C-I-A compromise |
