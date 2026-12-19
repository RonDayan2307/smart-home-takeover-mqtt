# Social / authentication attack (Attack 4 — הנדסה חברתית / אימות)

> **LAB USE ONLY.** ניחוש מקוון של פרטי-הזדהות מול ה-Broker **שלך**, מונחה-OSINT.
> המודל המלא: [`MODEL.md`](MODEL.md).

## עברית

מנצל שתי עובדות: קוד ה-CONNACK ב-MQTT 3.1.1 גלוי ללקוח (Oracle לאימות), ול-mosquitto
אין נעילה/האטה על כשלי-אימות. לכן ניתן לנחש סיסמה מקוונת ללא הגבלה — ברירת-המחדל היא
תקיפת `household-owner`. הסדר הוא **הנדסה חברתית**: קודם זרעי-הקשר/OSINT (ממונגלים),
ואז סיסמאות נפוצות.

**דרישות מוקדמות:** Python 3 עם `paho-mqtt`; תעודת CA ב-`~/mqtt-ca/ca.crt`; נגישות
ל-`8883`. **אין צורך בסיסמה** — הכלי מנחש. MQTT 3.1.1.

**בטיחות:** דורש `--confirm` (אישור שזו בדיקה מורשית של ה-Broker שלך). עוצר בהצלחה
הראשונה ואינו עושה דבר עם החשבון מעבר להוכחת-גישה. הסיסמה שנמצאה מודפסת למסך בלבד
(אלא אם נמסר `--out`). התקיפה **רועשת** — ניתנת לזיהוי מיידי מהיומן.

| קובץ | וקטור | דגלים עיקריים |
|---|---|---|
| `credential_guess.py` | ניחוש מקוון מונחה-OSINT מול ה-CONNACK (ללא נעילה) | `--user --name --org --extra --workers --max --out --confirm` |

## English

Exploits two facts: the MQTT 3.1.1 CONNACK code is client-observable (an auth
oracle), and mosquitto has no failed-auth lockout/throttle. So a password can be
guessed online without limit — the default target is `household-owner`. Ordering
is **social-engineered**: context/OSINT seeds (mangled) first, then common
passwords.

**Prerequisites:** Python 3 with `paho-mqtt`; CA cert at `~/mqtt-ca/ca.crt`;
reachability to `8883`. **No password needed** — the tool guesses. MQTT 3.1.1.

```bash
# target the owner with lab-context seeds + your OSINT seeds
python3 credential_guess.py --user household-owner --name ron --org bgu --confirm

# more breadth / concurrency, save a hit to a file
python3 credential_guess.py --user guest --workers 6 --max 800 --out found.txt --confirm
```

**Safety:** requires `--confirm` (you assert this is authorised testing of your
own broker). Stops on the first success and does nothing with the account beyond
proving access. A found password is printed to the terminal only unless `--out`
is given. The attack is **loud** — every miss is an auth-failure line in the
broker log, so it is trivially detectable by log monitoring (which is itself a
mitigation). See [`MODEL.md`](MODEL.md) for the attacker model, the username-
enumeration check, and mitigations (rate-limiting/lockout, strong passwords,
auth-failure alerting, mutual TLS, network segmentation).

---

**Attack suite (C-I-A + auth):** [availability](../availability/README.md) · [confidentiality](../confidentiality/README.md) · [integrity](../integrity/README.md) · [social](../social/README.md). Full system model: [availability/MODEL.md](../availability/MODEL.md).
