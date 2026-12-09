# MQTT Lab Dashboard

Admin console for the MQTT lab. Only broker administrators can log in: the dashboard checks the
credentials by connecting to the broker as that account and sending one Dynamic Security command,
and refuses accounts the broker does not let administer it. It stores no passwords on disk. Regular
users do not use the dashboard; they work with their own MQTT clients, and the broker enforces
their ACLs.

## Local only

> **Run this server on your own machine and open it at `http://localhost:8000`.
> Do not bind it to a non-loopback address (`--host 0.0.0.0`, your LAN IP, etc.).**

The dashboard serves plain HTTP, and the login request carries the user's MQTT username
and password. That is safe only while the traffic never leaves your machine. Each person
who wants the dashboard runs their own instance. If you ever need remote access, put TLS
in front of it first (or use an SSH tunnel to the loopback port).

## Setup

You need Python 3.14, [uv](https://docs.astral.sh/uv/), network access to the broker on
port 8883, and the public CA certificate (`ca.crt`) that signed the broker's certificate.

```sh
uv sync
```

## Run

```sh
uv run python -m app
```

This starts uvicorn bound to `127.0.0.1:8000` (the host is fixed in `app/__main__.py`).
Add `--reload` for development: `uv run python -m app --reload`.

## Using the dashboard

Start the server and open <http://localhost:8000>. Sign in with your broker administrator account
(a client whose role lets it send Dynamic Security commands). Other accounts get "not a Dynamic
Security administrator".

- **Lab:** one widget per device (door, alarm, LED), driven live by `/api/stream`. A widget
  whose topic the broker refuses to subscribe your account to shows "No access". Buttons send
  commands as you; the broker silently drops a publish your role does not allow (MQTT 3.1.1), so
  "Sent" means sent, not delivered. Drag widgets by their title bar; the layout is saved in the
  browser. The `⤢` button opens the device details: event log, topics and subscription result, raw
  payloads, and a custom publish form.
- **Broker log:** shown only if the broker accepts your account's subscription to
  `$SYS/broker/log/#`. The `admin` role that `dynsec init` creates already allows it; a custom admin
  role needs `subscribePattern` and `publishClientReceive` on `$SYS/broker/log/#`. The broker must
  also run with `log_dest topic`. Filter by text and level, pause, clear, export. Subscribe and
  unsubscribe lines are hidden by default.
- **Admin:** manage clients (create, edit roles and priorities, enable or disable, change password
  and client id, delete), roles and their ACLs, and the default ACL access, with a list of recent
  changes. See below.
- Devices report only when something happens (nothing is retained), so a widget shows "no data yet"
  until its first event. Command payloads match the firmware (`OPEN`, `CLOSED`, `LOCK`, `UNLOCK`,
  `ARM`, `DISARM`, `ON`, `OFF`, `GET_INFO`); see `app/static/logic.js`.
- Not built yet: group management, state history and broker statistics.

### Administration

Admin changes (`/api/admin/*`) run dynsec commands over **your own** broker connection, so the broker
decides who may do what; there is no dashboard service account. The dashboard adds safety rails so
an admin cannot lock themselves out:

- you cannot delete your own client, disable it, or change its roles (you can change your password);
- a role you hold cannot be deleted, and its ACLs can be added to but not removed or altered.

To be an admin, a client needs a role that allows `publishClientSend` on
`$CONTROL/dynamic-security/v1` and `subscribeLiteral` + `publishClientReceive` on
`$CONTROL/dynamic-security/v1/response` (the role `dynsec init` creates, or one made with
`mosquitto_ctrl`). Give such a role to a dedicated human admin client and log in as that. Do not use
the provisioning admin from a day-to-day dashboard session. Dynamic Security has no per-command
permissions, so anyone with that role can create clients and change ACLs. Changes are logged to
stderr as `AUDIT` lines and listed in the Admin tab; that list is memory-only and lost on restart.

The UI is plain HTML, CSS and ES modules in `app/static/` (no build step). It serves a strict
Content-Security-Policy (no inline script or style, no third-party origins), and everything that
comes from the broker is rendered as text, never as HTML.

## Configuration

Settings are read from `DASHBOARD_*` environment variables or a `.env` file in this
directory.

| Variable | Default | Meaning |
|---|---|---|
| `DASHBOARD_MQTT_HOST` | `pi5mqttserver.local` | Broker hostname (must match the certificate SAN) |
| `DASHBOARD_MQTT_PORT` | `8883` | Broker TLS port |
| `DASHBOARD_MQTT_CA_FILE` | `~/mqtt-ca/ca.crt` | CA certificate used to verify the broker |
| `DASHBOARD_SESSION_SECRET` | random per start | Signs the session cookie; set it to keep logins across restarts |
| `DASHBOARD_SESSION_MAX_AGE` | `28800` | Session lifetime in seconds |
| `DASHBOARD_STREAM_KEEPALIVE` | `15` | Seconds between stream keepalives (which also re-check the session) |
| `DASHBOARD_MAX_STREAM_TOPICS` | `50` | Topic filters allowed per stream |
| `DASHBOARD_MAX_PAYLOAD_BYTES` | `4096` | Largest payload the publish endpoint accepts |

## Live data

Live data and commands go through **your own broker connection**, so the broker enforces your
ACLs on everything you see or send.

- `GET /api/stream?topic=<filter>&topic=<filter>`: Server-Sent Events. Filters the broker accepts
  are subscribed; the ones it refuses are listed as `denied`. Events: `hello`
  (`{subscribed, denied}`), `message` (`{topic, payload, encoding, qos, retain, ts}`; binary
  payloads are base64) and `error` (the stream then ends). It sends `: keepalive` comments
  when idle and ends within one keepalive interval of logout. An open stream counts as
  activity, so it keeps the session alive. Example: `curl -N -b jar 'localhost:8000/api/stream?topic=smarthome/door/info'`.
  Use specific topics: with `subscribeLiteral` ACLs a wildcard subscription is not allowed.
  The live log is just another stream, `topic=$SYS/broker/log/#`, available to accounts whose
  role grants it (the default `admin` role does).
- `POST /api/publish` `{"topic": "...", "payload": "...", "qos": 0|1}`: publishes as you
  (not retained). 204 means the message was sent; the broker drops it silently if your role
  does not allow it. Wildcard and `$` topics are rejected.

**Sessions.** The cookie holds only an opaque session id. The session, including the admin's
MQTT password, lives in server memory only (never on disk, never in the cookie) so the
dashboard can connect to the broker as that account. Logging out, restarting the server or 8 hours
without activity discards it, and a copied cookie stops working at that point.

## Tests

```sh
uv run pytest                          # backend and static-asset tests
node --test tests/js/logic.test.mjs    # frontend logic (needs Node 20+)
```