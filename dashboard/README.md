# MQTT Lab Dashboard

Dashboard and controller for the MQTT lab. Users log in with their Mosquitto Dynamic
Security credentials; the dashboard checks them by connecting to the broker as that user
and stores no passwords.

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

Start the server and open <http://localhost:8000>. Sign in with your broker account.

- **Lab:** one widget per device (door, alarm, LED, buzzer), driven live by `/api/stream`. A widget
  you may not read shows "No access" and the topic it needs. Buttons are enabled only for command
  topics you may publish to, and disabled buttons name the missing topic. Drag widgets by their
  title bar; the layout is saved per user in the browser. The `⤢` button opens the device details:
  event log, topics and ACL result, raw payloads, and a custom publish form.
- **Broker log:** shown only to users who may read `$SYS/broker/log/#` (role `dashboard-log-reader`,
  see `scripts/dynsec-dashboard.sh`). Filter by text and level, pause, clear, export. Subscribe and
  unsubscribe lines are hidden by default.
- Devices report only when something happens (nothing is retained), so a widget shows "no data yet"
  until its first event. Command payloads match the firmware (`OPEN`, `CLOSED`, `LOCK`, `UNLOCK`,
  `ARM`, `DISARM`, `ON`, `OFF`, `BEEP`, `GET_INFO`); see `app/static/logic.js`.
- Not built yet: the admin pages (clients, roles, ACLs), state history and broker statistics.

The UI is plain HTML, CSS and ES modules in `app/static/` (no build step). It serves a strict
Content-Security-Policy (no inline script or style, no third-party origins), and everything that
comes from the broker is rendered as text, never as HTML. Permissions are loaded at login, so
reload the page after changing a user's roles on the broker.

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
| `DASHBOARD_DYNSEC_USERNAME` | empty | Dynamic Security account used to look up roles/ACLs (see below) |
| `DASHBOARD_DYNSEC_PASSWORD` | empty | Password of that account; keep it in `.env`, never commit it |
| `DASHBOARD_PERMISSIONS_CACHE_TTL` | `30` | Seconds a user's looked-up permissions are reused |
| `DASHBOARD_STREAM_KEEPALIVE` | `15` | Seconds between stream keepalives (which also re-check the session) |
| `DASHBOARD_MAX_STREAM_TOPICS` | `50` | Topic filters allowed per stream |
| `DASHBOARD_MAX_PAYLOAD_BYTES` | `4096` | Largest payload the publish endpoint accepts |

## Permissions

What a user may see or do comes from the broker, not from this repo. After login, the
dashboard asks Dynamic Security for the user's roles, groups, ACLs and the default access
(`getClient`, `getGroup`, `getRole`, `getDefaultACLAccess`) and works out whether the broker
would allow a read (subscribe + receive) or a write (publish) on a topic.

- `GET /api/permissions`: the current user's roles, groups and ACLs.
- `POST /api/permissions/check`: `{"checks": [{"access": "read|write", "topic": "..."}]}`
  returns an `allowed` flag for each pair, for showing or hiding widgets.
- `require_access("write", topic)` in `app/api/deps.py`: a dependency that returns 403 unless
  the broker would allow it.

The broker remains the enforcer; these answers are hints and early rejection only.

## Live data

Live data and commands go through the **user's own broker connection**, so the broker enforces
that user's ACLs on everything they see or send. The dashboard checks permissions first only
to give clear errors (a denied MQTT 3.1.1 publish is otherwise dropped silently).

- `GET /api/stream?topic=<filter>&topic=<filter>`: Server-Sent Events. Filters the user may
  read are subscribed; the rest are listed as `denied`. Events: `hello`
  (`{subscribed, denied}`), `message` (`{topic, payload, encoding, qos, retain, ts}`; binary
  payloads are base64) and `error` (the stream then ends). It sends `: keepalive` comments
  when idle and ends within one keepalive interval of logout. An open stream counts as
  activity, so it keeps the session alive. Example: `curl -N -b jar 'localhost:8000/api/stream?topic=smarthome/door/info'`.
  Use specific topics: with `subscribeLiteral` ACLs a wildcard subscription is not allowed.
  The live log is just another stream, `topic=$SYS/broker/log/#`, available to users whose
  role grants it (see `scripts/dynsec-dashboard.sh`, role `dashboard-log-reader`).
- `POST /api/publish` `{"topic": "...", "payload": "...", "qos": 0|1}`: publishes as the user
  (not retained). 204 on success, 403 if the broker would deny it. Wildcard and `$` topics are
  rejected.

**Sessions.** The cookie holds only an opaque session id. The session, including the user's
MQTT password, lives in server memory only (never on disk, never in the cookie) so the
dashboard can connect to the broker as that user. Logging out, restarting the server or 8 hours
without activity discards it, and a copied cookie stops working at that point.

**The dynsec account is admin-equivalent.** Dynamic Security has no per-command permissions,
so any client allowed to send dynsec commands can also create clients and change ACLs. Use a
dedicated account (not the provisioning admin), keep its credentials only in `.env`, and only
run the dashboard on machines you would trust with it. Without these settings, login still
works but the permission endpoints return 503.

## Tests

```sh
uv run pytest                          # backend and static-asset tests
node --test tests/js/logic.test.mjs    # frontend logic (needs Node 20+)
```