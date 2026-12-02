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

## Tests

```sh
uv run pytest
```