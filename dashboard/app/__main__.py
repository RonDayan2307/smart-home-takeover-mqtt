"""Run the dashboard: `uv run python -m app [--reload]`.

The host is fixed to loopback on purpose: the server speaks plain HTTP and receives users'
MQTT credentials, so it must not be reachable from the network.
"""

import sys

import uvicorn

HOST = "127.0.0.1"
PORT = 8000

if __name__ == "__main__":
    uvicorn.run("app.main:app", host=HOST, port=PORT, reload="--reload" in sys.argv)