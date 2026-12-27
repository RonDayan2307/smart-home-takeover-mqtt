import os
import getpass
import ssl
import sys
import threading
from typing import Any, Optional

import paho.mqtt.client as mqtt


def get_password(user: str, env_var: str = "MQTT_GUEST_PASSWORD") -> str:
    """Read the password from the given env var, or prompt for it if unset."""
    return os.environ.get(env_var) or getpass.getpass(f"MQTT password for '{user}': ")

def make_client(user: str, password: str, client_id: str, ca_file_path: Optional[str]) -> mqtt.Client:
    """paho MQTT 3.1.1 client with auth. If ca_file is specified use also TLS"""
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                         client_id=client_id,
                         clean_session=True,
                         reconnect_on_failure=False)
    # If ca_file is specified, use TLS instead of plain text
    if ca_file_path is not None:
        client.tls_set(ca_certs=ca_file_path, cert_reqs=ssl.CERT_REQUIRED)
    client.username_pw_set(user, password)
    return client

def teardown(client: Optional[mqtt.Client]) -> None:
    """Stop the network loop and disconnect, swallowing errors (best-effort cleanup)."""
    if client is None:
        return
    try:
        client.loop_stop()
        client.disconnect()
    except Exception:
        pass

def connect(hostname: str, port: int, user: str, password: str, ca_file_path: Optional[str],
            client_id: str = "", timeout: int = 10, label: str = "connect") -> Optional[mqtt.Client]:
    """Connect (TLS if ca_file_path given) and block for CONNACK. Returns a live, connected
    client on success (caller owns it -- pass it to teardown() when done), or None on failure."""
    state: dict[str, Any] = {"rc": None}
    got = threading.Event()

    def on_connect(client: mqtt.Client, userdata: Any, flags: Any, reason_code: Any, properties: Any) -> None:
        state["rc"] = reason_code
        got.set()

    client = make_client(user, password, client_id=client_id, ca_file_path=ca_file_path)
    client.on_connect = on_connect
    try:
        client.connect(hostname, port)
    except Exception as e:
        print(f"[{label}] FAILED to connect: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return None
    client.loop_start()
    if not got.wait(timeout):
        print(f"[{label}] no CONNACK within {timeout}s", file=sys.stderr, flush=True)
        teardown(client)
        return None
    rc = state["rc"]
    if rc.is_failure:
        print(f"[{label}] authentication REFUSED: {rc}", file=sys.stderr, flush=True)
        teardown(client)
        return None
    tls = " over TLS" if ca_file_path else ""
    print(f"[{label}] authenticated to {hostname}:{port} as {user!r}{tls} ({rc}).", file=sys.stderr, flush=True)
    return client

def preflight(hostname: str, port: int, user: str, password: str, ca_file_path: Optional[str]) -> bool:
    """Verify TLS + authentication (CONNACK) once before launching a swarm."""
    client = connect(hostname, port, user, password, ca_file_path, client_id=user, label="preflight")
    teardown(client)
    return client is not None