import os
import getpass
import ssl
import sys
import threading
from typing import Any, Optional

import paho.mqtt.client as mqtt


def get_password(user: str) -> str:
    """Read the guest password from $MQTT_GUEST_PASSWORD, or prompt for it if unset."""
    return os.environ.get("MQTT_GUEST_PASSWORD") or getpass.getpass(f"MQTT password for '{user}': ")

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

def preflight(hostname: str, port: int, user: str, password: str, ca_file_path: Optional[str]) -> bool:
    """Verify TLS + authentication (CONNACK) once before launching a swarm."""
    state: dict[str, Any] = {"conn": None}
    got = threading.Event()

    def on_connect(client: mqtt.Client, userdata: Any, flags: Any, reason_code: Any, properties: Any) -> None:
        state["conn"] = reason_code
        got.set()

    client = make_client(user, password, client_id=user, ca_file_path=ca_file_path)
    client.on_connect = on_connect
    try:
        client.connect(hostname, port)
    except Exception as e:
        print(f"[preflight] FAILED to connect: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        return False
    client.loop_start()
    try:
        if not got.wait(10):
            print("[preflight] no CONNACK within 10s", file=sys.stderr, flush=True)
            return False
        if state["conn"].is_failure:
            print(f"[preflight] authentication REFUSED: {state['conn']}", file=sys.stderr, flush=True)
            return False
        print(f"[preflight] authenticated OK ({state['conn']}).", file=sys.stderr, flush=True)
        return True
    finally:
        client.loop_stop()
        try:
            client.disconnect()
        except Exception:
            pass