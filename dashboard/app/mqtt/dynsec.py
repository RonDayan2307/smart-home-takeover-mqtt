"""Client for the Mosquitto Dynamic Security control topic.

Every session is opened with the logged-in admin's own credentials, so the broker decides what
they may do. Dynamic Security has no per-command permissions: any client that may send commands
can create clients and change ACLs, which is why only such clients may log in to the dashboard.
"""

import asyncio
import json
import ssl
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import aiomqtt

from app.config import settings
from app.mqtt.auth import BrokerUnavailable, tls_context

CONTROL_TOPIC = "$CONTROL/dynamic-security/v1"
RESPONSE_TOPIC = f"{CONTROL_TOPIC}/response"


class DynsecError(Exception):
    """The broker refused the account or did not answer."""


class DynsecAuthRejected(DynsecError):
    """The broker refused the username/password used to open a dynsec session."""


class DynsecSession:
    def __init__(self, client: aiomqtt.Client) -> None:
        self._client = client
        self._next_id = 0

    async def send(self, commands: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Send commands as one batch and return the responses in the same order."""
        ids: list[str] = []
        tagged: list[dict[str, Any]] = []
        for command in commands:
            correlation = str(self._next_id)
            self._next_id += 1
            ids.append(correlation)
            tagged.append({**command, "correlationData": correlation})
        await self._client.publish(CONTROL_TOPIC, json.dumps({"commands": tagged}))

        pending = set(ids)
        found: dict[str, dict[str, Any]] = {}
        try:
            async with asyncio.timeout(settings.mqtt_connect_timeout):
                async for message in self._client.messages:
                    try:
                        payload = json.loads(message.payload)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(payload, dict):
                        continue
                    for response in payload.get("responses", []):
                        correlation = response.get("correlationData")
                        if correlation in pending:
                            found[correlation] = response
                            pending.discard(correlation)
                    if not pending:
                        break
        except TimeoutError as exc:
            raise DynsecError(
                "no response from Dynamic Security; check the account's ACLs"
            ) from exc
        return [found[correlation] for correlation in ids]


@asynccontextmanager
async def _open(username: str, password: str, who: str) -> AsyncIterator[DynsecSession]:
    """Connect as `username`, subscribe to the response topic and yield a command session."""
    try:
        client = aiomqtt.Client(
            hostname=settings.mqtt_host,
            port=settings.mqtt_port,
            username=username,
            password=password,
            tls_context=tls_context(),
            timeout=settings.mqtt_connect_timeout,
        )
        async with client:
            granted = await client.subscribe(RESPONSE_TOPIC)
            if any(code == 128 for code in granted):  # SUBACK failure: the ACLs refuse it
                raise DynsecError("this account is not allowed to use Dynamic Security")
            yield DynsecSession(client)
    except aiomqtt.MqttCodeError as exc:
        if exc.rc in (4, 5, 134, 135):
            raise DynsecAuthRejected(f"the broker rejected {who} credentials") from exc
        raise BrokerUnavailable(str(exc)) from exc
    except (aiomqtt.MqttError, ssl.SSLError, OSError) as exc:
        raise BrokerUnavailable(str(exc)) from exc


@asynccontextmanager
async def user_session(username: str, password: str) -> AsyncIterator[DynsecSession]:
    """Open a session as the logged-in admin, so the broker decides what they may administer."""
    async with _open(username, password, "your") as dyn:
        yield dyn


async def verify_admin(username: str, password: str) -> None:
    """Check that these credentials belong to a Dynamic Security administrator.

    Sends one harmless read command over the user's own connection. Raises DynsecAuthRejected
    (wrong credentials), BrokerUnavailable (broker or TLS problem) or DynsecError (the account
    is valid but the broker does not let it use Dynamic Security).
    """
    async with user_session(username, password) as dyn:
        await dyn.send([{"command": "getDefaultACLAccess"}])