"""Client for the Mosquitto Dynamic Security control topic.

Used only to read roles and ACLs. The account in DASHBOARD_DYNSEC_USERNAME/PASSWORD must be
allowed to send dynsec commands. Dynamic Security has no per-command permissions, so that
account can do everything the dynsec admin can: treat its credentials like admin credentials.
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


class DynsecNotConfigured(Exception):
    """No dynsec account is configured."""


class DynsecError(Exception):
    """The broker refused the dynsec account or did not answer."""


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
                "no response from Dynamic Security; check the dynsec account's ACLs"
            ) from exc
        return [found[correlation] for correlation in ids]


@asynccontextmanager
async def session() -> AsyncIterator[DynsecSession]:
    """Open a connection as the dynsec account, subscribed to the response topic."""
    if not settings.dynsec_username:
        raise DynsecNotConfigured(
            "set DASHBOARD_DYNSEC_USERNAME and DASHBOARD_DYNSEC_PASSWORD to enable permission lookup"
        )
    try:
        client = aiomqtt.Client(
            hostname=settings.mqtt_host,
            port=settings.mqtt_port,
            username=settings.dynsec_username,
            password=settings.dynsec_password.get_secret_value(),
            tls_context=tls_context(),
            timeout=settings.mqtt_connect_timeout,
        )
        async with client:
            await client.subscribe(RESPONSE_TOPIC)
            yield DynsecSession(client)
    except aiomqtt.MqttCodeError as exc:
        if exc.rc in (4, 5, 134, 135):
            raise DynsecError("the broker rejected the dynsec account's credentials") from exc
        raise BrokerUnavailable(str(exc)) from exc
    except (aiomqtt.MqttError, ssl.SSLError, OSError) as exc:
        raise BrokerUnavailable(str(exc)) from exc