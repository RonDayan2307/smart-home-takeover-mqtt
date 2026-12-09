"""MQTT connections made with the logged-in admin's own credentials.

The broker enforces that account's ACLs on everything it subscribes to or publishes, so the
dashboard cannot show or send more than the admin could with any other MQTT client.
"""

import asyncio
import base64
import contextlib
import ssl
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from typing import Any

import aiomqtt

from app.config import settings
from app.mqtt.auth import BrokerUnavailable, tls_context


class CredentialsRejected(Exception):
    """The broker no longer accepts the user's username/password."""


@dataclass
class StreamMessage:
    topic: str
    payload: str
    encoding: str  # "utf-8", or "base64" for payloads that are not valid UTF-8
    qos: int
    retain: bool
    ts: float  # when the dashboard received it, seconds since the epoch

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _payload_bytes(payload: Any) -> bytes:
    if payload is None:
        return b""
    if isinstance(payload, bytes | bytearray):
        return bytes(payload)
    return str(payload).encode()


def _to_stream_message(message: aiomqtt.Message) -> StreamMessage:
    raw = _payload_bytes(message.payload)
    try:
        text, encoding = raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        text, encoding = base64.b64encode(raw).decode("ascii"), "base64"
    return StreamMessage(
        topic=message.topic.value,
        payload=text,
        encoding=encoding,
        qos=message.qos,
        retain=message.retain,
        ts=time.time(),
    )


@asynccontextmanager
async def connect(username: str, password: str) -> AsyncIterator[aiomqtt.Client]:
    """Connect to the broker over TLS as the given user."""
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
            yield client
    except aiomqtt.MqttCodeError as exc:
        if exc.rc in (4, 5, 134, 135):
            raise CredentialsRejected(str(exc)) from exc
        raise BrokerUnavailable(str(exc)) from exc
    except (aiomqtt.MqttError, ssl.SSLError, OSError) as exc:
        raise BrokerUnavailable(str(exc)) from exc


@dataclass
class Stream:
    """An open subscription: the message queue and which filters the broker accepted or refused."""

    queue: "asyncio.Queue[StreamMessage | Exception]"
    subscribed: list[str]
    denied: list[str]


@asynccontextmanager
async def open_stream(username: str, password: str, filters: list[str]) -> AsyncIterator[Stream]:
    """Subscribe to `filters` as the logged-in admin and yield a Stream.

    Filters the broker refuses (SUBACK 0x80) are listed in `denied` and not subscribed. The queue
    holds StreamMessage items. If the connection drops, an Exception is put on the queue as the
    last item. When the queue is full the oldest message is dropped.
    """
    async with connect(username, password) as client:
        subscribed: list[str] = []
        denied: list[str] = []
        for topic_filter in filters:
            granted = await client.subscribe(topic_filter)
            (denied if any(code == 128 for code in granted) else subscribed).append(topic_filter)

        queue: asyncio.Queue[StreamMessage | Exception] = asyncio.Queue(
            maxsize=settings.stream_queue_size
        )

        def put(item: StreamMessage | Exception) -> None:
            if queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            queue.put_nowait(item)

        async def pump() -> None:
            try:
                async for message in client.messages:
                    put(_to_stream_message(message))
            except aiomqtt.MqttError as exc:
                put(exc)

        task = asyncio.create_task(pump())
        try:
            yield Stream(queue, subscribed, denied)
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task


async def publish(username: str, password: str, topic: str, payload: bytes, qos: int) -> None:
    """Publish one message as the user (one short-lived connection per call)."""
    async with connect(username, password) as client:
        await client.publish(topic, payload, qos=qos)