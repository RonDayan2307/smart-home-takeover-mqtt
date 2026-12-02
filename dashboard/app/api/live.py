import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from app.api.deps import current_permissions, current_session
from app.config import settings
from app.mqtt import user as user_mqtt
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.user import CredentialsRejected
from app.services import sessions
from app.services.permissions import Permissions
from app.services.sessions import UserSession

router = APIRouter(prefix="/api", tags=["live"])


def _valid_filter(topic_filter: str) -> bool:
    """MQTT topic filter syntax: '+' is a whole level, '#' is the whole last level."""
    if not topic_filter or "\x00" in topic_filter:
        return False
    levels = topic_filter.split("/")
    for i, level in enumerate(levels):
        if "#" in level and (level != "#" or i != len(levels) - 1):
            return False
        if "+" in level and level != "+":
            return False
    return True


def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


@router.get("/stream")
async def stream(
    request: Request,
    session: Annotated[UserSession, Depends(current_session)],
    perms: Annotated[Permissions, Depends(current_permissions)],
    topic: Annotated[list[str], Query(min_length=1)],
) -> StreamingResponse:
    """Server-Sent Events: live messages for the requested topic filters.

    Only filters the user may read are subscribed, and the broker still enforces the user's ACLs
    on the connection itself. Events:
      hello    {"subscribed": [...], "denied": [...]}   once, first
      message  {"topic","payload","encoding","qos","retain","ts"}
      error    {"detail": "..."}                        then the stream ends
    Comment lines (`: keepalive`) are sent when idle. An open stream counts as activity, so it
    keeps the session alive; logging out ends it within one keepalive interval.
    """
    filters = list(dict.fromkeys(topic))  # de-duplicate, keep order
    if len(filters) > settings.max_stream_topics:
        raise HTTPException(
            status_code=422, detail=f"at most {settings.max_stream_topics} topics per stream"
        )
    bad = [f for f in filters if not _valid_filter(f)]
    if bad:
        raise HTTPException(status_code=422, detail=f"invalid topic filter: {bad[0]!r}")

    allowed = [f for f in filters if perms.can("read", f)]
    denied = [f for f in filters if f not in allowed]
    sid = request.session.get("sid")
    password = session.password.get_secret_value()

    async def events() -> AsyncIterator[str]:
        yield _sse("hello", {"subscribed": allowed, "denied": denied})
        if not allowed:
            return
        try:
            async with user_mqtt.open_stream(session.username, password, allowed) as queue:
                while True:
                    try:
                        item = await asyncio.wait_for(queue.get(), settings.stream_keepalive)
                    except TimeoutError:
                        if sessions.get(sid) is None:  # logged out or expired
                            break
                        yield ": keepalive\n\n"
                        continue
                    if isinstance(item, Exception):
                        yield _sse("error", {"detail": "connection to the broker was lost"})
                        break
                    yield _sse("message", item.as_dict())
        except CredentialsRejected:
            sessions.destroy(sid)
            yield _sse("error", {"detail": "the broker no longer accepts your credentials"})
        except BrokerUnavailable as exc:
            yield _sse("error", {"detail": f"broker unavailable: {exc}"})

    return StreamingResponse(
        events(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


class PublishRequest(BaseModel):
    topic: str = Field(min_length=1)
    payload: str = ""
    qos: Literal[0, 1] = 1

    @field_validator("topic")
    @classmethod
    def _publishable_topic(cls, value: str) -> str:
        if "+" in value or "#" in value:
            raise ValueError("topic must not contain wildcards")
        if value.startswith("$"):
            raise ValueError("topic must not start with '$'")
        if "\x00" in value:
            raise ValueError("topic must not contain NUL")
        return value

    @field_validator("payload")
    @classmethod
    def _small_payload(cls, value: str) -> str:
        if len(value.encode()) > settings.max_payload_bytes:
            raise ValueError(f"payload must be at most {settings.max_payload_bytes} bytes")
        return value


@router.post("/publish", status_code=204)
async def publish(
    body: PublishRequest,
    request: Request,
    session: Annotated[UserSession, Depends(current_session)],
    perms: Annotated[Permissions, Depends(current_permissions)],
) -> Response:
    """Publish a message as the logged-in user (not retained).

    Checked against the user's ACLs first. This is necessary: for MQTT 3.1.1 the broker silently
    drops a publish it denies instead of returning an error.
    """
    if not perms.can("write", body.topic):
        raise HTTPException(status_code=403, detail=f"Not allowed to publish to {body.topic}")
    try:
        await user_mqtt.publish(
            session.username,
            session.password.get_secret_value(),
            body.topic,
            body.payload.encode(),
            body.qos,
        )
    except CredentialsRejected as exc:
        sessions.destroy(request.session.get("sid"))
        request.session.clear()
        raise HTTPException(
            status_code=401, detail="The broker no longer accepts your credentials; log in again"
        ) from exc
    except BrokerUnavailable as exc:
        raise HTTPException(status_code=503, detail=f"Broker unavailable: {exc}") from exc
    return Response(status_code=204)