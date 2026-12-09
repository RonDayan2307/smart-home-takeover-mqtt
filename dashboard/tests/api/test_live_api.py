import asyncio
import json
from contextlib import asynccontextmanager

import pytest

from app.config import settings
from app.mqtt import user as user_mqtt
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.user import CredentialsRejected, StreamMessage
from app.services import sessions


def parse_sse(text: str) -> list[tuple[str, dict]]:
    """Return the (event, data) pairs of a Server-Sent Events body, ignoring comments."""
    events = []
    for block in text.strip().split("\n\n"):
        lines = [line for line in block.split("\n") if not line.startswith(":")]
        if not lines:
            continue
        name = next(line[7:] for line in lines if line.startswith("event: "))
        data = next(line[6:] for line in lines if line.startswith("data: "))
        events.append((name, json.loads(data)))
    return events


def msg(topic="home/door/info", payload='{"open":true}'):
    return StreamMessage(topic=topic, payload=payload, encoding="utf-8", qos=0, retain=False, ts=1.0)


@pytest.fixture
def fake_stream(monkeypatch):
    """Replace the broker connection: yields `items`, then the stream ends via an Exception."""
    calls = []

    def install(items):
        @asynccontextmanager
        async def open_stream(username, password, filters):
            calls.append((username, password, list(filters)))
            queue = asyncio.Queue()
            for item in items:
                queue.put_nowait(item)
            yield queue

        monkeypatch.setattr(user_mqtt, "open_stream", open_stream)
        return calls

    return install


def read_stream(client, url):
    with client.stream("GET", url) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        return "".join(r.iter_text())


def test_stream_requires_login(client):
    assert client.get("/api/stream?topic=home/door/info").status_code == 401


def test_stream_requires_at_least_one_topic(client, login, as_guest):
    login("guest")
    assert client.get("/api/stream").status_code == 422


def test_stream_delivers_messages_for_allowed_topics(client, login, as_guest, fake_stream):
    calls = fake_stream([msg(), ConnectionError("lost")])
    login("guest")
    body = read_stream(client, "/api/stream?topic=home/door/info&topic=home/door/lock")
    events = parse_sse(body)
    assert events[0] == ("hello", {"subscribed": ["home/door/info"], "denied": ["home/door/lock"]})
    assert events[1][0] == "message"
    assert events[1][1]["topic"] == "home/door/info"
    assert events[1][1]["payload"] == '{"open":true}'
    assert events[-1] == ("error", {"detail": "connection to the broker was lost"})
    # Connected as the user, with their own password, to the allowed topics only.
    assert calls == [("guest", "x", ["home/door/info"])]


def test_stream_with_only_denied_topics_never_connects(client, login, as_guest, fake_stream):
    calls = fake_stream([msg()])
    login("guest")
    body = read_stream(client, "/api/stream?topic=home/door/lock")
    assert parse_sse(body) == [("hello", {"subscribed": [], "denied": ["home/door/lock"]})]
    assert calls == []


def test_stream_deduplicates_topics(client, login, as_guest, fake_stream):
    calls = fake_stream([ConnectionError("lost")])
    login("guest")
    read_stream(client, "/api/stream?topic=home/door/info&topic=home/door/info")
    assert calls[0][2] == ["home/door/info"]


@pytest.mark.parametrize("bad", ["", "a/#/b", "a/b#", "a+/b", "a/+b"])
def test_stream_rejects_invalid_filters(client, login, as_guest, bad):
    login("guest")
    assert client.get("/api/stream", params={"topic": bad}).status_code == 422


def test_stream_limits_topic_count(client, login, as_guest, monkeypatch):
    monkeypatch.setattr(settings, "max_stream_topics", 2)
    login("guest")
    r = client.get("/api/stream?topic=a&topic=b&topic=c")
    assert r.status_code == 422


def test_stream_reports_broker_unavailable(client, login, as_guest, monkeypatch):
    @asynccontextmanager
    async def down(username, password, filters):
        raise BrokerUnavailable("no route")
        yield

    monkeypatch.setattr(user_mqtt, "open_stream", down)
    login("guest")
    events = parse_sse(read_stream(client, "/api/stream?topic=home/door/info"))
    assert events[-1][0] == "error"
    assert "broker unavailable" in events[-1][1]["detail"]


def test_stream_rejected_credentials_end_the_session(client, login, as_guest, monkeypatch):
    @asynccontextmanager
    async def rejected(username, password, filters):
        raise CredentialsRejected("bad")
        yield

    monkeypatch.setattr(user_mqtt, "open_stream", rejected)
    login("guest")
    events = parse_sse(read_stream(client, "/api/stream?topic=home/door/info"))
    assert events[-1][0] == "error"
    assert client.get("/api/auth/me").status_code == 401


def test_stream_ends_after_logout(client, login, as_guest, monkeypatch):
    monkeypatch.setattr(settings, "stream_keepalive", 0.05)

    @asynccontextmanager
    async def idle(username, password, filters):
        sessions.clear()  # the user logs out (e.g. in another tab) while the stream is open
        yield asyncio.Queue()  # and nothing is ever delivered

    monkeypatch.setattr(user_mqtt, "open_stream", idle)
    login("guest")
    body = read_stream(client, "/api/stream?topic=home/door/info")
    assert [e[0] for e in parse_sse(body)] == ["hello"]


@pytest.fixture
def published(monkeypatch):
    calls = []

    async def fake(username, password, topic, payload, qos):
        calls.append((username, password, topic, payload, qos))

    monkeypatch.setattr(user_mqtt, "publish", fake)
    return calls


def test_publish_requires_login(client):
    r = client.post("/api/publish", json={"topic": "home/door/position", "payload": "open"})
    assert r.status_code == 401


def test_publish_allowed(client, login, as_guest, published):
    login("guest")
    r = client.post("/api/publish", json={"topic": "home/door/position", "payload": "open"})
    assert r.status_code == 204
    # Published as the user, with their own password; QoS 1 by default.
    assert published == [("guest", "x", "home/door/position", b"open", 1)]


def test_publish_denied_is_403_and_never_reaches_the_broker(client, login, as_guest, published):
    login("guest")
    r = client.post("/api/publish", json={"topic": "home/door/lock", "payload": "lock"})
    assert r.status_code == 403
    assert published == []


@pytest.mark.parametrize(
    "body",
    [
        {"topic": "home/#", "payload": "x"},
        {"topic": "home/+/position", "payload": "x"},
        {"topic": "$SYS/broker/log/N", "payload": "x"},
        {"topic": "", "payload": "x"},
        {"topic": "home/door/position", "payload": "x", "qos": 2},
        {"topic": "home/door/position", "payload": "x" * 5000},
    ],
)
def test_publish_validates_input(client, login, as_guest, published, body):
    login("guest")
    assert client.post("/api/publish", json=body).status_code == 422
    assert published == []


def test_publish_broker_unavailable(client, login, as_guest, monkeypatch):
    async def down(*args):
        raise BrokerUnavailable("no route")

    monkeypatch.setattr(user_mqtt, "publish", down)
    login("guest")
    r = client.post("/api/publish", json={"topic": "home/door/position", "payload": "open"})
    assert r.status_code == 503


def test_publish_rejected_credentials_logs_the_user_out(client, login, as_guest, monkeypatch):
    async def rejected(*args):
        raise CredentialsRejected("bad")

    monkeypatch.setattr(user_mqtt, "publish", rejected)
    login("guest")
    r = client.post("/api/publish", json={"topic": "home/door/position", "payload": "open"})
    assert r.status_code == 401
    assert client.get("/api/auth/me").status_code == 401