import asyncio
import json
from contextlib import asynccontextmanager

import pytest

from app.config import settings
from app.mqtt import user as user_mqtt
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.user import CredentialsRejected, Stream, StreamMessage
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
    """Replace the broker connection: yields `items`, then the stream ends via an Exception.

    Filters listed in `denied` are refused by the "broker", the rest are subscribed.
    """
    calls = []

    def install(items, denied=()):
        @asynccontextmanager
        async def open_stream(username, password, filters):
            calls.append((username, password, list(filters)))
            queue = asyncio.Queue()
            for item in items:
                queue.put_nowait(item)
            yield Stream(
                queue,
                subscribed=[f for f in filters if f not in denied],
                denied=[f for f in filters if f in denied],
            )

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


def test_stream_requires_at_least_one_topic(client, login):
    login("admin")
    assert client.get("/api/stream").status_code == 422


def test_stream_delivers_messages_and_reports_refused_topics(client, login, fake_stream):
    calls = fake_stream([msg(), ConnectionError("lost")], denied=["home/door/lock"])
    login("admin")
    body = read_stream(client, "/api/stream?topic=home/door/info&topic=home/door/lock")
    events = parse_sse(body)
    assert events[0] == ("hello", {"subscribed": ["home/door/info"], "denied": ["home/door/lock"]})
    assert events[1][0] == "message"
    assert events[1][1]["topic"] == "home/door/info"
    assert events[1][1]["payload"] == '{"open":true}'
    assert events[-1] == ("error", {"detail": "connection to the broker was lost"})
    # Connected as the admin, with their own password.
    assert calls == [("admin", "x", ["home/door/info", "home/door/lock"])]


def test_stream_with_only_refused_topics_ends_after_hello(client, login, fake_stream):
    fake_stream([msg()], denied=["home/door/lock"])
    login("admin")
    body = read_stream(client, "/api/stream?topic=home/door/lock")
    assert parse_sse(body) == [("hello", {"subscribed": [], "denied": ["home/door/lock"]})]


def test_stream_deduplicates_topics(client, login, fake_stream):
    calls = fake_stream([ConnectionError("lost")])
    login("admin")
    read_stream(client, "/api/stream?topic=home/door/info&topic=home/door/info")
    assert calls[0][2] == ["home/door/info"]


@pytest.mark.parametrize("bad", ["", "a/#/b", "a/b#", "a+/b", "a/+b"])
def test_stream_rejects_invalid_filters(client, login, bad):
    login("admin")
    assert client.get("/api/stream", params={"topic": bad}).status_code == 422


def test_stream_limits_topic_count(client, login, monkeypatch):
    monkeypatch.setattr(settings, "max_stream_topics", 2)
    login("admin")
    r = client.get("/api/stream?topic=a&topic=b&topic=c")
    assert r.status_code == 422


def test_stream_reports_broker_unavailable(client, login, monkeypatch):
    @asynccontextmanager
    async def down(username, password, filters):
        raise BrokerUnavailable("no route")
        yield

    monkeypatch.setattr(user_mqtt, "open_stream", down)
    login("admin")
    events = parse_sse(read_stream(client, "/api/stream?topic=home/door/info"))
    assert events[-1][0] == "error"
    assert "broker unavailable" in events[-1][1]["detail"]


def test_stream_rejected_credentials_end_the_session(client, login, monkeypatch):
    @asynccontextmanager
    async def rejected(username, password, filters):
        raise CredentialsRejected("bad")
        yield

    monkeypatch.setattr(user_mqtt, "open_stream", rejected)
    login("admin")
    events = parse_sse(read_stream(client, "/api/stream?topic=home/door/info"))
    assert events[-1][0] == "error"
    assert client.get("/api/auth/me").status_code == 401


def test_stream_ends_after_logout(client, login, monkeypatch):
    monkeypatch.setattr(settings, "stream_keepalive", 0.05)

    @asynccontextmanager
    async def idle(username, password, filters):
        sessions.clear()  # the admin logs out (e.g. in another tab) while the stream is open
        yield Stream(asyncio.Queue(), subscribed=list(filters), denied=[])  # nothing is delivered

    monkeypatch.setattr(user_mqtt, "open_stream", idle)
    login("admin")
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


def test_publish_sends_as_the_admin(client, login, published):
    login("admin")
    r = client.post("/api/publish", json={"topic": "home/door/position", "payload": "open"})
    assert r.status_code == 204
    # Published as the admin, with their own password; QoS 1 by default.
    assert published == [("admin", "x", "home/door/position", b"open", 1)]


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
def test_publish_validates_input(client, login, published, body):
    login("admin")
    assert client.post("/api/publish", json=body).status_code == 422
    assert published == []


def test_publish_broker_unavailable(client, login, monkeypatch):
    async def down(*args):
        raise BrokerUnavailable("no route")

    monkeypatch.setattr(user_mqtt, "publish", down)
    login("admin")
    r = client.post("/api/publish", json={"topic": "home/door/position", "payload": "open"})
    assert r.status_code == 503


def test_publish_rejected_credentials_logs_the_admin_out(client, login, monkeypatch):
    async def rejected(*args):
        raise CredentialsRejected("bad")

    monkeypatch.setattr(user_mqtt, "publish", rejected)
    login("admin")
    r = client.post("/api/publish", json={"topic": "home/door/position", "payload": "open"})
    assert r.status_code == 401
    assert client.get("/api/auth/me").status_code == 401