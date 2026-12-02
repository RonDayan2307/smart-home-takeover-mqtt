import base64
from types import SimpleNamespace

import pytest

from app.mqtt.user import _to_stream_message


def fake_message(payload, topic="home/door/info", qos=1, retain=False):
    return SimpleNamespace(payload=payload, topic=SimpleNamespace(value=topic), qos=qos, retain=retain)


def test_utf8_payload():
    m = _to_stream_message(fake_message(b'{"open": true}'))
    assert (m.topic, m.payload, m.encoding, m.qos, m.retain) == (
        "home/door/info",
        '{"open": true}',
        "utf-8",
        1,
        False,
    )
    assert m.ts > 0


def test_binary_payload_is_base64():
    raw = b"\xff\xfe\x00\x01"
    m = _to_stream_message(fake_message(raw))
    assert m.encoding == "base64"
    assert base64.b64decode(m.payload) == raw


@pytest.mark.parametrize(
    ("payload", "expected"),
    [(None, ""), (bytearray(b"hi"), "hi"), ("text", "text"), (42, "42")],
)
def test_other_payload_types(payload, expected):
    assert _to_stream_message(fake_message(payload)).payload == expected


def test_retain_flag_is_passed_through():
    assert _to_stream_message(fake_message(b"x", retain=True)).retain is True