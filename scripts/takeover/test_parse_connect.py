#!/usr/bin/env python3
"""Tests for the MQTT CONNECT credential parser in open_broker_takeover.py.

Pure stdlib (unittest) so it runs without paho/scapy installed:
    python3 -m unittest test_parse_connect -v
"""
import struct
import unittest

from open_broker_takeover import parse_connect


# ── Helpers: build raw MQTT 3.1.1 CONNECT packets to feed the parser ──────
def _lp(data: bytes) -> bytes:
    """2-byte big-endian length-prefixed field (MQTT string/binary)."""
    return struct.pack("!H", len(data)) + data


def _remaining_length(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n % 128
        n //= 128
        if n > 0:
            byte |= 0x80
        out.append(byte)
        if n == 0:
            return bytes(out)


def build_connect(client_id: str, username: str | None = None,
                  password: str | None = None, will: tuple[str, str] | None = None,
                  protocol: bytes = b"MQTT", level: int = 4,
                  packet_type: int = 0x10) -> bytes:
    flags = 0x02  # clean session
    if will is not None:
        flags |= 0x04
    if password is not None:
        flags |= 0x40
    if username is not None:
        flags |= 0x80

    var_header = _lp(protocol) + bytes([level, flags]) + struct.pack("!H", 60)

    payload = _lp(client_id.encode())
    if will is not None:
        payload += _lp(will[0].encode()) + _lp(will[1].encode())
    if username is not None:
        payload += _lp(username.encode())
    if password is not None:
        payload += _lp(password.encode())

    rest = var_header + payload
    return bytes([packet_type]) + _remaining_length(len(rest)) + rest


# ── Tests ─────────────────────────────────────────────────────────────────
class ParseConnectTest(unittest.TestCase):
    def test_extracts_username_and_password(self):
        pkt = build_connect("esp32c6-door-A1B2C3", username="door", password="s3cr3t!")
        self.assertEqual(parse_connect(pkt), ("door", "s3cr3t!"))

    def test_returns_none_for_non_connect_packet(self):
        # 0x30 is a PUBLISH, not a CONNECT.
        publish = bytes([0x30]) + _remaining_length(4) + _lp(b"a/b")
        self.assertIsNone(parse_connect(publish))

    def test_username_present_but_no_password(self):
        pkt = build_connect("client-1", username="owner", password=None)
        self.assertEqual(parse_connect(pkt), ("owner", None))

    def test_skips_will_fields_before_credentials(self):
        pkt = build_connect("client-2", username="alarm", password="pw",
                            will=("smarthome/alarm/info", "offline"))
        self.assertEqual(parse_connect(pkt), ("alarm", "pw"))


if __name__ == "__main__":
    unittest.main()
