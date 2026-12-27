import struct
from typing import Optional, Tuple

Creds = Tuple[Optional[str], Optional[str]]  # (username, password)


def _read_field(buf: bytes, i: int) -> Tuple[bytes, int]:
    """Read a 2-byte length-prefixed field; return (data, next_index)."""
    (length,) = struct.unpack_from("!H", buf, i)
    start = i + 2
    end = start + length
    if end > len(buf):
        raise ValueError("length-prefixed field runs past end of buffer")
    return buf[start:end], end

def _decode_remaining_length(buf: bytes, i: int) -> Tuple[int, int]:
    """Decode the MQTT variable-length 'Remaining Length'; return (value, next_index)."""
    multiplier = 1
    value = 0
    while True:
        b = buf[i]
        i += 1
        value += (b & 0x7F) * multiplier
        if (b & 0x80) == 0:
            return value, i
        multiplier *= 128
        if multiplier > 128 ** 3:
            raise ValueError("malformed Remaining Length")

def parse_connect(payload: bytes) -> Optional[Creds]:
    """Extract (username, password) from a raw MQTT 3.1/3.1.1 CONNECT packet.

    Returns None if `payload` is not a CONNECT packet or is malformed. Either
    element of the tuple may be None if that field is absent. Strings are
    UTF-8 decoded (errors replaced) which is fine for the lab's ASCII creds.
    """
    try:
        if len(payload) < 2 or (payload[0] >> 4) != 1:  # 1 == CONNECT
            return None
        _, i = _decode_remaining_length(payload, 1)
        _protocol, i = _read_field(payload, i)          # "MQTT" / "MQIsdp"
        _level = payload[i]
        flags = payload[i + 1]
        i += 2
        i += 2                                           # keep-alive
        _client_id, i = _read_field(payload, i)          # payload: client id
        if flags & 0x04:                                 # will flag
            _, i = _read_field(payload, i)               # will topic
            _, i = _read_field(payload, i)               # will message
        username = password = None
        if flags & 0x80:                                 # username flag
            raw, i = _read_field(payload, i)
            username = raw.decode("utf-8", "replace")
        if flags & 0x40:                                 # password flag
            raw, i = _read_field(payload, i)
            password = raw.decode("utf-8", "replace")
        return username, password
    except (IndexError, ValueError, struct.error):
        return None
