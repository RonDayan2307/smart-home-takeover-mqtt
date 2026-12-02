import asyncio
import ssl

import aiomqtt

from app.config import settings


class BrokerUnavailable(Exception):
    """The broker could not be reached (as opposed to rejecting the credentials)."""


def _tls_context() -> ssl.SSLContext:
    # Verifies the broker certificate and hostname against our private CA.
    return ssl.create_default_context(cafile=str(settings.mqtt_ca_file))


async def verify_credentials(username: str, password: str) -> bool:
    """Return True if the broker accepts these Dynamic Security credentials.

    Raises BrokerUnavailable if the broker can't be reached or TLS fails, so callers
    don't report a network problem as "wrong password".
    """
    if not username or not password:
        return False
    try:
        client = aiomqtt.Client(
            hostname=settings.mqtt_host,
            port=settings.mqtt_port,
            username=username,
            password=password,
            tls_context=_tls_context(),
            timeout=settings.mqtt_connect_timeout,
        )
        async with client:
            return True
    except aiomqtt.MqttCodeError as exc:
        # CONNACK refusal: bad username/password or not authorised (rc 4/5, or 134/135 in v5).
        if exc.rc in (4, 5, 134, 135):
            return False
        raise BrokerUnavailable(str(exc)) from exc
    except (aiomqtt.MqttError, ssl.SSLError, OSError, asyncio.TimeoutError) as exc:
        raise BrokerUnavailable(str(exc)) from exc