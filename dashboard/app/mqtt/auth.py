import ssl

from app.config import settings


class BrokerUnavailable(Exception):
    """The broker could not be reached (as opposed to rejecting the credentials)."""


def tls_context() -> ssl.SSLContext:
    # Verifies the broker certificate and hostname against our private CA.
    return ssl.create_default_context(cafile=str(settings.mqtt_ca_file))