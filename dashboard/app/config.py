import secrets
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Dashboard settings. Override with DASHBOARD_* env vars or a local .env file."""

    model_config = SettingsConfigDict(env_prefix="DASHBOARD_", env_file=".env", extra="ignore")

    mqtt_host: str = "pi5mqttserver.local"
    mqtt_port: int = 8883
    # Public CA certificate that signed the broker's server certificate.
    mqtt_ca_file: Path = Path.home() / "mqtt-ca" / "ca.crt"
    mqtt_connect_timeout: float = 5.0

    # Session cookie is signed with this secret. By default a random one is generated at
    # startup, so restarting the server logs everyone out. Set DASHBOARD_SESSION_SECRET
    # to keep sessions across restarts.
    session_secret: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    session_max_age: int = 8 * 60 * 60  # 8 hours in seconds

    # Account used only to read roles/ACLs through Dynamic Security. Dynsec has no
    # per-command permissions, so this account can do everything the dynsec admin can:
    # treat it like admin credentials. Use a dedicated account (not the provisioning
    # admin), keep it in .env, and only run the dashboard on machines you trust with it.
    dynsec_username: str = ""
    dynsec_password: SecretStr = SecretStr("")
    # How long a user's looked-up permissions are reused before asking the broker again.
    permissions_cache_ttl: float = 30.0

    # Live stream (Server-Sent Events) and publish limits.
    stream_keepalive: float = 15.0  # seconds between keepalives, which also re-check the session
    stream_queue_size: int = 1000  # messages buffered per stream; the oldest are dropped beyond this
    max_stream_topics: int = 50  # topic filters per stream
    max_payload_bytes: int = 4096  # largest payload the publish endpoint accepts


settings = Settings()