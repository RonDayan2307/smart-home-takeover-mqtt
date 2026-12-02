import secrets
from pathlib import Path

from pydantic import Field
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


settings = Settings()