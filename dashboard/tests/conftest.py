import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import permissions


@pytest.fixture(autouse=True)
def _clear_permission_cache():
    permissions.invalidate()
    yield
    permissions.invalidate()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def login(client, monkeypatch):
    """Log `client` in as any username, with the broker's answer mocked to 'accepted'."""

    async def accept(username, password):
        return True

    monkeypatch.setattr("app.api.auth.verify_credentials", accept)

    def do_login(username: str = "yoav") -> None:
        r = client.post("/api/auth/login", json={"username": username, "password": "x"})
        assert r.status_code == 200

    return do_login