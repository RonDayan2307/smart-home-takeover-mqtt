import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import audit, sessions


@pytest.fixture(autouse=True)
def _clean_state():
    sessions.clear()
    audit.clear()
    yield
    sessions.clear()
    audit.clear()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def login(client, monkeypatch):
    """Log `client` in as any username, with the broker's answer mocked to 'is an admin'."""

    async def accept(username, password):
        return None

    monkeypatch.setattr("app.api.auth.verify_admin", accept)

    def do_login(username: str = "yoav") -> None:
        r = client.post("/api/auth/login", json={"username": username, "password": "x"})
        assert r.status_code == 200

    return do_login