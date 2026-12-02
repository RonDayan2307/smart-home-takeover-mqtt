import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import permissions, sessions
from app.services.permissions import Acl, Permissions

GUEST = Permissions(
    username="guest",
    roles=["guest"],
    groups=[],
    default_acl={"publishClientSend": False, "publishClientReceive": False, "subscribe": False},
    acls=[
        Acl(acltype="publishClientSend", topic="home/door/position", priority=10, allow=True),
        Acl(acltype="subscribeLiteral", topic="home/door/info", priority=10, allow=True),
        Acl(acltype="publishClientReceive", topic="home/door/info", priority=10, allow=True),
    ],
)


@pytest.fixture(autouse=True)
def _clean_state():
    permissions.invalidate()
    sessions.clear()
    yield
    permissions.invalidate()
    sessions.clear()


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


@pytest.fixture
def as_guest(monkeypatch):
    """Make the permission lookup return GUEST's permissions (the user should log in as guest)."""

    async def fake(username):
        assert username == "guest"
        return GUEST

    monkeypatch.setattr("app.api.deps.get_permissions", fake)
    return GUEST