import pytest
from fastapi import HTTPException

from app.api.deps import require_access
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.dynsec import DynsecNotConfigured
from app.services.permissions import Acl, PermissionLookupError, Permissions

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


@pytest.fixture
def as_guest(monkeypatch):
    async def fake(username):
        assert username == "guest"
        return GUEST

    monkeypatch.setattr("app.api.deps.get_permissions", fake)


def test_permissions_require_login(client):
    assert client.get("/api/permissions").status_code == 401
    assert client.post("/api/permissions/check", json={"checks": []}).status_code == 401


def test_get_permissions(client, login, as_guest):
    login("guest")
    r = client.get("/api/permissions")
    assert r.status_code == 200
    body = r.json()
    assert body["username"] == "guest"
    assert body["roles"] == ["guest"]
    assert {"acltype": "publishClientSend", "topic": "home/door/position", "priority": 10, "allow": True} in body["acls"]


def test_check(client, login, as_guest):
    login("guest")
    r = client.post(
        "/api/permissions/check",
        json={
            "checks": [
                {"access": "write", "topic": "home/door/position"},
                {"access": "write", "topic": "home/door/lock"},
                {"access": "read", "topic": "home/door/info"},
            ]
        },
    )
    assert r.status_code == 200
    assert [c["allowed"] for c in r.json()] == [True, False, True]


def test_check_rejects_wildcards_and_oversized_batches(client, login, as_guest):
    login("guest")
    r = client.post("/api/permissions/check", json={"checks": [{"access": "read", "topic": "home/#"}]})
    assert r.status_code == 422
    many = [{"access": "read", "topic": "home/door/info"}] * 101
    assert client.post("/api/permissions/check", json={"checks": many}).status_code == 422


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (DynsecNotConfigured("not configured"), 503),
        (BrokerUnavailable("down"), 503),
        (PermissionLookupError("Client not found"), 502),
    ],
)
def test_lookup_failures_map_to_http_errors(client, login, monkeypatch, error, status):
    async def boom(username):
        raise error

    monkeypatch.setattr("app.api.deps.get_permissions", boom)
    login("guest")
    assert client.get("/api/permissions").status_code == status


def test_require_access_allows_and_forbids():
    allow = require_access("write", "home/door/position")
    assert allow(GUEST) is GUEST
    deny = require_access("write", "home/door/lock")
    with pytest.raises(HTTPException) as exc:
        deny(GUEST)
    assert exc.value.status_code == 403