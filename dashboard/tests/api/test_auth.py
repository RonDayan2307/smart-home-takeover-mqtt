import base64
import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.dynsec import DynsecAuthRejected, DynsecError

CREDS = {"username": "yoav", "password": "s3cret-pw"}


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def broker_accepts(monkeypatch):
    async def fake(username, password):
        if (username, password) != (CREDS["username"], CREDS["password"]):
            raise DynsecAuthRejected("bad credentials")

    monkeypatch.setattr("app.api.auth.verify_admin", fake)


def test_me_requires_login(client):
    assert client.get("/api/auth/me").status_code == 401


def test_login_success_sets_session(client, broker_accepts):
    r = client.post("/api/auth/login", json=CREDS)
    assert r.status_code == 200
    assert r.json() == {"username": "yoav"}
    assert client.get("/api/auth/me").json() == {"username": "yoav"}


def test_login_wrong_password(client, broker_accepts):
    r = client.post("/api/auth/login", json={**CREDS, "password": "nope"})
    assert r.status_code == 401
    assert client.get("/api/auth/me").status_code == 401


def test_login_empty_credentials_never_reach_the_broker(client, monkeypatch):
    async def boom(username, password):
        raise AssertionError("the broker must not be contacted")

    monkeypatch.setattr("app.api.auth.verify_admin", boom)
    assert client.post("/api/auth/login", json={"username": "", "password": "x"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "yoav", "password": ""}).status_code == 401


def test_login_refuses_accounts_that_are_not_dynsec_admins(client, monkeypatch):
    async def not_admin(username, password):
        raise DynsecError("this account is not allowed to use Dynamic Security")

    monkeypatch.setattr("app.api.auth.verify_admin", not_admin)
    r = client.post("/api/auth/login", json=CREDS)
    assert r.status_code == 403
    assert client.get("/api/auth/me").status_code == 401  # no session was created


def test_login_broker_unavailable(client, monkeypatch):
    async def down(username, password):
        raise BrokerUnavailable("boom")

    monkeypatch.setattr("app.api.auth.verify_admin", down)
    r = client.post("/api/auth/login", json=CREDS)
    assert r.status_code == 503
    assert client.get("/api/auth/me").status_code == 401


def test_logout_clears_session(client, broker_accepts):
    client.post("/api/auth/login", json=CREDS)
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/auth/me").status_code == 401


def test_cookie_flags_and_contents(client, broker_accepts):
    r = client.post("/api/auth/login", json=CREDS)
    set_cookie = r.headers["set-cookie"].lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie
    # Payload is base64 JSON before the first '.', readable but holds only an opaque session id.
    payload = client.cookies["session"].split(".")[0]
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert list(data) == ["sid"]
    assert CREDS["password"] not in client.cookies["session"]
    assert CREDS["username"] not in json.dumps(data)


def test_logout_revokes_the_session_server_side(client, broker_accepts):
    client.post("/api/auth/login", json=CREDS)
    stolen = client.cookies["session"]
    client.post("/api/auth/logout")
    # Replaying the old, still correctly signed cookie must not work any more.
    client.cookies.set("session", stolen)
    assert client.get("/api/auth/me").status_code == 401


def test_idle_session_expires(client, broker_accepts):
    from app.services import sessions

    client.post("/api/auth/login", json=CREDS)
    for s in sessions._sessions.values():
        s.last_seen -= 10**6
    assert client.get("/api/auth/me").status_code == 401


def test_tampered_cookie_rejected(client, broker_accepts):
    client.post("/api/auth/login", json=CREDS)
    value = client.cookies["session"]
    forged = base64.b64encode(json.dumps({"username": "admin"}).encode()).decode()
    client.cookies.set("session", forged + "." + value.split(".", 1)[1])
    assert client.get("/api/auth/me").status_code == 401