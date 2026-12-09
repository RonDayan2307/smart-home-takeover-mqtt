from contextlib import asynccontextmanager

import pytest

from app.mqtt import dynsec
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.dynsec import CONTROL_TOPIC, RESPONSE_TOPIC, DynsecAuthRejected
from app.services import audit

READS = {"listClients", "listRoles", "getClient", "getRole", "getDefaultACLAccess"}
LONG_PW = "a-long-enough-password"


def acl(acltype, topic, priority=10, allow=True):
    return {"acltype": acltype, "topic": topic, "priority": priority, "allow": allow}


class FakeBroker:
    """A small stateful stand-in for the Dynamic Security plugin."""

    def __init__(self):
        self.default = {t: False for t in ("publishClientSend", "publishClientReceive", "subscribe", "unsubscribe")}
        self.roles = {
            "dynsec-admin": [
                acl("publishClientSend", CONTROL_TOPIC),
                acl("subscribeLiteral", RESPONSE_TOPIC),
                acl("publishClientReceive", RESPONSE_TOPIC),
            ],
            "household-guest": [acl("publishClientSend", "smarthome/door/position")],
            "household-owner": [acl("publishClientSend", "smarthome/door/lock")],
        }
        self.clients = {
            "lab-admin": {"clientid": None, "disabled": False, "roles": [("dynsec-admin", 1)]},
            "guest": {"clientid": None, "disabled": False, "roles": [("household-guest", 1)]},
            "stranger": {"clientid": None, "disabled": False, "roles": []},
        }
        self.passwords = {}
        self.sent = []

    # -- helpers
    def mutations(self):
        return [c for c in self.sent if c["command"] not in READS]

    async def send(self, commands):
        results = []
        for command in commands:
            self.sent.append(command)
            results.append(self._handle(command))
        return results

    @staticmethod
    def _err(c, message):
        return {"command": c["command"], "error": message}

    @staticmethod
    def _ok(c, data=None):
        return {"command": c["command"], **({"data": data} if data is not None else {})}

    def _client_json(self, name):
        c = self.clients[name]
        out = {"username": name, "roles": [{"rolename": r, "priority": p} for r, p in c["roles"]], "groups": [], "disabled": c["disabled"]}
        if c["clientid"]:
            out["clientid"] = c["clientid"]
        return out

    def _handle(self, c):
        cmd = c["command"]
        if cmd == "listClients":
            return self._ok(c, {"totalCount": len(self.clients), "clients": sorted(self.clients)})
        if cmd == "listRoles":
            return self._ok(c, {"totalCount": len(self.roles), "roles": sorted(self.roles)})
        if cmd == "getDefaultACLAccess":
            return self._ok(c, {"acls": [{"acltype": k, "allow": v} for k, v in self.default.items()]})
        if cmd == "setDefaultACLAccess":
            for a in c["acls"]:
                self.default[a["acltype"]] = a["allow"]
            return self._ok(c)
        if cmd == "getClient":
            if c["username"] not in self.clients:
                return self._err(c, "Client not found")
            return self._ok(c, {"client": self._client_json(c["username"])})
        if cmd == "createClient":
            if c["username"] in self.clients:
                return self._err(c, "Client already exists")
            self.clients[c["username"]] = {"clientid": c.get("clientid"), "disabled": False, "roles": []}
            self.passwords[c["username"]] = c["password"]
            return self._ok(c)
        if cmd in ("deleteClient", "enableClient", "disableClient", "setClientId", "setClientPassword", "addClientRole", "removeClientRole"):
            name = c["username"]
            if name not in self.clients:
                return self._err(c, "Client not found")
            client = self.clients[name]
            if cmd == "deleteClient":
                del self.clients[name]
            elif cmd == "enableClient":
                client["disabled"] = False
            elif cmd == "disableClient":
                client["disabled"] = True
            elif cmd == "setClientId":
                client["clientid"] = c["clientid"] or None
            elif cmd == "setClientPassword":
                self.passwords[name] = c["password"]
            elif cmd == "addClientRole":
                if c["rolename"] not in self.roles:
                    return self._err(c, "Role not found")
                client["roles"].append((c["rolename"], c["priority"]))
            elif cmd == "removeClientRole":
                client["roles"] = [(r, p) for r, p in client["roles"] if r != c["rolename"]]
            return self._ok(c)
        if cmd == "getRole":
            if c["rolename"] not in self.roles:
                return self._err(c, "Role not found")
            return self._ok(c, {"role": {"rolename": c["rolename"], "acls": list(self.roles[c["rolename"]])}})
        if cmd == "createRole":
            if c["rolename"] in self.roles:
                return self._err(c, "Role already exists")
            self.roles[c["rolename"]] = []
            return self._ok(c)
        if cmd == "deleteRole":
            if c["rolename"] not in self.roles:
                return self._err(c, "Role not found")
            del self.roles[c["rolename"]]
            for client in self.clients.values():
                client["roles"] = [(r, p) for r, p in client["roles"] if r != c["rolename"]]
            return self._ok(c)
        if cmd == "addRoleACL":
            if c["rolename"] not in self.roles:
                return self._err(c, "Role not found")
            self.roles[c["rolename"]].append(acl(c["acltype"], c["topic"], c["priority"], c["allow"]))
            return self._ok(c)
        if cmd == "removeRoleACL":
            if c["rolename"] not in self.roles:
                return self._err(c, "Role not found")
            self.roles[c["rolename"]] = [
                a for a in self.roles[c["rolename"]] if (a["acltype"], a["topic"]) != (c["acltype"], c["topic"])
            ]
            return self._ok(c)
        return self._err(c, f"Unknown command {cmd}")


@pytest.fixture
def broker(monkeypatch):
    fake = FakeBroker()
    fake.sessions_opened = []

    @asynccontextmanager
    async def user_session(username, password):
        fake.sessions_opened.append((username, password))
        yield fake

    monkeypatch.setattr(dynsec, "user_session", user_session)
    return fake


@pytest.fixture
def admin(client, login, broker):
    login("lab-admin")
    return client


# ---------------------------------------------------------------- access control


def test_admin_requires_login(client):
    assert client.get("/api/admin/overview").status_code == 401


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("GET", "/api/admin/overview", None),
        ("GET", "/api/admin/audit", None),
        ("POST", "/api/admin/clients", {"username": "newuser", "password": LONG_PW}),
        ("PUT", "/api/admin/clients/stranger", {"disabled": True}),
        ("DELETE", "/api/admin/clients/stranger", None),
        ("POST", "/api/admin/roles", {"rolename": "newrole"}),
        ("PUT", "/api/admin/roles/household-guest", {"acls": []}),
        ("DELETE", "/api/admin/roles/household-guest", None),
        ("PUT", "/api/admin/default-acl", {"acls": {"subscribe": True}}),
    ],
)
def test_logged_out_requests_are_rejected_and_nothing_is_sent(client, broker, method, path, body):
    r = client.request(method, path, json=body)
    assert r.status_code == 401
    assert broker.sent == []
    assert broker.sessions_opened == []


def test_commands_run_with_the_admins_own_credentials(admin, broker):
    admin.get("/api/admin/overview")
    assert broker.sessions_opened == [("lab-admin", "x")]


# ---------------------------------------------------------------- overview


def test_overview(admin):
    body = admin.get("/api/admin/overview").json()
    assert body["me"] == "lab-admin"
    assert body["protected_clients"] == ["lab-admin"]
    assert body["protected_roles"] == ["dynsec-admin"]
    assert [c["username"] for c in body["clients"]] == ["guest", "lab-admin", "stranger"]
    guest = next(c for c in body["clients"] if c["username"] == "guest")
    assert guest["roles"] == [{"rolename": "household-guest", "priority": 1}]
    role = next(r for r in body["roles"] if r["rolename"] == "household-guest")
    assert role["clients"] == ["guest"]
    assert role["acls"] == [acl("publishClientSend", "smarthome/door/position")]
    assert body["default_acl"]["subscribe"] is False


# ---------------------------------------------------------------- clients


def test_create_client(admin, broker):
    r = admin.post(
        "/api/admin/clients",
        json={"username": "lab-tech", "password": LONG_PW, "clientid": "tech-1", "roles": [{"rolename": "household-owner", "priority": 3}], "disabled": True},
    )
    assert r.status_code == 204
    assert broker.clients["lab-tech"] == {"clientid": "tech-1", "disabled": True, "roles": [("household-owner", 3)]}
    assert broker.passwords["lab-tech"] == LONG_PW


def test_create_client_errors(admin, broker):
    pw = {"password": LONG_PW}
    assert admin.post("/api/admin/clients", json={"username": "guest", **pw}).status_code == 409
    r = admin.post("/api/admin/clients", json={"username": "newuser", **pw, "roles": [{"rolename": "nope"}]})
    assert r.status_code == 400 and "unknown role" in r.json()["detail"]
    assert "newuser" not in broker.clients  # nothing half-created
    assert admin.post("/api/admin/clients", json={"username": "x", **pw}).status_code == 422
    assert admin.post("/api/admin/clients", json={"username": "bad name!", **pw}).status_code == 422
    assert admin.post("/api/admin/clients", json={"username": "newuser", "password": "short"}).status_code == 422
    dup = {"username": "newuser", **pw, "roles": [{"rolename": "household-guest"}, {"rolename": "household-guest"}]}
    assert admin.post("/api/admin/clients", json=dup).status_code == 422


def test_update_client_roles_are_diffed(admin, broker):
    r = admin.put("/api/admin/clients/guest", json={"roles": [{"rolename": "household-owner", "priority": 2}]})
    assert r.status_code == 204
    assert broker.clients["guest"]["roles"] == [("household-owner", 2)]
    assert broker.mutations() == [
        {"command": "removeClientRole", "username": "guest", "rolename": "household-guest"},
        {"command": "addClientRole", "username": "guest", "rolename": "household-owner", "priority": 2},
    ]


def test_update_client_priority_change_and_noop(admin, broker):
    admin.put("/api/admin/clients/guest", json={"roles": [{"rolename": "household-guest", "priority": 5}]})
    assert broker.clients["guest"]["roles"] == [("household-guest", 5)]
    broker.sent.clear()
    r = admin.put("/api/admin/clients/guest", json={"roles": [{"rolename": "household-guest", "priority": 5}], "disabled": False})
    assert r.status_code == 204
    assert broker.mutations() == []  # nothing to change, nothing sent


def test_update_client_status_password_and_clientid(admin, broker):
    r = admin.put("/api/admin/clients/guest", json={"disabled": True, "password": LONG_PW, "clientid": "g-1"})
    assert r.status_code == 204
    assert broker.clients["guest"]["disabled"] is True
    assert broker.clients["guest"]["clientid"] == "g-1"
    assert broker.passwords["guest"] == LONG_PW
    admin.put("/api/admin/clients/guest", json={"disabled": False, "clientid": ""})
    assert broker.clients["guest"]["disabled"] is False
    assert broker.clients["guest"]["clientid"] is None


def test_update_client_errors(admin):
    assert admin.put("/api/admin/clients/ghost", json={"disabled": True}).status_code == 404
    r = admin.put("/api/admin/clients/guest", json={"roles": [{"rolename": "nope"}]})
    assert r.status_code == 400
    assert admin.put("/api/admin/clients/guest", json={"password": "short"}).status_code == 422


def test_cannot_lock_yourself_out(admin, broker):
    assert admin.put("/api/admin/clients/lab-admin", json={"roles": []}).status_code == 409
    assert admin.put("/api/admin/clients/lab-admin", json={"disabled": True}).status_code == 409
    assert admin.delete("/api/admin/clients/lab-admin").status_code == 409
    assert broker.mutations() == []
    # changing your own password is fine
    assert admin.put("/api/admin/clients/lab-admin", json={"password": LONG_PW}).status_code == 204


def test_delete_client(admin, broker):
    assert admin.delete("/api/admin/clients/stranger").status_code == 204
    assert "stranger" not in broker.clients
    assert admin.delete("/api/admin/clients/stranger").status_code == 404


# ---------------------------------------------------------------- roles


def test_create_role(admin, broker):
    r = admin.post(
        "/api/admin/roles",
        json={"rolename": "lab-tech", "acls": [{"acltype": "subscribeLiteral", "topic": "smarthome/door/info"}, {"acltype": "publishClientReceive", "topic": "smarthome/door/info", "priority": 5, "allow": False}]},
    )
    assert r.status_code == 204
    assert broker.roles["lab-tech"] == [
        acl("subscribeLiteral", "smarthome/door/info"),
        acl("publishClientReceive", "smarthome/door/info", priority=5, allow=False),
    ]


def test_create_role_errors(admin):
    assert admin.post("/api/admin/roles", json={"rolename": "household-guest"}).status_code == 409
    assert admin.post("/api/admin/roles", json={"rolename": "a"}).status_code == 422
    bad_type = {"rolename": "r1", "acls": [{"acltype": "everything", "topic": "a/b"}]}
    assert admin.post("/api/admin/roles", json=bad_type).status_code == 422
    dup = {"rolename": "r1", "acls": [{"acltype": "subscribeLiteral", "topic": "a/b"}, {"acltype": "subscribeLiteral", "topic": "a/b"}]}
    assert admin.post("/api/admin/roles", json=dup).status_code == 422
    assert admin.post("/api/admin/roles", json={"rolename": "r1", "acls": [{"acltype": "subscribeLiteral", "topic": ""}]}).status_code == 422


def test_update_role_adds_removes_and_changes(admin, broker):
    broker.roles["household-guest"] = [
        acl("publishClientSend", "smarthome/door/position"),
        acl("subscribeLiteral", "smarthome/door/info"),
    ]
    r = admin.put(
        "/api/admin/roles/household-guest",
        json={"acls": [
            {"acltype": "publishClientSend", "topic": "smarthome/door/position", "priority": 20, "allow": True},  # changed
            {"acltype": "subscribeLiteral", "topic": "smarthome/door/alert"},  # added (door/info removed)
        ]},
    )
    assert r.status_code == 204
    final = {(a["acltype"], a["topic"]): a for a in broker.roles["household-guest"]}
    assert set(final) == {("publishClientSend", "smarthome/door/position"), ("subscribeLiteral", "smarthome/door/alert")}
    assert final[("publishClientSend", "smarthome/door/position")]["priority"] == 20


def test_update_role_noop_sends_nothing(admin, broker):
    same = [{"acltype": "publishClientSend", "topic": "smarthome/door/position", "priority": 10, "allow": True}]
    assert admin.put("/api/admin/roles/household-guest", json={"acls": same}).status_code == 204
    assert broker.mutations() == []


def test_protected_role_can_only_grow(admin, broker):
    held = broker.roles["dynsec-admin"][:]
    assert admin.put("/api/admin/roles/dynsec-admin", json={"acls": []}).status_code == 409
    altered = [{**held[0], "allow": False}] + held[1:]
    assert admin.put("/api/admin/roles/dynsec-admin", json={"acls": altered}).status_code == 409
    assert broker.roles["dynsec-admin"] == held
    extra = [*held, acl("subscribeLiteral", "smarthome/door/info")]
    assert admin.put("/api/admin/roles/dynsec-admin", json={"acls": extra}).status_code == 204
    assert len(broker.roles["dynsec-admin"]) == 4


def test_update_missing_role(admin):
    assert admin.put("/api/admin/roles/ghost", json={"acls": []}).status_code == 404


def test_delete_role(admin, broker):
    assert admin.delete("/api/admin/roles/household-guest").status_code == 204
    assert "household-guest" not in broker.roles
    assert broker.clients["guest"]["roles"] == []
    assert admin.delete("/api/admin/roles/household-guest").status_code == 404


def test_cannot_delete_protected_roles(admin, broker):
    assert admin.delete("/api/admin/roles/dynsec-admin").status_code == 409
    assert "dynsec-admin" in broker.roles


# ---------------------------------------------------------------- default access


def test_set_default_acl(admin, broker):
    assert admin.put("/api/admin/default-acl", json={"acls": {"publishClientReceive": True}}).status_code == 204
    assert broker.default["publishClientReceive"] is True
    assert broker.default["publishClientSend"] is False
    assert admin.put("/api/admin/default-acl", json={"acls": {"everything": True}}).status_code == 422
    assert admin.put("/api/admin/default-acl", json={"acls": {}}).status_code == 422


# ---------------------------------------------------------------- audit trail


def test_changes_are_audited_without_secrets(admin):
    admin.post("/api/admin/clients", json={"username": "lab-tech", "password": LONG_PW})
    admin.put("/api/admin/clients/lab-tech", json={"password": "another-long-password", "disabled": True})
    admin.delete("/api/admin/clients/lab-tech")
    admin.delete("/api/admin/clients/ghost")  # failed: must not be recorded
    entries = admin.get("/api/admin/audit").json()
    assert [(e["action"], e["target"]) for e in entries] == [
        ("delete client", "lab-tech"),
        ("update client (disabled, password)", "lab-tech"),
        ("create client", "lab-tech"),
    ]
    assert all(e["user"] == "lab-admin" for e in entries)
    text = str(entries) + str(audit.recent())
    assert LONG_PW not in text and "another-long-password" not in text


# ---------------------------------------------------------------- failures


def test_rejected_credentials_end_the_session(client, login, broker, monkeypatch):
    @asynccontextmanager
    async def rejected(username, password):
        raise DynsecAuthRejected("the broker rejected your credentials")
        yield

    monkeypatch.setattr(dynsec, "user_session", rejected)
    login("lab-admin")
    assert client.get("/api/admin/overview").status_code == 401
    assert client.get("/api/auth/me").status_code == 401


def test_broker_unavailable(client, login, broker, monkeypatch):
    @asynccontextmanager
    async def down(username, password):
        raise BrokerUnavailable("no route")
        yield

    monkeypatch.setattr(dynsec, "user_session", down)
    login("lab-admin")
    assert client.get("/api/admin/overview").status_code == 503