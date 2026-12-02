import asyncio
from contextlib import asynccontextmanager

import pytest

from app.config import settings
from app.mqtt import dynsec
from app.services import permissions
from app.services.permissions import PermissionLookupError, get_permissions, topic_matches

ALL_DENY = [
    {"acltype": t, "allow": False}
    for t in ("publishClientSend", "publishClientReceive", "subscribe", "unsubscribe")
]


def acl(acltype, topic, allow=True, priority=10):
    return {"acltype": acltype, "topic": topic, "allow": allow, "priority": priority}


def read_acls(topic, **kw):
    """The pair of ACLs a role needs so a client can subscribe to and receive a topic."""
    return [acl("subscribeLiteral", topic, **kw), acl("publishClientReceive", topic, **kw)]


STATE = {
    "default_acls": ALL_DENY,
    "clients": {
        "owner": {"username": "owner", "roles": [{"rolename": "owner", "priority": 1}]},
        "viewer": {"username": "viewer", "roles": [{"rolename": "viewer", "priority": 1}]},
        "guest": {"username": "guest", "roles": [{"rolename": "guest", "priority": 1}]},
        "stranger": {"username": "stranger"},
        "denied": {"username": "denied", "roles": [{"rolename": "broad", "priority": 1}]},
        "grouped": {"username": "grouped", "groups": [{"groupname": "family", "priority": 1}]},
        "pattern": {"username": "pattern", "roles": [{"rolename": "own-topics", "priority": 1}]},
        "subonly": {"username": "subonly", "roles": [{"rolename": "subonly", "priority": 1}]},
    },
    "groups": {"family": {"groupname": "family", "roles": [{"rolename": "viewer", "priority": 1}]}},
    "roles": {
        "viewer": {"rolename": "viewer", "acls": read_acls("home/door/info") + read_acls("home/door/alert")},
        "guest": {
            "rolename": "guest",
            "acls": [acl("publishClientSend", "home/door/position")] + read_acls("home/door/info"),
        },
        "owner": {
            "rolename": "owner",
            "acls": read_acls("home/door/info")
            + [acl("publishClientSend", "home/door/position"), acl("publishClientSend", "home/door/lock")],
        },
        # allow everything under home/, but explicitly deny the lock at a higher priority
        "broad": {
            "rolename": "broad",
            "acls": [
                acl("publishClientSend", "home/#", priority=1),
                acl("publishClientSend", "home/door/lock", allow=False, priority=10),
            ],
        },
        "own-topics": {
            "rolename": "own-topics",
            "acls": [
                acl("subscribePattern", "users/%u/#"),
                acl("publishClientReceive", "users/+/#", priority=5),
            ],
        },
        "subonly": {"rolename": "subonly", "acls": [acl("subscribeLiteral", "home/door/info")]},
    },
}


class FakeDyn:
    """Answers dynsec commands from STATE the way the broker would."""

    def __init__(self):
        self.batches = []

    async def send(self, commands):
        self.batches.append(commands)
        return [self._answer(c) for c in commands]

    def _answer(self, c):
        command = c["command"]
        if command == "getDefaultACLAccess":
            return {"command": command, "data": {"acls": STATE["default_acls"]}}
        table, key, field = {
            "getClient": ("clients", "client", "username"),
            "getGroup": ("groups", "group", "groupname"),
            "getRole": ("roles", "role", "rolename"),
        }[command]
        found = STATE[table].get(c[field])
        if found is None:
            return {"command": command, "error": f"{key.capitalize()} not found"}
        return {"command": command, "data": {key: found}}


@pytest.fixture
def fake_dyn(monkeypatch):
    fake = FakeDyn()
    opened = []

    @asynccontextmanager
    async def session():
        opened.append(1)
        yield fake

    monkeypatch.setattr(dynsec, "session", session)
    fake.opened = opened
    return fake


def perms(username):
    return asyncio.run(get_permissions(username))


def test_owner_can_command_and_read(fake_dyn):
    p = perms("owner")
    assert p.can("write", "home/door/lock")
    assert p.can("write", "home/door/position")
    assert p.can("read", "home/door/info")
    assert not p.can("read", "home/door/alert")  # not granted: default deny
    assert not p.can("write", "home/alarm/actions")


def test_viewer_is_read_only(fake_dyn):
    p = perms("viewer")
    assert p.can("read", "home/door/alert")
    assert not p.can("write", "home/door/position")


def test_guest_can_open_but_not_lock(fake_dyn):
    p = perms("guest")
    assert p.can("write", "home/door/position")
    assert not p.can("write", "home/door/lock")
    assert p.can("read", "home/door/info")
    assert not p.can("read", "home/door/alert")


def test_client_without_roles_can_do_nothing(fake_dyn):
    p = perms("stranger")
    assert p.roles == []
    assert not p.can("read", "home/door/info")
    assert not p.can("write", "home/door/position")


def test_higher_priority_deny_beats_allow(fake_dyn):
    p = perms("denied")
    assert p.can("write", "home/door/position")
    assert not p.can("write", "home/door/lock")


def test_group_roles_apply(fake_dyn):
    p = perms("grouped")
    assert p.groups == ["family"]
    assert p.roles == ["viewer"]
    assert p.can("read", "home/door/alert")


def test_read_needs_both_subscribe_and_receive(fake_dyn):
    p = perms("subonly")
    assert not p.can("read", "home/door/info")


def test_pattern_acl_substitutes_username(fake_dyn):
    p = perms("pattern")
    assert p.can("read", "users/pattern/data")
    assert not p.can("read", "users/someone-else/data")


def test_default_access_applies_when_no_acl_matches(fake_dyn, monkeypatch):
    monkeypatch.setitem(
        STATE, "default_acls", [{"acltype": "publishClientSend", "allow": True}]
    )
    assert perms("stranger").can("write", "anything/at/all")


def test_unknown_client_raises(fake_dyn):
    with pytest.raises(PermissionLookupError, match="Client not found"):
        perms("nobody")


def test_lookup_batches_commands(fake_dyn):
    perms("grouped")
    # getClient + getDefaultACLAccess, then getGroup, then getRole
    assert [[c["command"] for c in b] for b in fake_dyn.batches] == [
        ["getClient", "getDefaultACLAccess"],
        ["getGroup"],
        ["getRole"],
    ]


def test_results_are_cached_until_invalidated(fake_dyn):
    perms("owner")
    perms("owner")
    assert len(fake_dyn.opened) == 1
    permissions.invalidate("owner")
    perms("owner")
    assert len(fake_dyn.opened) == 2


def test_cache_expires(fake_dyn, monkeypatch):
    monkeypatch.setattr(settings, "permissions_cache_ttl", 0.0)
    perms("owner")
    perms("owner")
    assert len(fake_dyn.opened) == 2


def test_not_configured(monkeypatch):
    monkeypatch.setattr(settings, "dynsec_username", "")

    async def enter():
        async with dynsec.session():
            pass

    with pytest.raises(dynsec.DynsecNotConfigured):
        asyncio.run(enter())


@pytest.mark.parametrize(
    ("topic_filter", "topic", "expected"),
    [
        ("a/b", "a/b", True),
        ("a/b", "a/c", False),
        ("a/+", "a/b", True),
        ("a/+", "a/b/c", False),
        ("a/#", "a/b/c", True),
        ("a/#", "a", True),
        ("#", "a/b", True),
        ("a/b/c", "a/b", False),
        ("#", "$SYS/broker/log/E", False),
        ("+/broker", "$SYS/broker", False),
        ("$SYS/#", "$SYS/broker/log/E", True),
    ],
)
def test_topic_matches(topic_filter, topic, expected):
    assert topic_matches(topic_filter, topic) is expected