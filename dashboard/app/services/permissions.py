"""Per-user permissions, read from the broker's Dynamic Security configuration.

Nothing is hardcoded: roles, groups, ACLs and default access are fetched with dynsec
commands (getClient, getGroup, getRole, getDefaultACLAccess) and cached briefly.

The broker still enforces the real ACLs on every publish and subscribe. This module only
answers "would the broker allow this?" so the UI can show or hide widgets and the server can
reject obviously forbidden requests early.

Evaluation follows dynsec's ordering as I understand it: the client's roles by role priority,
then its groups' roles; within a role, ACLs by priority (highest first, deny before allow on a
tie); the first matching ACL of the relevant type decides, otherwise the default access applies.
"""

import time
from typing import Any, Literal

from pydantic import BaseModel

from app.config import settings
from app.mqtt import dynsec

Access = Literal["read", "write"]


class PermissionLookupError(Exception):
    """The broker answered, but not with the data we needed (e.g. unknown client)."""


class Acl(BaseModel):
    acltype: str
    topic: str
    priority: int = 0
    allow: bool


class Permissions(BaseModel):
    username: str
    roles: list[str]  # effective roles, in evaluation order (including roles via groups)
    groups: list[str]
    default_acl: dict[str, bool]
    acls: list[Acl]  # in evaluation order

    def can(self, access: Access, topic: str) -> bool:
        """Would the broker allow this user to read (subscribe + receive) or write (publish)?"""
        if access == "write":
            return self._decide(("publishClientSend",), "publishClientSend", topic)
        return self._decide(
            ("subscribeLiteral", "subscribePattern"), "subscribe", topic
        ) and self._decide(("publishClientReceive",), "publishClientReceive", topic)

    def _decide(self, acltypes: tuple[str, ...], default_key: str, topic: str) -> bool:
        for acl in self.acls:
            if acl.acltype in acltypes and self._matches(acl, topic):
                return acl.allow
        return self.default_acl.get(default_key, False)

    def _matches(self, acl: Acl, topic: str) -> bool:
        if acl.acltype.endswith("Literal"):
            return acl.topic == topic
        pattern = acl.topic
        if acl.acltype.endswith("Pattern"):
            if "%c" in pattern:
                return False  # client id is not known here
            pattern = pattern.replace("%u", self.username)
        return topic_matches(pattern, topic)


def topic_matches(topic_filter: str, topic: str) -> bool:
    """MQTT topic filter matching ('+' is one level, '#' is the rest)."""
    f_parts = topic_filter.split("/")
    t_parts = topic.split("/")
    # Per the MQTT spec, a leading wildcard never matches $-topics such as $SYS/...
    if t_parts[0].startswith("$") and f_parts[0] in ("+", "#"):
        return False
    for i, part in enumerate(f_parts):
        if part == "#":
            return True
        if i >= len(t_parts):
            return False
        if part != "+" and part != t_parts[i]:
            return False
    return len(f_parts) == len(t_parts)


def _unwrap(response: dict[str, Any], key: str) -> Any:
    if "error" in response:
        raise PermissionLookupError(f"{response.get('command', 'command')}: {response['error']}")
    try:
        return response["data"][key]
    except (KeyError, TypeError) as exc:
        raise PermissionLookupError(f"unexpected {response.get('command')} response") from exc


def _by_priority(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda e: -e.get("priority", 0))


def build_permissions(
    username: str,
    client: dict[str, Any],
    default_acls: list[dict[str, Any]],
    groups: dict[str, dict[str, Any]],
    roles: dict[str, dict[str, Any]],
) -> Permissions:
    """Turn raw dynsec data into an ordered, evaluable Permissions object."""
    ordered_roles: list[str] = []

    def add(entries: list[dict[str, Any]]) -> None:
        for entry in _by_priority(entries):
            if entry["rolename"] not in ordered_roles:
                ordered_roles.append(entry["rolename"])

    add(client.get("roles", []))
    group_entries = _by_priority(client.get("groups", []))
    for entry in group_entries:
        add(groups[entry["groupname"]].get("roles", []))

    acls: list[Acl] = []
    for rolename in ordered_roles:
        role_acls = [
            Acl(
                acltype=a["acltype"],
                topic=a["topic"],
                priority=a.get("priority", 0),
                allow=a.get("allow", True),
            )
            for a in roles[rolename].get("acls", [])
        ]
        acls.extend(sorted(role_acls, key=lambda a: (-a.priority, a.allow)))

    return Permissions(
        username=username,
        roles=ordered_roles,
        groups=[e["groupname"] for e in group_entries],
        default_acl={a["acltype"]: bool(a["allow"]) for a in default_acls},
        acls=acls,
    )


async def _fetch(username: str) -> Permissions:
    async with dynsec.session() as dyn:
        client_resp, default_resp = await dyn.send(
            [
                {"command": "getClient", "username": username},
                {"command": "getDefaultACLAccess"},
            ]
        )
        client = _unwrap(client_resp, "client")
        default_acls = _unwrap(default_resp, "acls")

        groups: dict[str, dict[str, Any]] = {}
        group_names = [g["groupname"] for g in client.get("groups", [])]
        if group_names:
            responses = await dyn.send(
                [{"command": "getGroup", "groupname": name} for name in group_names]
            )
            for name, response in zip(group_names, responses, strict=True):
                groups[name] = _unwrap(response, "group")

        role_names = {r["rolename"] for r in client.get("roles", [])}
        for group in groups.values():
            role_names.update(r["rolename"] for r in group.get("roles", []))

        roles: dict[str, dict[str, Any]] = {}
        if role_names:
            names = sorted(role_names)
            responses = await dyn.send([{"command": "getRole", "rolename": n} for n in names])
            for name, response in zip(names, responses, strict=True):
                roles[name] = _unwrap(response, "role")

    return build_permissions(username, client, default_acls, groups, roles)


_cache: dict[str, tuple[float, Permissions]] = {}


async def get_permissions(username: str) -> Permissions:
    """Return the user's permissions, asking the broker at most once per cache TTL."""
    now = time.monotonic()
    cached = _cache.get(username)
    if cached and cached[0] > now:
        return cached[1]
    permissions = await _fetch(username)
    _cache[username] = (now + settings.permissions_cache_ttl, permissions)
    return permissions


def invalidate(username: str | None = None) -> None:
    """Drop cached permissions for one user, or for everyone."""
    if username is None:
        _cache.clear()
    else:
        _cache.pop(username, None)