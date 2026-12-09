"""Dynamic Security administration: clients, roles, ACLs and default access.

Every function takes a session object with `async send(commands) -> responses` (see
app.mqtt.dynsec.DynsecSession), so the logic can be tested without a broker. The sessions are
opened with the *logged-in admin's own credentials*, so the broker decides who may administer it;
the checks in this module only add safety rails against locking yourself or the dashboard out.

Protected, and refused by these functions:
  * deleting, disabling, or changing the roles of your own client;
  * deleting a role you hold, or removing/altering its ACLs.
"""

from typing import Any, Protocol


class Dyn(Protocol):
    async def send(self, commands: list[dict[str, Any]]) -> list[dict[str, Any]]: ...


class AdminError(Exception):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# ---------------------------------------------------------------- response handling


def _fail(response: dict[str, Any]) -> None:
    message = str(response.get("error", "unknown error"))
    lowered = message.lower()
    status = 409 if "already exists" in lowered else 404 if "not found" in lowered else 400
    raise AdminError(status, f"{response.get('command', 'command')}: {message}")


def _ok(responses: list[dict[str, Any]]) -> None:
    """Raise for the first failed command in a batch."""
    for response in responses:
        if "error" in response:
            _fail(response)


def _data(response: dict[str, Any], key: str) -> Any:
    if "error" in response:
        _fail(response)
    try:
        return response["data"][key]
    except (KeyError, TypeError) as exc:
        raise AdminError(502, f"unexpected {response.get('command')} response") from exc


def _names(items: list[Any], key: str) -> list[str]:
    return [item if isinstance(item, str) else item[key] for item in items]


def _client(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "username": raw["username"],
        "clientid": raw.get("clientid") or None,
        "disabled": bool(raw.get("disabled", False)),
        "roles": [
            {"rolename": r["rolename"], "priority": r.get("priority", 0)} for r in raw.get("roles", [])
        ],
        "groups": [g["groupname"] for g in raw.get("groups", [])],
    }


def _role(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "rolename": raw["rolename"],
        "acls": [
            {
                "acltype": a["acltype"],
                "topic": a["topic"],
                "priority": a.get("priority", 0),
                "allow": bool(a.get("allow", True)),
            }
            for a in raw.get("acls", [])
        ],
    }


def _list(command: str) -> dict[str, Any]:
    return {"command": command, "verbose": False, "count": -1, "offset": 0}


# ---------------------------------------------------------------- protection


async def _my_roles(dyn: Dyn, me: str) -> set[str]:
    """Names of the roles the logged-in admin holds (these are protected)."""
    [response] = await dyn.send([{"command": "getClient", "username": me}])
    if "error" in response:
        return set()
    return {r["rolename"] for r in response["data"]["client"].get("roles", [])}


async def _existing_roles(dyn: Dyn) -> set[str]:
    [response] = await dyn.send([_list("listRoles")])
    return set(_names(_data(response, "roles"), "rolename"))


# ---------------------------------------------------------------- overview


async def overview(dyn: Dyn, me: str) -> dict[str, Any]:
    clients_r, roles_r, default_r = await dyn.send(
        [_list("listClients"), _list("listRoles"), {"command": "getDefaultACLAccess"}]
    )
    client_names = _names(_data(clients_r, "clients"), "username")
    role_names = _names(_data(roles_r, "roles"), "rolename")
    default_acl = {a["acltype"]: bool(a["allow"]) for a in _data(default_r, "acls")}

    commands = [{"command": "getClient", "username": n} for n in client_names]
    commands += [{"command": "getRole", "rolename": n} for n in role_names]
    responses = await dyn.send(commands) if commands else []

    clients = sorted(
        (_client(_data(r, "client")) for r in responses[: len(client_names)]),
        key=lambda c: c["username"],
    )
    roles = sorted(
        (_role(_data(r, "role")) for r in responses[len(client_names) :]), key=lambda r: r["rolename"]
    )
    for role in roles:
        role["clients"] = [c["username"] for c in clients if any(r["rolename"] == role["rolename"] for r in c["roles"])]

    protected_roles = {r["rolename"] for c in clients if c["username"] == me for r in c["roles"]}
    return {
        "me": me,
        "protected_clients": [me],
        "protected_roles": sorted(protected_roles),
        "clients": clients,
        "roles": roles,
        "default_acl": default_acl,
    }


# ---------------------------------------------------------------- clients


async def create_client(
    dyn: Dyn,
    *,
    username: str,
    password: str,
    clientid: str | None,
    roles: list[tuple[str, int]],
    disabled: bool,
) -> None:
    if roles:
        existing = await _existing_roles(dyn)
        unknown = [name for name, _ in roles if name not in existing]
        if unknown:
            raise AdminError(400, f"unknown role: {unknown[0]}")
    create: dict[str, Any] = {"command": "createClient", "username": username, "password": password}
    if clientid:
        create["clientid"] = clientid
    commands = [create]
    commands += [
        {"command": "addClientRole", "username": username, "rolename": name, "priority": priority}
        for name, priority in roles
    ]
    if disabled:
        commands.append({"command": "disableClient", "username": username})
    _ok(await dyn.send(commands))


async def update_client(
    dyn: Dyn,
    me: str,
    username: str,
    *,
    roles: list[tuple[str, int]] | None,
    disabled: bool | None,
    password: str | None,
    clientid: str | None,
) -> list[str]:
    """Apply the given changes; returns which aspects changed (for the audit trail)."""
    if username == me and (roles is not None or disabled):
        raise AdminError(409, "you cannot change your own roles or disable your own account")

    [current_r] = await dyn.send([{"command": "getClient", "username": username}])
    current = _client(_data(current_r, "client"))

    commands: list[dict[str, Any]] = []
    changed: list[str] = []

    if roles is not None:
        want = dict(roles)
        have = {r["rolename"]: r["priority"] for r in current["roles"]}
        new_names = [name for name in want if name not in have]
        if new_names:
            existing = await _existing_roles(dyn)
            unknown = [name for name in new_names if name not in existing]
            if unknown:
                raise AdminError(400, f"unknown role: {unknown[0]}")
        for name, priority in have.items():
            if want.get(name) != priority:
                commands.append({"command": "removeClientRole", "username": username, "rolename": name})
        for name, priority in want.items():
            if have.get(name) != priority:
                commands.append(
                    {"command": "addClientRole", "username": username, "rolename": name, "priority": priority}
                )
        if any(c["command"].endswith("ClientRole") for c in commands):
            changed.append("roles")

    if disabled is not None and disabled != current["disabled"]:
        commands.append({"command": "disableClient" if disabled else "enableClient", "username": username})
        changed.append("disabled" if disabled else "enabled")

    if clientid is not None and (clientid or None) != current["clientid"]:
        commands.append({"command": "setClientId", "username": username, "clientid": clientid})
        changed.append("clientid")

    if password is not None:
        commands.append({"command": "setClientPassword", "username": username, "password": password})
        changed.append("password")

    if commands:
        _ok(await dyn.send(commands))
    return changed


async def delete_client(dyn: Dyn, me: str, username: str) -> None:
    if username == me:
        raise AdminError(409, "you cannot delete your own account")
    _ok(await dyn.send([{"command": "deleteClient", "username": username}]))


# ---------------------------------------------------------------- roles


def _acl_command(command: str, rolename: str, acl: dict[str, Any]) -> dict[str, Any]:
    if command == "removeRoleACL":
        return {"command": command, "rolename": rolename, "acltype": acl["acltype"], "topic": acl["topic"]}
    return {
        "command": command,
        "rolename": rolename,
        "acltype": acl["acltype"],
        "topic": acl["topic"],
        "priority": acl["priority"],
        "allow": acl["allow"],
    }


async def create_role(dyn: Dyn, rolename: str, acls: list[dict[str, Any]]) -> None:
    commands = [{"command": "createRole", "rolename": rolename}]
    commands += [_acl_command("addRoleACL", rolename, a) for a in acls]
    _ok(await dyn.send(commands))


async def update_role(dyn: Dyn, me: str, rolename: str, acls: list[dict[str, Any]]) -> None:
    """Make the role's ACLs exactly `acls` (adds, removes and changes as needed)."""
    protected_roles = await _my_roles(dyn, me)
    [current_r] = await dyn.send([{"command": "getRole", "rolename": rolename}])
    have = {(a["acltype"], a["topic"]): a for a in _role(_data(current_r, "role"))["acls"]}
    want = {(a["acltype"], a["topic"]): a for a in acls}

    removed = [k for k in have if k not in want]
    changed = [k for k in want if k in have and (have[k]["priority"], have[k]["allow"]) != (want[k]["priority"], want[k]["allow"])]
    if rolename in protected_roles and (removed or changed):
        raise AdminError(
            409,
            "you cannot remove or alter ACLs of a role you hold (you can add new ACLs)",
        )

    commands = [_acl_command("removeRoleACL", rolename, have[k]) for k in removed]
    for k in changed:
        commands.append(_acl_command("removeRoleACL", rolename, have[k]))
        commands.append(_acl_command("addRoleACL", rolename, want[k]))
    commands += [_acl_command("addRoleACL", rolename, want[k]) for k in want if k not in have]
    if commands:
        _ok(await dyn.send(commands))


async def delete_role(dyn: Dyn, me: str, rolename: str) -> None:
    if rolename in await _my_roles(dyn, me):
        raise AdminError(409, "you cannot delete a role you hold")
    _ok(await dyn.send([{"command": "deleteRole", "rolename": rolename}]))


# ---------------------------------------------------------------- default access


async def set_default_acl(dyn: Dyn, acls: dict[str, bool]) -> None:
    command = {
        "command": "setDefaultACLAccess",
        "acls": [{"acltype": acltype, "allow": allow} for acltype, allow in acls.items()],
    }
    _ok(await dyn.send([command]))