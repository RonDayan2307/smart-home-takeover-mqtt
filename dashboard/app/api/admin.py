from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator

from app.api.deps import current_session
from app.mqtt import dynsec
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.dynsec import DynsecAuthRejected, DynsecError
from app.services import admin, audit, sessions
from app.services.sessions import UserSession

router = APIRouter(prefix="/api/admin", tags=["admin"])

NAME_PATTERN = r"^[\w.-]{2,64}$"
AclType = Literal[
    "publishClientSend",
    "publishClientReceive",
    "subscribeLiteral",
    "subscribePattern",
    "unsubscribeLiteral",
    "unsubscribePattern",
]
DefaultAclType = Literal["publishClientSend", "publishClientReceive", "subscribe", "unsubscribe"]

# Only broker administrators can log in (see api/auth.py).
# The broker still decides each command: it is sent over the admin's own connection.
Admin = Annotated[UserSession, Depends(current_session)]


async def run(session: UserSession, work) -> Any:
    """Run `work(dyn)` over the admin's own dynsec session, mapping errors to HTTP."""
    try:
        async with dynsec.user_session(session.username, session.password.get_secret_value()) as dyn:
            return await work(dyn)
    except admin.AdminError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    except DynsecAuthRejected as exc:
        sessions.destroy_session(session)
        raise HTTPException(
            status_code=401, detail="The broker no longer accepts your credentials; log in again"
        ) from exc
    except (BrokerUnavailable, DynsecError) as exc:
        raise HTTPException(status_code=503, detail=f"Dynamic Security unavailable: {exc}") from exc


# ---------------------------------------------------------------- request models


class RoleRef(BaseModel):
    rolename: str = Field(min_length=1, max_length=256)
    priority: int = Field(default=1, ge=-1000, le=1000)


class AclIn(BaseModel):
    acltype: AclType
    topic: str = Field(min_length=1, max_length=1024)
    priority: int = Field(default=10, ge=-1000, le=1000)
    allow: bool = True

    @field_validator("topic")
    @classmethod
    def _no_nul(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("topic must not contain NUL")
        return value


def _unique(values: list[Any], what: str) -> None:
    if len(set(values)) != len(values):
        raise ValueError(f"duplicate {what}")


def _password_ok(value: SecretStr | None) -> SecretStr | None:
    if value is not None and not 12 <= len(value.get_secret_value()) <= 128:
        raise ValueError("password must be 12 to 128 characters")
    return value


class ClientCreate(BaseModel):
    username: str = Field(pattern=NAME_PATTERN)
    password: SecretStr
    clientid: str | None = Field(default=None, max_length=256)
    roles: list[RoleRef] = []
    disabled: bool = False

    @field_validator("password")
    @classmethod
    def _password(cls, value: SecretStr) -> SecretStr:
        return _password_ok(value)  # type: ignore[return-value]

    @model_validator(mode="after")
    def _unique_roles(self) -> "ClientCreate":
        _unique([r.rolename for r in self.roles], "role")
        return self


class ClientUpdate(BaseModel):
    roles: list[RoleRef] | None = None
    disabled: bool | None = None
    password: SecretStr | None = None
    clientid: str | None = Field(default=None, max_length=256)  # "" clears it

    @field_validator("password")
    @classmethod
    def _password(cls, value: SecretStr | None) -> SecretStr | None:
        return _password_ok(value)

    @model_validator(mode="after")
    def _unique_roles(self) -> "ClientUpdate":
        if self.roles is not None:
            _unique([r.rolename for r in self.roles], "role")
        return self


class RoleCreate(BaseModel):
    rolename: str = Field(pattern=NAME_PATTERN)
    acls: list[AclIn] = []

    @model_validator(mode="after")
    def _unique_acls(self) -> "RoleCreate":
        _unique([(a.acltype, a.topic) for a in self.acls], "ACL (same type and topic)")
        return self


class RoleUpdate(BaseModel):
    acls: list[AclIn]

    @model_validator(mode="after")
    def _unique_acls(self) -> "RoleUpdate":
        _unique([(a.acltype, a.topic) for a in self.acls], "ACL (same type and topic)")
        return self


class DefaultAclUpdate(BaseModel):
    acls: dict[DefaultAclType, bool] = Field(min_length=1)


# ---------------------------------------------------------------- routes


@router.get("/overview")
async def get_overview(session: Admin) -> dict[str, Any]:
    return await run(session, lambda dyn: admin.overview(dyn, session.username))


@router.get("/audit")
async def get_audit(session: Admin) -> list[dict]:
    return audit.recent()


@router.post("/clients", status_code=204)
async def create_client(body: ClientCreate, session: Admin) -> Response:
    await run(
        session,
        lambda dyn: admin.create_client(
            dyn,
            username=body.username,
            password=body.password.get_secret_value(),
            clientid=body.clientid,
            roles=[(r.rolename, r.priority) for r in body.roles],
            disabled=body.disabled,
        ),
    )
    audit.record(session.username, "create client", body.username)
    return Response(status_code=204)


@router.put("/clients/{username}", status_code=204)
async def update_client(username: str, body: ClientUpdate, session: Admin) -> Response:
    changed = await run(
        session,
        lambda dyn: admin.update_client(
            dyn,
            session.username,
            username,
            roles=None if body.roles is None else [(r.rolename, r.priority) for r in body.roles],
            disabled=body.disabled,
            password=None if body.password is None else body.password.get_secret_value(),
            clientid=body.clientid,
        ),
    )
    if changed:
        audit.record(session.username, f"update client ({', '.join(changed)})", username)
    return Response(status_code=204)


@router.delete("/clients/{username}", status_code=204)
async def delete_client(username: str, session: Admin) -> Response:
    await run(session, lambda dyn: admin.delete_client(dyn, session.username, username))
    audit.record(session.username, "delete client", username)
    return Response(status_code=204)


@router.post("/roles", status_code=204)
async def create_role(body: RoleCreate, session: Admin) -> Response:
    await run(session, lambda dyn: admin.create_role(dyn, body.rolename, [a.model_dump() for a in body.acls]))
    audit.record(session.username, "create role", body.rolename)
    return Response(status_code=204)


@router.put("/roles/{rolename}", status_code=204)
async def update_role(rolename: str, body: RoleUpdate, session: Admin) -> Response:
    await run(
        session,
        lambda dyn: admin.update_role(dyn, session.username, rolename, [a.model_dump() for a in body.acls]),
    )
    audit.record(session.username, "update role", rolename)
    return Response(status_code=204)


@router.delete("/roles/{rolename}", status_code=204)
async def delete_role(rolename: str, session: Admin) -> Response:
    await run(session, lambda dyn: admin.delete_role(dyn, session.username, rolename))
    audit.record(session.username, "delete role", rolename)
    return Response(status_code=204)


@router.put("/default-acl", status_code=204)
async def put_default_acl(body: DefaultAclUpdate, session: Admin) -> Response:
    await run(session, lambda dyn: admin.set_default_acl(dyn, dict(body.acls)))
    audit.record(
        session.username,
        "set default access (" + ", ".join(f"{k}={'allow' if v else 'deny'}" for k, v in sorted(body.acls.items())) + ")",
        "default ACL",
    )
    return Response(status_code=204)