from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from app.api.deps import current_user
from app.mqtt.auth import BrokerUnavailable, verify_credentials
from app.services import permissions

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class UserInfo(BaseModel):
    username: str



@router.post("/login")
async def login(body: LoginRequest, request: Request) -> UserInfo:
    """Authenticate by connecting to the broker as the user. No passwords are stored here."""
    try:
        ok = await verify_credentials(body.username, body.password)
    except BrokerUnavailable as exc:
        raise HTTPException(status_code=503, detail=f"Broker unavailable: {exc}") from exc
    if not ok:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    # Replace any previous session. Only the username is stored, never the password.
    request.session.clear()
    request.session["username"] = body.username
    permissions.invalidate(body.username)  # a fresh login sees the broker's current ACLs
    return UserInfo(username=body.username)


@router.post("/logout", status_code=204)
async def logout(request: Request) -> Response:
    request.session.clear()
    return Response(status_code=204)


@router.get("/me")
async def me(username: Annotated[str, Depends(current_user)]) -> UserInfo:
    return UserInfo(username=username)
