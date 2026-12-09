from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from app.api.deps import current_user
from app.mqtt.auth import BrokerUnavailable
from app.mqtt.dynsec import DynsecAuthRejected, DynsecError, verify_admin
from app.services import sessions

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class UserInfo(BaseModel):
    username: str


@router.post("/login")
async def login(body: LoginRequest, request: Request) -> UserInfo:
    """Log in a broker administrator.

    The credentials are checked by connecting to the broker as that user and sending one
    Dynamic Security command. Accounts the broker does not let administer it are refused. The
    password is kept in server memory for the session (so the dashboard can connect to the broker
    as this user) and is never written to the cookie, which holds only a session id.
    """
    if not body.username or not body.password:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    try:
        await verify_admin(body.username, body.password)
    except DynsecAuthRejected as exc:
        raise HTTPException(status_code=401, detail="Invalid username or password") from exc
    except BrokerUnavailable as exc:
        raise HTTPException(status_code=503, detail=f"Broker unavailable: {exc}") from exc
    except DynsecError as exc:
        raise HTTPException(
            status_code=403, detail="This account is not a Dynamic Security administrator"
        ) from exc
    # Replace any previous session for this browser.
    sessions.destroy(request.session.get("sid"))
    sid = sessions.create(body.username, body.password)
    request.session.clear()
    request.session["sid"] = sid
    return UserInfo(username=body.username)


@router.post("/logout", status_code=204)
async def logout(request: Request) -> Response:
    sessions.destroy(request.session.get("sid"))
    request.session.clear()
    return Response(status_code=204)


@router.get("/me")
async def me(username: Annotated[str, Depends(current_user)]) -> UserInfo:
    return UserInfo(username=username)