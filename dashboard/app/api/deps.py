from typing import Annotated

from fastapi import Depends, HTTPException, Request

from app.services import sessions
from app.services.sessions import UserSession


def current_session(request: Request) -> UserSession:
    """Return the server-side session for the session cookie, or raise 401."""
    session = sessions.get(request.session.get("sid"))
    if session is None:
        request.session.clear()  # drop a stale or forged cookie
        raise HTTPException(status_code=401, detail="Not authenticated")
    return session


def current_user(session: Annotated[UserSession, Depends(current_session)]) -> str:
    """Return the logged-in username."""
    return session.username