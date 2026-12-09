"""Server-side login sessions.

The signed cookie holds only an opaque session id. The matching entry here holds the user's
MQTT username and password, in memory only, so the dashboard can open broker connections as
that user (the broker then enforces their own ACLs). Nothing is written to disk. Restarting the
server or logging out discards every session, which also makes logout a real revocation.

Sessions expire after `session_max_age` seconds without activity.
"""

import secrets
import time
from dataclasses import dataclass

from pydantic import SecretStr

from app.config import settings


@dataclass
class UserSession:
    username: str
    password: SecretStr
    last_seen: float


_sessions: dict[str, UserSession] = {}


def _purge(now: float) -> None:
    expired = [sid for sid, s in _sessions.items() if now - s.last_seen > settings.session_max_age]
    for sid in expired:
        del _sessions[sid]


def create(username: str, password: str) -> str:
    """Store a new session and return its id."""
    now = time.monotonic()
    _purge(now)
    sid = secrets.token_urlsafe(32)
    _sessions[sid] = UserSession(username=username, password=SecretStr(password), last_seen=now)
    return sid


def get(sid: str | None, *, touch: bool = True) -> UserSession | None:
    """Return the live session for `sid`, or None if unknown or expired.

    `touch` refreshes the idle timer. Pass touch=False to check without extending the session.
    """
    if not sid:
        return None
    session = _sessions.get(sid)
    if session is None:
        return None
    now = time.monotonic()
    if now - session.last_seen > settings.session_max_age:
        del _sessions[sid]
        return None
    if touch:
        session.last_seen = now
    return session


def destroy(sid: str | None) -> None:
    _sessions.pop(sid, None)  # type: ignore[arg-type]


def destroy_session(session: UserSession) -> None:
    """Remove a session when only the object (not its id) is at hand."""
    for sid, stored in list(_sessions.items()):
        if stored is session:
            del _sessions[sid]


def clear() -> None:
    """Drop every session (used by tests)."""
    _sessions.clear()