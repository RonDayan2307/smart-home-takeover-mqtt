from typing import Annotated

from fastapi import Depends, HTTPException, Request

from app.mqtt.auth import BrokerUnavailable
from app.mqtt.dynsec import DynsecError, DynsecNotConfigured
from app.services.permissions import Access, PermissionLookupError, Permissions, get_permissions


def current_user(request: Request) -> str:
    """Return the logged-in username from the session cookie, or raise 401."""
    username = request.session.get("username")
    if not username:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return username


async def current_permissions(
    username: Annotated[str, Depends(current_user)],
) -> Permissions:
    """The logged-in user's permissions, looked up from the broker's Dynamic Security."""
    try:
        return await get_permissions(username)
    except DynsecNotConfigured as exc:
        raise HTTPException(status_code=503, detail=f"Permission lookup disabled: {exc}") from exc
    except (BrokerUnavailable, DynsecError) as exc:
        raise HTTPException(status_code=503, detail=f"Permission lookup failed: {exc}") from exc
    except PermissionLookupError as exc:
        raise HTTPException(status_code=502, detail=f"Permission lookup failed: {exc}") from exc


def require_access(access: Access, topic: str):
    """Dependency factory: 403 unless the user may read/write `topic` according to the broker."""

    def check(perms: Annotated[Permissions, Depends(current_permissions)]) -> Permissions:
        if not perms.can(access, topic):
            verb = "subscribe to" if access == "read" else "publish to"
            raise HTTPException(status_code=403, detail=f"Not allowed to {verb} {topic}")
        return perms

    return check