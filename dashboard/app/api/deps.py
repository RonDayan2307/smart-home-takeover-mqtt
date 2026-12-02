from fastapi import HTTPException, Request


def current_user(request: Request) -> str:
    """Return the logged-in username from the session cookie, or raise 401."""
    username = request.session.get("username")
    if not username:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return username