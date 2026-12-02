from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware

from app.api import auth, live, permissions
from app.config import settings

app = FastAPI(title="MQTT Lab Dashboard")

# Signed (not encrypted) cookie holding only an opaque session id; the session itself lives in
# server memory (see app/services/sessions.py). HttpOnly is always set by SessionMiddleware. SameSite=strict blocks cross-site requests from carrying the cookie.
# https_only stays False because the dashboard is served over plain HTTP on localhost.
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    session_cookie="session",
    max_age=settings.session_max_age,
    same_site="strict",
    https_only=False,
)

app.include_router(auth.router)
app.include_router(permissions.router)
app.include_router(live.router)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}