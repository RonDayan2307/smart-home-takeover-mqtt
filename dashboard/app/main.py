from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.api import auth, live, permissions
from app.config import settings

STATIC_DIR = Path(__file__).resolve().parent / "static"

# The UI is our own scripts and styles only: no inline script, no inline style, no third-party
# origins. Everything that comes from the broker is rendered as text, and this policy is the
# second line of defence if that ever goes wrong.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

app = FastAPI(title="MQTT Lab Dashboard")

# Signed (not encrypted) cookie holding only an opaque session id; the session itself lives in
# server memory (see app/services/sessions.py). HttpOnly is always set by SessionMiddleware.
# SameSite=strict blocks cross-site requests from carrying the cookie.
# https_only stays False because the dashboard is served over plain HTTP on localhost.
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    session_cookie="session",
    max_age=settings.session_max_age,
    same_site="strict",
    https_only=False,
)


@app.middleware("http")
async def ui_security_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-cache"
    return response


app.include_router(auth.router)
app.include_router(permissions.router)
app.include_router(live.router)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}