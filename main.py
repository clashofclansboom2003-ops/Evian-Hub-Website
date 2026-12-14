from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse

from database import init_db
from routes_admin import router as admin_router
from routes_auth import router as auth_router
from routes_keys import router as keys_router
from routes_public import router as public_router

BASE_DIR = Path(__file__).resolve().parent


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield


app = FastAPI(
    title="Evian Hub Platform",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next: Any) -> Any:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    return response


@app.get("/static/css/{filename}")
def serve_css(filename: str) -> FileResponse:
    if filename != "styles.css":
        raise HTTPException(status_code=404)
    return FileResponse(str(BASE_DIR / "styles.css"), media_type="text/css")


@app.get("/static/js/{filename}")
def serve_js(filename: str) -> FileResponse:
    if filename not in {"app.js", "public.js", "dashboard.js", "admin.js"}:
        raise HTTPException(status_code=404)
    return FileResponse(str(BASE_DIR / filename), media_type="application/javascript")


app.include_router(auth_router)
app.include_router(keys_router)
app.include_router(public_router)
app.include_router(admin_router)


@app.get("/", response_class=HTMLResponse)
def serve_home() -> FileResponse:
    return FileResponse(str(BASE_DIR / "index.html"))


@app.get("/dashboard", response_class=HTMLResponse)
def serve_dashboard() -> FileResponse:
    return FileResponse(str(BASE_DIR / "dashboard.html"))


@app.get("/admin", response_class=HTMLResponse)
def serve_admin() -> FileResponse:
    return FileResponse(str(BASE_DIR / "admin.html"))
