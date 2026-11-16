# passkeyhub_service/cors.py
#
# CORS that follows each application's own allowed_origins: a browser on
# https://app-a.example.com may call /v1/apps/app-a/... and nothing else.
# Bearer-only, so credentials (cookies) are never allowed. The public key
# endpoint and health check are readable from anywhere.

import re
import time

from starlette.requests import Request
from starlette.responses import Response

from passkeyhub_service.db import SessionLocal
from passkeyhub_service.models import PkApplication

_APP_PATH = re.compile(r"^/v1/apps/([^/]+)/")
_PUBLIC_PATHS = {"/.well-known/jwks.json", "/health"}
_CACHE_SECONDS = 30
_origins_cache: dict = {}

ALLOW_METHODS = "GET, POST, DELETE, OPTIONS"
ALLOW_HEADERS = "Authorization, Content-Type"


def _app_origins(app_key: str) -> set:
    cached = _origins_cache.get(app_key)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    db = SessionLocal()
    try:
        app = db.query(PkApplication).filter(
            PkApplication.app_key == app_key, PkApplication.is_active.is_(True)
        ).first()
        origins = set(app.allowed_origins or []) if app else set()
    finally:
        db.close()
    _origins_cache[app_key] = (time.monotonic() + _CACHE_SECONDS, origins)
    return origins


def clear_cache() -> None:
    _origins_cache.clear()


def _allowed_origin(path: str, origin: str):
    """The Access-Control-Allow-Origin value for this request, or None."""
    if path in _PUBLIC_PATHS:
        return "*"
    match = _APP_PATH.match(path)
    if match and origin in _app_origins(match.group(1)):
        return origin
    return None


def _headers(allow: str, preflight: bool) -> dict:
    headers = {"Access-Control-Allow-Origin": allow, "Vary": "Origin"}
    if preflight:
        headers.update({
            "Access-Control-Allow-Methods": ALLOW_METHODS,
            "Access-Control-Allow-Headers": ALLOW_HEADERS,
            "Access-Control-Max-Age": "600",
        })
    return headers


async def per_app_cors(request: Request, call_next):
    origin = request.headers.get("origin")
    if not origin:
        return await call_next(request)

    allow = _allowed_origin(request.url.path, origin)
    is_preflight = request.method == "OPTIONS" and "access-control-request-method" in request.headers
    if is_preflight:
        if not allow:
            return Response(status_code=403)
        return Response(status_code=204, headers=_headers(allow, preflight=True))

    response = await call_next(request)
    if allow:
        response.headers.update(_headers(allow, preflight=False))
    return response
