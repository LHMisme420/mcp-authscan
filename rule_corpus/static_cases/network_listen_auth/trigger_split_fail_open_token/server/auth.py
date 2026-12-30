import hmac
import os

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


def get_configured_token():
    raw = os.environ.get("SANDBOX_API_TOKEN")
    if raw is None:
        return None
    return raw.strip() or None


class BearerTokenAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        expected = get_configured_token()
        if expected is None:
            return await call_next(request)
        provided = request.headers.get("Authorization")
        if not provided or not hmac.compare_digest(provided, "Bearer " + expected):
            return JSONResponse(status_code=401, content={"error": "unauthorized"})
        return await call_next(request)
