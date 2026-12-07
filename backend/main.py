import logging
import hmac
import ipaddress
from collections import defaultdict
from threading import Lock
from time import monotonic

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.api.routes import create_router
from backend.config import API_KEY, CORS_ORIGINS, DATABASE_PATH, MODEL_DIR
from backend.database.database import Database
from backend.ml.model import MLService

logging.basicConfig(level=logging.INFO)

API_RESPONSE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
}


class RequestBodyLimitMiddleware:
    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        content_length = headers.get(b"content-length")
        if content_length:
            try:
                declared_length = int(content_length)
            except ValueError:
                await JSONResponse(
                    {"detail": "Invalid Content-Length header."},
                    status_code=400,
                    headers=API_RESPONSE_HEADERS,
                )(scope, receive, send)
                return
            if declared_length < 0 or declared_length > self.max_bytes:
                await JSONResponse(
                    {"detail": "Request body exceeds the allowed size."},
                    status_code=413,
                    headers=API_RESPONSE_HEADERS,
                )(scope, receive, send)
                return

        buffered_messages = []
        total_size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                buffered_messages.append(message)
                break
            total_size += len(message.get("body", b""))
            if total_size > self.max_bytes:
                await JSONResponse(
                    {"detail": "Request body exceeds the allowed size."},
                    status_code=413,
                    headers=API_RESPONSE_HEADERS,
                )(scope, receive, send)
                return
            buffered_messages.append(message)
            if not message.get("more_body", False):
                break

        message_index = 0

        async def replay_receive():
            nonlocal message_index
            if message_index < len(buffered_messages):
                message = buffered_messages[message_index]
                message_index += 1
                return message
            return await receive()

        await self.app(scope, replay_receive, send)


def create_app(database_path=DATABASE_PATH, model_dir=MODEL_DIR):
    services = None
    services_lock = Lock()

    def get_services():
        nonlocal services
        if services is None:
            with services_lock:
                if services is None:
                    services = (Database(database_path), MLService(model_dir))
        return services

    application = FastAPI(title="PhishGuard AI API", version="1.0.0")
    application.state.get_services = get_services
    application.add_middleware(RequestBodyLimitMiddleware, max_bytes=16_384)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Key"],
    )

    rate_limit = defaultdict(list)
    application.state.rate_limit = rate_limit

    @application.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            for name, value in API_RESPONSE_HEADERS.items():
                response.headers.setdefault(name, value)
        return response

    @application.middleware("http")
    async def api_key_guard(request: Request, call_next):
        if request.url.path.startswith("/api/") and request.url.path not in {"/api/health", "/api/ready"}:
            supplied_key = request.headers.get("x-api-key", "")
            client_host = request.client.host if request.client else ""
            if API_KEY:
                authorized = hmac.compare_digest(supplied_key, API_KEY)
            else:
                try:
                    authorized = ipaddress.ip_address(client_host).is_loopback
                except ValueError:
                    authorized = False
            if not authorized:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "A valid API key is required."},
                    headers=API_RESPONSE_HEADERS,
                )
        return await call_next(request)

    @application.middleware("http")
    async def api_rate_limit(request: Request, call_next):
        if request.url.path.startswith("/api/"):
            address = request.client.host if request.client else "unknown"
            now = monotonic()
            recent = [stamp for stamp in rate_limit[address] if now - stamp < 60]
            if len(rate_limit) > 4096:
                stale_addresses = [
                    key for key, stamps in rate_limit.items()
                    if not stamps or now - stamps[-1] >= 60
                ]
                for stale_address in stale_addresses:
                    rate_limit.pop(stale_address, None)
            if len(rate_limit) >= 4096 and address not in rate_limit:
                oldest_address = min(rate_limit, key=lambda key: rate_limit[key][-1] if rate_limit[key] else 0)
                rate_limit.pop(oldest_address, None)
            if len(recent) >= 30:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Please wait before scanning again."},
                    headers=API_RESPONSE_HEADERS,
                )
            recent.append(now)
            rate_limit[address] = recent
        return await call_next(request)

    application.include_router(create_router(get_services))
    return application


app = create_app()
