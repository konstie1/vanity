"""ASGI middleware: request id, body size limit, security headers, access log (path only)."""

import logging
import secrets
import time
from typing import Final

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vanity.logs import request_id_var

MAX_BODY_BYTES: Final = 1_000_000
# wasm-unsafe-eval: libsodium compiles its WebAssembly; it allows no eval of JavaScript.
CSP: Final = (
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; "
    "img-src 'self' data:; font-src 'self'; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
_HEADERS: Final = (
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    # same-origin, not no-referrer: with no-referrer browsers send `Origin: null` on same-origin
    # POSTs (Fetch spec), which the Origin check must refuse. Nothing leaks to other sites.
    (b"referrer-policy", b"same-origin"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
)
_log = logging.getLogger("vanity.access")


class BodyTooLargeError(Exception):
    pass


class HostMiddleware:
    """Refuses a Host header outside the configured names (DNS rebinding, stray proxies).

    /health is exempt: the container healthcheck calls it by address.
    """

    def __init__(self, app: ASGIApp, hosts: frozenset[str]) -> None:
        self.app = app
        self.hosts = hosts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") == "/health":
            await self.app(scope, receive, send)
            return
        host = next(
            (
                value.decode("latin-1").lower()
                for name, value in scope["headers"]
                if name == b"host"
            ),
            "",
        )
        if host not in self.hosts:
            await _plain(send, 400, b"unknown host")
            return
        await self.app(scope, receive, send)


class SecurityMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = secrets.token_hex(8)
        token = request_id_var.set(request_id)
        started = time.monotonic()
        status = 500
        response_started = False
        received = 0

        if _declared_too_large(scope):
            await _plain(send, 413, b"request body too large")
            _access(scope, 413, started)
            request_id_var.reset(token)
            return

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_BODY_BYTES:
                    raise BodyTooLargeError
            return message

        async def secured_send(message: Message) -> None:
            nonlocal status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status = message["status"]
                headers = _secure_headers(message.get("headers", []), request_id)
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, limited_receive, secured_send)
        except BodyTooLargeError:
            if not response_started:
                await _plain(send, 413, b"request body too large")
            status = 413
        finally:
            _access(scope, status, started)
            request_id_var.reset(token)


def _declared_too_large(scope: Scope) -> bool:
    for name, value in scope.get("headers", []):
        if name == b"content-length" and (not value.isdigit() or int(value) > MAX_BODY_BYTES):
            return True
    return False


def _secure_headers(
    original: list[tuple[bytes, bytes]],
    request_id: str,
) -> list[tuple[bytes, bytes]]:
    headers = [(k, v) for k, v in original if k.lower() != b"server"]
    headers.extend(_HEADERS)
    headers.append((b"x-request-id", request_id.encode()))
    if not any(k.lower() == b"cache-control" for k, _ in headers):
        headers.append((b"cache-control", b"no-store"))
    return headers


async def _plain(send: Send, status: int, body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"text/plain; charset=utf-8"), *_HEADERS],
        },
    )
    await send({"type": "http.response.body", "body": body})


def _access(scope: Scope, status: int, started: float) -> None:
    _log.info(
        "request",
        extra={
            "method": scope.get("method", ""),
            "path": scope.get("path", ""),
            "status": status,
            "duration_ms": round((time.monotonic() - started) * 1000, 1),
        },
    )
