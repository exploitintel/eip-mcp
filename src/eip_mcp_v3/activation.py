"""Streamable HTTP on a listening socket retained by systemd across restarts."""

import asyncio
import os
import socket
from typing import Any

import uvicorn
from mcp.server import MCPServer
from sse_starlette.sse import AppStatus
from starlette.types import ASGIApp, Receive, Scope, Send


def inherited_listener(host: str, port: int) -> socket.socket:
    """Accept only this process's single, already listening loopback TCP socket."""
    if (
        os.environ.get("LISTEN_PID") != str(os.getpid())
        or os.environ.get("LISTEN_FDS") != "1"
        or host != "127.0.0.1"
    ):
        raise ValueError("--systemd-socket requires one systemd socket and --host 127.0.0.1")
    try:
        listener = socket.socket(fileno=3)
        try:
            listener.set_inheritable(False)
            if (
                listener.family != socket.AF_INET
                or listener.type != socket.SOCK_STREAM
                or listener.getsockname() != (host, port)
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            ):
                raise ValueError(
                    "systemd must supply a listening TCP socket matching --host and --port"
                )
        except (OSError, ValueError):
            listener.close()
            raise
    except OSError as exc:
        raise ValueError("cannot use the systemd listener on file descriptor 3") from exc
    return listener


class _DrainingServer(uvicorn.Server):
    """Let a legacy POST finish its SSE response before ending idle SSE streams."""

    def __init__(self, app: ASGIApp, log_level: str) -> None:
        self._app = app
        self._posts = 0
        self._draining = False
        super().__init__(
            uvicorn.Config(
                self._dispatch,
                interface="asgi3",
                loop="asyncio",
                log_level=log_level,
                timeout_graceful_shutdown=5,
            )
        )

    async def _dispatch(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST":
            await self._app(scope, receive, send)
            return
        self._posts += 1
        try:
            await self._app(scope, receive, send)
        finally:
            self._posts -= 1
            if self._draining and self._posts == 0:
                AppStatus.should_exit = True

    def _start_drain(self) -> None:
        self._draining = True
        if self._posts == 0:
            AppStatus.should_exit = True

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        loop = asyncio.get_running_loop()
        if sockets:
            # Pause accepts in this worker only. A connection just accepted
            # by asyncio may still be waiting for its HTTP transport to attach.
            # Give it a short grace period before Uvicorn closes idle clients.
            for listener in sockets:
                loop.remove_reader(listener.fileno())
            await asyncio.sleep(0.05)
        # Count POSTs already scheduled by the HTTP parser before ending SSE.
        loop.call_soon(self._start_drain)
        await super().shutdown(sockets)


def serve(server: MCPServer, listener: socket.socket, *, port: int, **options: Any) -> None:
    """Run the SDK's normal app on the validated descriptor without rebinding."""
    app = server.streamable_http_app(**options)
    worker = _DrainingServer(app, server.settings.log_level.lower())
    # The SSE library otherwise cancels *all* legacy streams at SIGTERM,
    # including POST responses that have sent headers but no JSON-RPC result.
    AppStatus.disable_automatic_graceful_drain()
    try:
        worker.run(sockets=[listener])
        if not worker.started:
            raise OSError("the socket-activated MCP server failed to start")
    finally:
        AppStatus.enable_automatic_graceful_drain_mode()
