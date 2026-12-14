"""Exercise real HTTP workers while a supervisor retains their loopback listener."""

import asyncio
import json
import signal
import socket
import subprocess
import sys
from contextlib import closing, contextmanager
from http.client import HTTPConnection

import pytest
from sse_starlette.sse import AppStatus

from eip_mcp_v3.activation import _DrainingServer

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="systemd listener validation requires Linux SO_ACCEPTCONN"
)

# pass_fds preserves the parent's descriptor number. Move it to systemd's
# location in the child, leaving pytest's own descriptor 3 alone.
_LAUNCH = """
import os, sys
fd = int(sys.argv[1])
if fd != 3:
    os.dup2(fd, 3)
    os.close(fd)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1")
os.execv(sys.executable, [sys.executable, "-m", "eip_mcp_v3", *sys.argv[2:]])
"""
_HEADERS = {
    "MCP-Protocol-Version": "2025-11-25",
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


@contextmanager
def _worker(listener, api, profile, path):
    host, port = listener.getsockname()
    command = [
        sys.executable,
        "-c",
        _LAUNCH,
        str(listener.fileno()),
        "--systemd-socket",
        "--transport",
        "streamable-http",
        "--profile",
        profile,
        "--path",
        path,
        "--host",
        host,
        "--port",
        str(port),
    ]
    env = {
        "EIP_MCP_ALLOWED_HOSTS": f"{host}:{port}",
        "EIP_API_BASE_URL": f"http://127.0.0.1:{api.getsockname()[1]}",
    }
    with subprocess.Popen(command, pass_fds=(listener.fileno(),), env=env) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    raise


def _post(client, path, request_id, method="tools/list", **params):
    body = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    client.request("POST", path, json.dumps(body), _HEADERS)


def _result(client, request_id):
    with client.getresponse() as response:
        assert response.status == 200
        assert response.headers.get_content_type() == "text/event-stream"
        # Reading through the terminating chunk also catches a truncated stream.
        lines = response.read().splitlines()
        (message,) = [json.loads(line[6:]) for line in lines if line.startswith(b"data: ")]
        assert message["id"] == request_id
        return message["result"]


@pytest.mark.parametrize(("profile", "path"), [("v3", "/mcp"), ("v4", "/mcp/v4")])
def test_restart_drains_legacy_call_and_queues_next_client(profile, path, readiness, trends):
    if profile == "v3":
        tool, route, payload = "get_corpus_readiness", "/health/ready", readiness
    else:
        tool, route, payload = "get_statistics", "/api/v1/statistics/trends", trends

    with (
        socket.create_server(("127.0.0.1", 0)) as listener,
        socket.create_server(("127.0.0.1", 0)) as api,
    ):
        api.settimeout(12)
        address = listener.getsockname()
        with (
            _worker(listener, api, profile, path) as old,
            closing(HTTPConnection(*address, timeout=12)) as caller,
            closing(HTTPConnection(*address, timeout=12)) as subscriber,
        ):
            _post(caller, path, 1)
            tools = _result(caller, 1)["tools"]
            assert tool in [item["name"] for item in tools]
            subscriber.request("GET", path, headers=_HEADERS)
            with subscriber.getresponse() as stream:
                assert stream.status == 200
                _post(caller, path, 2, "tools/call", name=tool, arguments={})
                # The backend receiving the call proves it is in flight at SIGTERM.
                with api.accept()[0] as peer, peer.makefile("rb") as request:
                    peer.settimeout(10)
                    assert request.readline().startswith(f"GET {route} ".encode())
                    while request.readline() not in (b"\r\n", b""):
                        pass
                    old.terminate()
                    # Hold the reply beyond the SSE library's shutdown polling interval.
                    with pytest.raises(subprocess.TimeoutExpired):
                        old.wait(timeout=0.8)
                    body = json.dumps(payload).encode()
                    peer.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                        + body
                    )
                result = _result(caller, 2)
                assert not result.get("isError")
                value = result["structuredContent"]
                if profile == "v3":
                    assert (
                        value["data"]["source_checkpoint_sha256"]
                        == payload["source_checkpoint_sha256"]
                    )
                else:
                    assert value["read"]["data_as_of"] == payload["as_of"]
                stream.read()
                assert old.wait(timeout=10) in (0, -signal.SIGTERM)

        # No worker exists while the next request connects and sends its body.
        with closing(HTTPConnection(*address, timeout=12)) as queued:
            _post(queued, path, 3)
            with _worker(listener, api, profile, path):
                assert _result(queued, 3)["tools"] == tools
                queued.request("POST", path, "{}", {**_HEADERS, "Host": "unexpected.invalid"})
                with queued.getresponse() as denied:
                    assert denied.status == 421


async def test_shutdown_after_accept_before_http_dispatch(monkeypatch):
    accepted = asyncio.Event()
    monkeypatch.setattr(AppStatus, "should_exit", False)

    class Listener(socket.socket):
        def accept(self):
            pair = super().accept()
            accepted.set()
            return pair

    async def respond(scope, receive, send):
        assert (await receive())["body"] == b"{}"
        assert not AppStatus.should_exit
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"complete"})

    worker = _DrainingServer(respond, "warning")
    worker.config.lifespan = "off"
    worker.config.load()
    worker.lifespan = worker.config.lifespan_class(worker.config)
    with Listener() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        await worker.startup([listener])
        with closing(HTTPConnection(*listener.getsockname(), timeout=3)) as client:
            client.request("POST", "/mcp", "{}")
            # Wake up ahead of asyncio's task attaching the accepted transport.
            async with asyncio.timeout(3):
                await accepted.wait()
            await worker.shutdown([listener])
            with client.getresponse() as response:
                assert response.status == 200 and response.read() == b"complete"


def test_incomplete_upload_cannot_hold_shutdown_until_systemd_kills_the_worker():
    with (
        socket.create_server(("127.0.0.1", 0)) as listener,
        socket.create_server(("127.0.0.1", 0)) as api,
        _worker(listener, api, "v3", "/mcp") as worker,
        socket.create_connection(listener.getsockname(), timeout=12) as client,
        client.makefile("rb") as response,
    ):
        host, port = listener.getsockname()
        client.sendall(
            f"POST /mcp HTTP/1.1\r\nHost: {host}:{port}\r\n"
            "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
            "Content-Length: 2\r\nExpect: 100-continue\r\n\r\n".encode()
        )
        # Uvicorn sends 100 only when the application begins reading the body.
        assert response.readline().startswith(b"HTTP/1.1 100 ")
        worker.terminate()
        assert worker.wait(timeout=10) in (0, -signal.SIGTERM)
