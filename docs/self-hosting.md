# Self-hosting eip-mcp over HTTP

The local package defaults to stdio. This guide is for operators publishing the
same tools through Streamable HTTP.

Each process serves a single profile. The examples below use the default v3
profile. The supplied `eip-mcp-v4.service` runs the
[v4 advisory pilot](user-guide.md#v4-advisory-pilot) on a second loopback
listener at `/mcp/v4`. Both profiles enforce the same host and origin checks.
The client cannot switch profiles per request.

## Start on loopback

```sh
EIP_MCP_ALLOWED_HOSTS=mcp.example.com,mcp.example.com:443 \
eip-mcp --transport streamable-http \
  --host 127.0.0.1 \
  --port 8000 \
  --path /mcp
```

| Option | Default | Notes |
|---|---:|---|
| `--transport` | `stdio` | Select `streamable-http` to serve HTTP |
| `--host` | `127.0.0.1` | HTTP only; keep behind a reverse proxy |
| `--port` | `8000` | HTTP only |
| `--path` | `/mcp` | HTTP only; must begin with `/` |
| `--systemd-socket` | off | Require one listening socket supplied by systemd on `127.0.0.1` at the configured port |

Passing HTTP-only options under stdio is a configuration error. HTTP is always
stateless.

## Docker

Build and start the HTTP transport from a source checkout:

```sh
docker build -t eip-mcp .
docker run --rm \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  -p 127.0.0.1:8000:8000 \
  -e EIP_MCP_ALLOWED_HOSTS=localhost:8000,127.0.0.1:8000 \
  eip-mcp \
  --transport streamable-http \
  --host 0.0.0.0 \
  --port 8000 \
  --path /mcp
```

The container runs as an unprivileged user. Binding the published port to
`127.0.0.1` keeps it local to the host. A public deployment still requires the
reverse proxy, TLS, host validation, and edge controls described below.

## Network boundary

The process provides no authentication, caller quotas, or rate limiting. Keep
it on loopback behind a reverse proxy that supplies TLS and edge controls. A
non-loopback bind is allowed for container networking but produces a warning.

If a CDN fronts the proxy, restrict the origin firewall to the CDN's source
ranges. Otherwise direct traffic can bypass edge policy.

## Host and origin validation

`EIP_MCP_ALLOWED_HOSTS` is required for HTTP. The process refuses to start
without it rather than serving an endpoint where every request receives `421`.
DNS-rebinding protection is never disabled.

List the public `Host` values forwarded by the proxy, not the loopback bind
address. Use explicit host and port entries:

```sh
EIP_MCP_ALLOWED_HOSTS=mcp.example.com,mcp.example.com:443
```

Important matching rules:

- `:*` is the upstream SDK's prefix form, not a port wildcard: `name:*` also
  accepts `name:8080.evil.com`. Use explicit ports.
- `*` and `*.example.com` are not wildcards. A bare `*` is rejected at startup.
- Entries are normalized to lowercase and registered with and without a root
  dot. The incoming `Host` is still compared byte-for-byte, so a `Host` the
  allowlist does not accept - including the same name in mixed case - receives
  `421`, and a request to `/mcp/` is not redirected around that check. Clients
  should send ordinary lowercase hostnames.

`EIP_MCP_ALLOWED_ORIGINS` is optional. An empty value accepts clients that omit
`Origin` and rejects browser requests that send an unlisted origin.

## Reverse proxy requirements

The proxy must:

- preserve the public `Host` header;
- forward the long-lived Streamable HTTP response without buffering it into a
  single completed body;
- use a read timeout suitable for MCP calls; and
- expose only the intended MCP path.

For Apache, preserve the host with `ProxyPreserveHost On`. For nginx, use
`proxy_set_header Host $host`.

## systemd example

The repository includes a hardened unit and environment template under
[`deploy/systemd/`](../deploy/systemd/). These files are not installed by the
Python package.

For a fresh installation, run these commands as root from the release
checkout. For a running installation, see [Upgrades](#upgrades) first.

```sh
install -d -m 0755 /opt/eip/eip-mcp
python3 -m venv /opt/eip/eip-mcp/.venv
/opt/eip/eip-mcp/.venv/bin/python -m pip install .
install -D -m 0644 deploy/systemd/eip-mcp.socket /etc/systemd/system/eip-mcp.socket
install -D -m 0644 deploy/systemd/eip-mcp.service /etc/systemd/system/eip-mcp.service
install -D -m 0600 deploy/systemd/eip-mcp.env.example /etc/eip-v3/eip-mcp.env
```

Then edit `/etc/eip-v3/eip-mcp.env`:

- Set `EIP_MCP_ALLOWED_HOSTS` to the public `Host` values the proxy forwards, as
  described above. The server refuses to start while it is unset.
- Set `EIP_API_BASE_URL` to the API origin you read from. The template ships a
  deliberately invalid placeholder, validated before the allowlist, so it is the
  first error you will see. Left empty it falls back to the public API, which
  the unit's egress rules block until you widen them.

Configuration errors exit 2 and suppress automatic service restart. Incoming
traffic can still activate the socket's service up to the start limit.

The unit's `ExecStartPre` tests for `/opt/eip/eip-mcp/.venv/bin/eip-mcp`,
so install to that prefix or replace every `/opt/eip/eip-mcp` in the unit:
`Documentation`, `WorkingDirectory`, `ExecStartPre`, and `ExecStart`. The unit
serves on `--port 13003`, so point the reverse proxy at that rather than the
`8000` used in the example above. Then:

```sh
systemctl daemon-reload
systemctl enable --now eip-mcp.socket eip-mcp.service
```

The supplied unit uses `DynamicUser=true` and has no state directory. It sets
`IPAddressDeny=any` with only loopback allowed, so as shipped it assumes the API
is reachable on loopback. Reading from the public API requires allowing egress
to it. Inspect logs with:

```sh
journalctl -u eip-mcp
```

The SDK does not expose a separate health endpoint. Verify the MCP handshake
and call `get_corpus_readiness` through an MCP client.

## Run v4 alongside v3

After installing a release that includes `--profile v4`, install the second
unit from that checkout. It uses the existing environment file:

```sh
install -D -m 0644 deploy/systemd/eip-mcp-v4.socket /etc/systemd/system/eip-mcp-v4.socket
install -D -m 0644 deploy/systemd/eip-mcp-v4.service /etc/systemd/system/eip-mcp-v4.service
systemctl daemon-reload
systemctl enable --now eip-mcp-v4.socket eip-mcp-v4.service
```

The v4 unit uses `--profile v4`, binds `127.0.0.1:13004`, and serves
`/mcp/v4`. The v3 unit keeps `127.0.0.1:13003` and `/mcp`. Configure the
reverse proxy to forward each exact path to its matching listener and preserve
the public `Host`. If an existing `/mcp` proxy rule matches prefixes, place the
`/mcp/v4` rule before it. Apply the edge MCP rate limit to both paths before
exposing v4 publicly. The two units share a read-only API origin and remain
independent processes.

Verify each path with MCP discovery: v3 must retain its existing tools and v4
must list the seven advisory research tools. Then call `search_advisories` on
v4 with `filters.without_pocs=true` and confirm every returned row has
`poc_count=0`, with an unchanged cursor on a second page.

## Upgrades

Starting with 3.0.7 the supplied systemd units keep a separate loopback
listener open for each profile while its service restarts. The worker accepts
only its own matching TCP listener on descriptor 3. If socket activation is
missing or misconfigured, startup fails. Direct HTTP and stdio launches
continue to use the ordinary SDK startup path.

Use a fresh backend connection per request so a proxy cannot reuse a
connection to the retiring worker. For Apache, preserve the public Host
and keep the more specific path first.

```apache
ProxyPreserveHost On
ProxyPass        /mcp/v4 http://127.0.0.1:13004/mcp/v4 disablereuse=On retry=0
ProxyPassReverse /mcp/v4 http://127.0.0.1:13004/mcp/v4
ProxyPass        /mcp http://127.0.0.1:13003/mcp disablereuse=On retry=0
ProxyPassReverse /mcp http://127.0.0.1:13003/mcp
```

### Moving from a process-owned port

A running worker already owns the port the new socket needs. For the first
upgrade, keep traffic on a healthy listener throughout the transfer.

1. Save the current proxy configuration, units, enablement and release
   identity. Install the new release in a separate virtual environment
   for the temporary workers. Keep the existing environment file.
2. Start a temporary copy of each active profile on an unused loopback port.
   Point both executable paths at the temporary installation. Use the
   service's original hardening, profile, path and environment file.
   For these standalone copies omit the socket requirement and
   `--systemd-socket`. Verify initialization, the tool list and a real
   read on each temporary port with the public Host header.
3. Direct each proxy route to its matching temporary port. Test the proxy
   configuration, reload gracefully, verify both public routes and allow
   existing calls on the original ports to finish.
4. Stop the old services. Install the new release in the normal virtual
   environment and install each matching socket and service pair as above.
   Reload systemd and enable and start the sockets and services.
   Verify each original port. Restart the services individually under test
   traffic to confirm that each socket stays open.
5. Restore the original proxy destinations with the connection settings
   above. Test, reload gracefully and verify both public routes. Retire the
   temporary services once their requests have drained.

If verification fails, keep the proxy on the working temporary ports.
To restore an older release that binds its own port, first stop the
matching socket and service together and disable the socket. Restore the
old units and package, reload systemd, restore the services' original
enablement and start them. Verify their responses before routing traffic
back. Keep the temporary workers running until rollback is complete.

### Routine service restart

Leave both sockets active. Restart one service at a time, and check its
public version, tool list and a representative tool call before proceeding
to the next. Verify that the listener stays present and that an MCP call
started during the restart completes with its original request ID.

```sh
systemctl is-active --quiet eip-mcp.socket || exit 1
systemctl is-active --quiet eip-mcp-v4.socket || exit 1
systemctl restart eip-mcp.service
# Verify v3 before proceeding.
systemctl restart eip-mcp-v4.service
```

New connections queue during the handoff. In-flight POSTs have up to five
seconds to finish before Uvicorn cancels remaining work. The unit's
12-second stop timeout also bounds application cleanup. Allow time for the
stop and cold start in client and proxy deadlines. Long requests, exhausted
queues and failed startup can still interrupt service. To shut down a
profile intentionally, stop its socket and service together.
