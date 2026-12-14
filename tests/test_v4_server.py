"""Pilot discovery, actual MCP transports and fail-closed shared result checks."""

import hashlib
import json
import sys
from unittest.mock import AsyncMock, Mock

import httpx2
import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError

from eip_mcp_v3 import __main__ as cli
from eip_mcp_v3.api_client import EipApiClient
from eip_mcp_v3.config import Settings
from eip_mcp_v3.errors import ApiError, ApiInvalidRequest, ApiNotFound, ApiUnavailable
from eip_mcp_v3.v4 import server
from eip_mcp_v3.v4.result import Answer, Model, Source, _validate_selection, bounded
from eip_mcp_v3.v4.search import SearchPage, SearchRequest, search_advisories

SETTINGS = Settings("https://example.invalid")
NAMES = [
    "get_statistics",
    "search_advisories",
    "get_advisory",
    "list_evidence",
    "resolve_advisories",
    "compare_advisories",
    "count_advisories",
]


async def _catalog(client):
    tools = (await client.list_tools()).tools
    assert client.server_info.name == "eip-research-v4"
    assert [t.name for t in tools] == NAMES
    for t in tools:
        assert t.annotations.read_only_hint
        assert t.input_schema["additionalProperties"] is False
        assert t.output_schema["properties"]["tool"]["const"] == t.name
    assert tools[1].input_schema["$defs"]["SearchFilters"]["additionalProperties"] is False
    assert "published_before" in tools[1].input_schema["$defs"]["SearchFilters"]["properties"]
    evidence = tools[3].input_schema
    assert {"affected", "score_claims"} <= set(evidence["properties"]["family"]["enum"])
    assert {"properties": {"family": {"const": "score_claims"}}} in evidence["if"]["anyOf"]
    assert evidence["then"] == {"required": ["mode"], "properties": {"mode": {"const": "page"}}}
    assert "selection" in tools[3].output_schema["properties"]["data"]["anyOf"][0]["properties"]
    encoded = json.dumps(
        [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in tools],
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    assert hashlib.sha256(encoded).hexdigest() in client.instructions
    for args in [
        {"filters": {"undeclared": True}},
        {"filters": {"cisa_kev": "true"}},
        {"filters": '{"cisa_kev":true}'},
        {"limit": "10"},
        {"undeclared": "do not echo"},
    ]:
        bad = await client.call_tool("search_advisories", args)
        assert bad.is_error and bad.structured_content["state"] == "invalid"
        assert "undeclared" not in bad.model_dump_json()
        assert "do not echo" not in bad.model_dump_json()
    return tools


async def test_same_catalog_and_validation_on_stdio_and_stateless_http(
    trends, search_kev, research, batch_cases, advisory_counts
):
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "eip_mcp_v3", "--profile", "v4"],
        env={"EIP_API_BASE_URL": SETTINGS.api_base_url},
    )
    async with Client(stdio_client(params), raise_exceptions=False) as client:
        stdio = await _catalog(client)

    api = AsyncMock(spec=EipApiClient)
    # This recording predates the attribution field now required by the API.
    for row in search_kev["items"]:
        row["title_source"] = "example"
    api.get.side_effect = [trends, search_kev, research, research, advisory_counts]
    api.post.side_effect = [payload for payload, _ in batch_cases.values()]
    pilot = server.create_v4_server(SETTINGS, api)
    cli._refuse_slash_redirects(pilot)
    app = pilot.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1"]
        ),
    )
    arguments = [
        {"measure": "cve_publications"},
        {"limit": search_kev["limit"]},
        {"identifier": research["identifier"]},
        {"identifier": research["identifier"], "family": "research"},
        *(args for _, args in batch_cases.values()),
        {"filters": advisory_counts["filters"], "group_by": "severity"},
    ]
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app)) as http,
    ):
        assert (await http.post("http://invalid.example/mcp", json={})).status_code == 421
        assert (await http.post("http://invalid.example/mcp/")).status_code == 404
        transport = streamable_http_client("http://127.0.0.1/mcp", http_client=http)
        async with Client(transport, raise_exceptions=False) as client:
            assert await _catalog(client) == stdio
            api.get.assert_not_called()
            api.post.assert_not_called()
            for tool, args in zip(stdio, arguments, strict=True):
                wire = await client.call_tool(tool.name, args)
                assert not wire.is_error, tool.name
                bare = wire.model_copy(update={"meta": None})
                assert len(wire.model_dump_json()) - len(bare.model_dump_json()) == (
                    SETTINGS.max_output_chars - pilot._limit
                )
                assert len(wire.model_dump_json()) <= SETTINGS.max_output_chars
                result = wire.structured_content
                assert result["tool"] == tool.name
                assert result["version"] == "eip-result-v4"
                assert result["trust"] == "untrusted-api-data"
                assert result["read"]["consistency"] == "single_read"
                fields = tool.output_schema["properties"]["data"]["anyOf"][0]["required"]
                assert set(result["data"]) == set(fields)
    assert api.get.await_count == 5
    assert api.post.await_count == 2
    api.aclose.assert_not_called()


def test_legacy_entrypoint_is_v3_only(monkeypatch):
    assert cli.build_parser().parse_args([]).profile == "v3"
    monkeypatch.setattr(sys, "argv", ["eip-mcp-v3", "--profile", "v4"])
    with pytest.raises(SystemExit) as error:
        cli.legacy_entrypoint()
    assert error.value.code == 2
    pilot = Mock()
    monkeypatch.setattr(server, "create_v4_server", lambda settings: pilot)
    assert cli.main(["--profile", "v4"]) == 0
    pilot.run.assert_called_once_with(transport="stdio")


def test_construction_failure_closes_only_owned_client(monkeypatch):
    api = AsyncMock(spec=EipApiClient)
    monkeypatch.setattr(server, "EipApiClient", lambda settings: api)
    monkeypatch.setattr(server, "ResearchServer", Mock(side_effect=ValueError("building")))
    with pytest.raises(ValueError, match="building"):
        server.create_v4_server(SETTINGS, api)
    api.aclose.assert_not_called()
    with pytest.raises(ValueError, match="building"):
        server.create_v4_server(SETTINGS)
    api.aclose.assert_awaited_once()


async def test_catalog_is_immutable_and_shutdown_closes_owned_client(monkeypatch):
    api = AsyncMock(spec=EipApiClient)
    monkeypatch.setattr(server, "EipApiClient", lambda settings: api)
    pilot = server.create_v4_server(SETTINGS)
    (await pilot.list_tools())[0].input_schema.clear()
    assert (await pilot.list_tools())[0].input_schema
    with pytest.raises(MCPError, match="Unknown tool"):
        await pilot.call_tool("get_vulnerability", {})
    async with Client(pilot) as client:
        assert [tool.name for tool in (await client.list_tools()).tools] == NAMES
    api.aclose.assert_awaited_once()


@pytest.mark.parametrize(
    "exception,tool,state",
    [
        (ApiNotFound, "get_advisory", "unresolved"),
        (ApiNotFound, "search_advisories", "unavailable"),
        (ApiInvalidRequest, "search_advisories", "invalid"),
        (ApiUnavailable, "search_advisories", "unavailable"),
        (ApiError, "search_advisories", "unavailable"),
        (RecursionError, "get_advisory", "unavailable"),
    ],
)
async def test_read_failure_is_bounded_and_never_echoes_the_exception(exception, tool, state):
    api = AsyncMock(spec=EipApiClient)
    api.get.side_effect = exception("private upstream response")
    args = {"identifier": "CVE-2024-1234"} if tool == "get_advisory" else {}
    wire = await server.create_v4_server(SETTINGS, api).call_tool(tool, args)
    assert "private upstream response" not in wire.model_dump_json()
    assert len(wire.model_dump_json()) <= 4096
    result = wire.structured_content
    assert wire.is_error and result["state"] == result["issue"]["code"] == state
    assert result["issue"]["retryable"] is (exception == ApiUnavailable)
    assert result["read"]["consistency"] == "unknown"
    assert result["applied"] is result["data"] is None


@pytest.mark.parametrize(
    "data,scope",
    [
        ({"items": [{"refs": ["s2"]}]}, {}),
        ({"family": "affected", "items": [{"refs": ["s2"]}]}, {"family": "affected"}),
        ({"family": "references"}, {"family": "research"}),
        ({"requested": "ID-B"}, {"identifier": "ID-A"}),
        (
            {
                "items": [],
                "page": {
                    "mode": "complete",
                    "represented": 0,
                    "received": 1,
                    "total": 1,
                    "next_cursor": None,
                    "has_more": False,
                },
            },
            {},
        ),
        ({"page": {"represented": 1, "received": 1}, "items": []}, {}),
        (
            {
                "items": [{}],
                "page": {
                    "mode": "cursor",
                    "represented": 1,
                    "received": 100,
                    "next_cursor": "skip",
                    "has_more": True,
                },
            },
            {},
        ),
        (
            {
                "items": [],
                "page": {
                    "mode": "prefix",
                    "represented": 0,
                    "received": 1,
                    "total": 1,
                    "next_cursor": None,
                    "has_more": False,
                },
            },
            {},
        ),
    ],
)
def test_selection_rejects_dangling_citations_wrong_scope_and_skipped_rows(data, scope):
    answer = Answer(Model(), [], sources=[Source(key="s1", source="source")])
    with pytest.raises(ValueError):
        _validate_selection(data, scope, answer)


def test_duplicate_sources_and_unrelated_output_are_rejected():
    source = Source(key="s1", source="one")
    answer = Answer(Model(), [], sources=[source, source])
    with pytest.raises(ValueError, match="Duplicate citation"):
        _validate_selection({}, {}, answer)
    with pytest.raises(ValueError, match="Unexpected result type"):
        bounded("search_advisories", SearchRequest(), [answer], "now", 4096, SearchPage)


async def test_last_character_of_budget_includes_both_channels_and_json_escaping():
    api = AsyncMock(spec=EipApiClient)
    api.get.return_value = {"items": [], "limit": 10, "next_cursor": None}
    request = SearchRequest()
    (answer,) = await search_advisories(api, request)
    answer.lines.append('"\\' * 1100)

    def render(limit):
        return bounded("search_advisories", request, [answer], "now", limit, SearchPage)

    size = len(render(40_000).model_dump_json())
    assert 4096 < size < 40_000
    assert render(size).structured_content["state"] == "empty"
    assert render(size - 1).structured_content["state"] == "too_large"
