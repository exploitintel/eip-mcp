"""Exercise the HTTP input ceiling and recovery through the v4 MCP client."""

import httpx2
import pytest
from mcp import Client

from eip_mcp_v3 import api_client
from eip_mcp_v3.config import Settings
from eip_mcp_v3.v4.server import create_v4_server

SETTINGS = Settings("https://private.invalid", max_output_chars=4096)
SUBJECT = "cve-2099-1234"
BRIEF = f"/api/v1/vulnerabilities/{SUBJECT.upper()}/brief"
ADVISORY = {"identifier": SUBJECT, "include": ["inventory", "summary"]}
PREFIX = {"identifier": SUBJECT, "family": "references"}
CONTINUATION = dict(PREFIX, mode="page", cursor="private-cursor+/=")
BOUNDS = {"published_from": "2024-02-01T00:00:00Z", "published_before": "2024-03-01T00:00:00Z"}
CAP = 64


def _oversized(status=200, *, declared=False):
    class Chunks(httpx2.AsyncByteStream):
        async def __aiter__(self):
            assert not declared, "The declared size already exceeded the cap"
            yield b"private response".ljust(CAP)
            yield b"!"
            pytest.fail("Read past the first oversized chunk")

    headers = {"content-length": str(CAP + 1)} if declared else {}
    return httpx2.Response(status, headers=headers, stream=Chunks())


async def _error(tool, args, response, state, *, retryable=False):
    requests = []

    def respond(request):
        requests.append(request)
        return response

    api = api_client.EipApiClient(SETTINGS, transport=httpx2.MockTransport(respond))
    try:
        async with Client(create_v4_server(SETTINGS, api), raise_exceptions=False) as client:
            wire = await client.call_tool(tool, args)
    finally:
        await api.aclose()
    (request,) = requests
    encoded = wire.model_dump_json()
    assert len(encoded) <= SETTINGS.max_output_chars
    assert "private" not in encoded.lower() and SUBJECT not in encoded.lower()
    result = wire.structured_content
    issue = result["issue"]
    assert wire.is_error and result["state"] == issue["code"] == state
    assert issue["retryable"] is retryable
    assert issue["recovery"] in wire.content[0].text
    assert result["data"] is result["applied"] is result["read"]["revision"] is None
    assert result["read"]["consistency"] == "unknown"
    assert not result["sources"] and not result["omissions"]
    return request, issue


@pytest.mark.parametrize(
    ("tool", "args", "hint"),
    [
        ("get_advisory", ADVISORY, "fewer sections"),
        ("get_advisory", dict(ADVISORY, include=["summary"]), "cannot be reduced"),
        ("get_advisory", dict(ADVISORY, include=["signals", "inventory"]), "cannot be reduced"),
        ("list_evidence", PREFIX, "limit 1"),
        ("list_evidence", dict(PREFIX, limit=1), "cannot be reduced"),
        ("list_evidence", CONTINUATION, "without a cursor and with a smaller limit"),
        ("list_evidence", dict(CONTINUATION, limit=1), "cannot be reduced"),
        ("search_advisories", {"cursor": "private-cursor"}, "smaller limit"),
        ("resolve_advisories", {"identifiers": [SUBJECT, "private"]}, "fewer identifiers"),
        (
            "compare_advisories",
            {"identifiers": [SUBJECT, "private"], "fields": ["cvss", "epss"]},
            "fewer fields",
        ),
        ("count_advisories", {"filters": BOUNDS, "group_by": "severity"}, "Omit group_by"),
        # The API returns the whole series regardless of the local period selection.
        ("get_statistics", {}, "cannot be reduced"),
    ],
)
async def test_input_overflow_suggests_only_possible_reductions(monkeypatch, tool, args, hint):
    monkeypatch.setattr(api_client, "_MAX_RESPONSE_BYTES", CAP)
    response = _oversized(declared=tool == "get_advisory")
    request, issue = await _error(tool, args, response, "too_large")
    assert "input" in issue["message"] and hint in issue["recovery"]
    assert "output" not in issue["recovery"]
    if tool == "list_evidence":
        assert request.method == "GET"
        assert request.url.path == f"/api/v1/vulnerabilities/{SUBJECT.upper()}/evidence"
        assert request.url.params.get("cursor") == args.get("cursor")
        assert request.url.params["limit"] == str(args.get("limit", 5))


@pytest.mark.parametrize(
    ("status", "state"),
    [(400, "invalid"), (422, "invalid"), (404, "unavailable"), (409, "unavailable")],
)
async def test_oversized_error_preserves_status_without_inferring_missing_or_stale(
    monkeypatch, status, state
):
    monkeypatch.setattr(api_client, "_MAX_RESPONSE_BYTES", CAP)
    response = _oversized(status, declared=status in {400, 404})
    _, issue = await _error("list_evidence", CONTINUATION, response, state)
    assert "smaller limit" not in issue["recovery"]


@pytest.mark.parametrize("status", [429, 503])
@pytest.mark.parametrize("oversized", [False, True])
async def test_transient_status_remains_retryable_even_with_large_error_body(
    monkeypatch, status, oversized
):
    monkeypatch.setattr(api_client, "_MAX_RESPONSE_BYTES", CAP)
    response = (
        _oversized(status, declared=status == 429)
        if oversized
        else httpx2.Response(status, json={"detail": "private response"})
    )
    await _error("get_advisory", ADVISORY, response, "unavailable", retryable=True)


@pytest.mark.parametrize(
    ("payload", "state"),
    [
        ({"detail": "Not Found"}, "unavailable"),
        ({"detail": "vulnerability not found", "extra": "private"}, "unavailable"),
        ({"detail": "vulnerability not found"}, "unresolved"),
    ],
)
async def test_only_exact_missing_advisory_is_unresolved_without_detail_fallback(payload, state):
    response = httpx2.Response(404, json=payload)
    request, _ = await _error("get_advisory", ADVISORY, response, state)
    assert request.method == "GET" and request.url.path == BRIEF
    assert request.url.params.multi_items() == [("include", group) for group in ADVISORY["include"]]


async def test_brief_post_never_reaches_transport():
    def unexpected(request):
        pytest.fail("Brief POST reached transport")

    api = api_client.EipApiClient(SETTINGS, transport=httpx2.MockTransport(unexpected))
    try:
        with pytest.raises(ValueError, match="GET only"):
            await api.post(BRIEF, {})
    finally:
        await api.aclose()
