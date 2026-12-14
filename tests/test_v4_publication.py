"""Reverse lookup is an exclusive, one-request search of direct review assignments."""

import httpx2
import pytest
from jsonschema import Draft202012Validator
from markdown_it import MarkdownIt
from mcp import Client

from eip_mcp_v3.api_client import EipApiClient
from eip_mcp_v3.config import Settings
from eip_mcp_v3.v4.server import create_v4_server

PATH = "/api/v1/research/advisories"
REQUEST = "HTTPS://Author.invalid:443/Article/?key=a%2Bb&key=&utm_test=1#part"
CANONICAL = "https://author.invalid/Article?key=a%2Bb&key="
REVISION = "sha256:" + "3" * 64
CURSOR = "opaque+/="


def _row(cve_id, preferred=None):
    return {
        "cve_id": cve_id,
        "identifier": preferred or cve_id,
        "published_at": "2026-01-01T12:00:00Z",
        "title": "Example",
        "title_provider": "Registry",
        "title_source": "eip-title-analysis",
    }


@pytest.fixture
def page(research):
    (article,) = research["research_resources"]["items"]
    publication = {
        k: v for k, v in article.items() if k not in {"summary", "subject", "claims", "sources"}
    }
    return {
        "requested_url": REQUEST,
        "publication_url": CANONICAL,
        "visibility": "public_search",
        "sort": "cve_id",
        "revision": REVISION,
        "limit": 2,
        "start": 1,
        "total": 3,
        "next_cursor": CURSOR,
        "publication": dict(publication, url=CANONICAL),
        "items": [_row("CVE-2026-10000", "GHSA-2345-6789-cfgh"), _row("CVE-2026-2000")],
    }


async def _call(payload, *, status=200, budget=40_000, **params):
    seen = []

    def handle(request):
        seen.append(request)
        return httpx2.Response(status, json=payload)

    settings = Settings("https://api.invalid", max_output_chars=budget)
    api = EipApiClient(settings, transport=httpx2.MockTransport(handle))
    args = {"publication_url": REQUEST, **params}
    try:
        pilot = create_v4_server(settings, api)
        wire = await pilot.call_tool("search_advisories", args)
    finally:
        await api.aclose()
    result = wire.structured_content
    assert len(wire.model_dump_json()) <= budget
    if status == 200 and result["state"] == "invalid":
        assert not seen
    else:
        (request,) = seen
        assert request.method == "GET" and request.url.host == "api.invalid"
        assert request.url.path == PATH
        expected = {"limit": "10", **{k: str(v) for k, v in args.items()}}
        assert dict(request.url.params) == expected
    if wire.is_error:
        assert result["data"] is result["applied"] is result["read"]["revision"] is None
        assert not result["sources"] and not result["omissions"]
        assert "private" not in wire.model_dump_json()
    return result, wire.content[0].text


async def test_get_only_lookup_and_exclusive_published_schema(page):
    seen = []

    def handle(request):
        seen.append(request)
        return httpx2.Response(200, json=page)

    settings = Settings("https://api.invalid")
    api = EipApiClient(settings, transport=httpx2.MockTransport(handle))
    try:
        with pytest.raises(ValueError, match="GET only"):
            await api.post(PATH, {})
        async with Client(create_v4_server(settings, api), raise_exceptions=False) as client:
            catalog = (await client.list_tools()).tools
            tool = next(t for t in catalog if t.name == "search_advisories")
            schema = Draft202012Validator(tool.input_schema)
            args = {"publication_url": REQUEST, "limit": 100, "cursor": CURSOR}
            schema.validate(args)
            for other in ({"filters": {}}, {"query": "abc"}, {"sort": "published"}):
                assert not schema.is_valid(args | other)
                wire = await client.call_tool(tool.name, args | other)
                assert wire.is_error and wire.structured_content["state"] == "invalid"
            assert not seen
            wire = await client.call_tool(tool.name, {"publication_url": REQUEST, "limit": 2})
            assert not wire.is_error and len(seen) == 1
            Draft202012Validator(tool.output_schema).validate(wire.structured_content)
    finally:
        await api.aclose()


@pytest.mark.parametrize(
    "url",
    [
        None,
        "file:///x",
        "https:///x",
        "https://u:private@x.test/",
        "https://x.test:0",
        "https://x.test:",
        "https://x.test:65536",
        "https://[::1]/",
        "https://-bad.test/",
        "https://x.test/\\a",
        "https://x.test/a b",
        "https://x.test/a\nb",
        "https://x.test/%0d",
        "https://x.test/%5c",
        "https://x.test/%2",
        "https://x.test/%ff",
        "https://x.test/\u202e",
        "https://x.test/\ud800",
        "https://x.test/" + "a" * 4000,
    ],
)
async def test_invalid_publication_url_never_leaves_mcp(url):
    result, _ = await _call({}, publication_url=url)
    assert result["state"] == "invalid"


async def test_direct_lookup_pages_preserve_identity_review_provenance_and_position(page):
    result, text = await _call(page, limit=2)
    assert result["state"] == "ok"
    assert result["applied"] == {"publication_url": REQUEST, "limit": 2}
    assert result["read"]["revision"] == REVISION and REVISION in text
    data = result["data"]
    assert data["visibility"] == "public_search" and data["sort"] == "cve_id"
    assert data["publication_url"] == CANONICAL and CANONICAL in text
    raw = page["publication"]
    source, title = result["sources"]
    assert source == {**raw["provenance"], "key": "s1", "url": CANONICAL}
    assert data["publication"] == {
        **{k: v for k, v in raw.items() if k != "provenance"},
        "refs": ["s1"],
    }
    assert "Direct assignments" in text and "generated by a model" in text
    assert f"published ` {raw['published_at']} ` [s1]" in text
    assert "Advisory publication may be a catalog date." in text
    assert "apply only to titles" not in text
    assert text.count("[s1] = ") == 1 and text.count("[s2] = ") == 1
    assert data["page"] == {
        "mode": "cursor",
        "start": 1,
        "received": 2,
        "represented": 2,
        "total": 3,
        "has_more": True,
        "next_cursor": CURSOR,
    }
    for ref, row in zip(data["items"], page["items"], strict=True):
        assert ref["refs"] == ["s1"] and ref["title"]["refs"] == [title["key"]]
        assert "poc_count" not in ref
        assert f"` {row['cve_id']} ` [s1] | preferred" in text
        assert f"` {row['title']} ` [{title['key']}]" in text
        for k in ("cve_id", "identifier"):
            assert ref[k] == row[k] and row[k] in text
        assert ref["published"] == row["published_at"] and ref["published"] in text
    assert CURSOR in text
    last = dict(
        _row("CVE-2026-3000"), title=None, title_source=None, title_provider=None, published_at=None
    )
    page.update(items=[last], start=3, next_cursor=None)
    result, text = await _call(page, limit=2, cursor=data["page"]["next_cursor"])
    assert result["state"] == "ok" and CURSOR not in text
    data = result["data"]
    assert data["page"]["start"] == 3 and data["page"]["has_more"] is False
    assert data["items"][0]["published"] is data["items"][0]["title"] is None
    assert result["sources"] == [source]


async def test_no_public_match_does_not_infer_a_review(page):
    page.update(items=[], total=0, start=0, publication=None, next_cursor=None, limit=10)
    result, text = await _call(page)
    assert result["state"] == "empty" and result["data"]["page"]["start"] == 0
    assert result["data"]["publication_url"] == CANONICAL and "public search" in text
    assert "publication" not in result["data"] and not result["sources"]


@pytest.mark.parametrize("limit", [1, 10])
async def test_oversized_empty_result_never_implies_an_assignment(page, limit):
    long_url = "https://example.org/" + "a" * 1500
    page.update(
        items=[],
        total=0,
        start=0,
        publication=None,
        next_cursor=None,
        limit=limit,
        requested_url=long_url,
        publication_url=long_url,
    )
    result, _ = await _call(page, limit=limit, publication_url=long_url)
    assert result["state"] == "empty"
    result, text = await _call(page, limit=limit, publication_url=long_url, budget=4096)
    assert result["state"] == "too_large"
    assert "assignment" not in text and "smaller limit" not in text


@pytest.mark.parametrize(
    "change",
    [
        {"requested_url": CANONICAL},
        {"publication_url": REQUEST},
        {"publication": None},
        {"sort": "published"},
        {"visibility": "all"},
        {"revision": "bad"},
        {"total": 65},
        {"start": 0},
        {"start": 2},
        {"limit": 3},
        {"items": []},
        {"next_cursor": None},
        {"items": [_row("CVE-2026-1234")] * 2},
        {"items": [_row("CVE-2026-9999"), _row("CVE-2026-1234")]},
        {"items": [_row("CVE-2026-1234"), _row("bad")]},
    ],
)
async def test_reject_inconsistent_lookup(page, change):
    result, text = await _call(page | change, limit=2)
    assert result["state"] == "unavailable" and CURSOR not in text


@pytest.mark.parametrize(
    "field", ["source", "provider", "native_id", "pointer", "fingerprint", "record_key"]
)
async def test_incomplete_or_unrelated_attribution_stops_a_page(page, field):
    page["publication"]["provenance"][field] = "" if field == "record_key" else "different"
    result, _ = await _call(page, limit=2)
    assert result["state"] == "unavailable"


@pytest.mark.parametrize(
    "status,detail,params,state",
    [
        (404, "Not Found", {}, "unavailable"),
        (404, "vulnerability not found", {}, "unavailable"),
        (409, "private", {"cursor": CURSOR}, "unavailable"),
        (409, "evidence revision changed", {}, "unavailable"),
        (409, "evidence revision changed", {"cursor": CURSOR}, "stale"),
        (422, "private", {"cursor": CURSOR}, "invalid"),
    ],
)
async def test_no_fallback_or_retry(status, detail, params, state):
    result, _ = await _call({"detail": detail}, status=status, **params)
    assert result["state"] == state


async def test_unsafe_markdown_is_inert_and_oversize_has_no_continuation(page):
    page["publication"]["title"] = "```\n![x](https://elsewhere.invalid)"
    result, text = await _call(page, limit=2)
    assert result["state"] == "ok"
    for t in MarkdownIt("commonmark").parse(text):
        assert all(
            part.type not in {"link_open", "image", "html_inline", "html_block", "fence"}
            for part in (t, *(t.children or []))
        )
    page["items"][1]["title"] = "x" * 40000
    result, text = await _call(page, limit=2)
    assert result["state"] == "too_large" and CURSOR not in text
    page.update(limit=1, items=page["items"][1:])
    result, text = await _call(page, limit=1)
    assert result["state"] == "too_large" and "smaller limit" not in text
