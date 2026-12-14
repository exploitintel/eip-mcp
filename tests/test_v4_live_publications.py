"""Public assignment identity, scope and citation coverage through the v4 profile."""

import pytest

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS

ARTICLE = "https://advisory.splunk.com/advisories/SVD-2026-0808"


async def test_follow_publication_assignments(v4_live):
    server, api = v4_live
    supplied = ARTICLE + "/?utm_campaign=pilot#references"
    args = {"publication_url": supplied, "limit": 5}
    keys = []
    revision = None
    for index in range(13):  # The feed accepts up to 64 direct assignments.
        wire = await server.call_tool("search_advisories", args)
        result, text = wire.structured_content, wire.content[0].text
        assert not wire.is_error, result["issue"]
        assert len(wire.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
        assert len(api.reads) == index + 1
        path, params, raw = api.reads[-1]
        assert path == "/api/v1/research/advisories" and params == args == result["applied"]
        assert raw["requested_url"] == supplied
        data = result["data"]
        assert data["publication_url"] == raw["publication_url"] == ARTICLE
        assert data["sort"] == "cve_id" and data["visibility"] == "public_search"
        revision = revision or raw["revision"]
        assert result["read"]["revision"] == revision == raw["revision"] and revision in text
        sources = {source["key"]: source for source in result["sources"]}
        publication = data["publication"]
        (ref,) = publication["refs"]
        assert sources[ref]["url"] == ARTICLE
        assert all(sources[ref][k] == v for k, v in raw["publication"]["provenance"].items())
        for field, value in raw["publication"].items():
            if field != "provenance":
                assert publication[field] == value
        page = data["page"]
        assert page["start"] == raw["start"] == len(keys) + 1
        assert page["total"] == raw["total"] > 5
        assert page["received"] == page["represented"] == len(raw["items"])
        for item, row in zip(data["items"], raw["items"], strict=True):
            assert item["cve_id"] == row["cve_id"] and item["cve_id"] in text
            assert item["identifier"] == row["identifier"] and item["identifier"] in text
            assert item["published"] == row["published_at"] and item["refs"] == [ref]
            if row["title"] is None:
                assert item["title"] is None
            else:
                assert item["title"]["value"] == row["title"]
                (key,) = item["title"]["refs"]
                assert sources[key]["source"] == row["title_source"]
                assert sources[key]["provider"] == row["title_provider"]
            keys.append(item["cve_id"])
        cursor = page["next_cursor"]
        assert cursor == raw["next_cursor"]
        if cursor is None:
            break
        assert cursor in text and cursor != args.get("cursor")
        args["cursor"] = cursor
    assert cursor is None and len(keys) == page["total"] and keys == sorted(set(keys))


@pytest.mark.parametrize(
    "url", [ARTICLE + "?edition=unknown", "https://example.invalid/unassigned"]
)
async def test_unmatched_publication_is_empty(v4_live, url):
    server, api = v4_live
    result = (
        await server.call_tool("search_advisories", {"publication_url": url})
    ).structured_content
    assert len(api.reads) == 1 and api.reads[0][1] == {"publication_url": url, "limit": 10}
    assert result["state"] == "empty" and result["sources"] == []
    data = result["data"]
    assert data["publication_url"] == url and data.get("publication") is None and not data["items"]
    assert data["page"]["total"] == data["page"]["start"] == 0
    assert data["page"]["next_cursor"] is None
