"""Each revision-bound MCP page must exactly represent its one underlying GET."""

import pytest

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS
from eip_mcp_v3.text import inline


@pytest.mark.parametrize(
    "identifier,family,limit",
    [
        ("CVE-2021-44228", "references", 25),
        ("CVE-2026-15409", "research", 1),
        ("GHSA-rf94-f4r9-6gxh", "references", 5),
        ("CVE-2021-44228", "research", 5),
    ],
)
async def test_follow_evidence_pages_without_skipping_claims(v4_live, identifier, family, limit):
    server, api = v4_live
    args = {"identifier": identifier, "mode": "page", "family": family, "limit": limit}
    seen = set()
    revision = total = None
    for index in range(20):
        wire = await server.call_tool("list_evidence", args)
        assert len(wire.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
        result, text = wire.structured_content, wire.content[0].text
        assert not wire.is_error, result["issue"]
        assert len(api.reads) == index + 1
        path, params, raw = api.reads[-1]
        assert path == f"/api/v1/vulnerabilities/{identifier.upper()}/evidence"
        assert params == {k: v for k, v in args.items() if k not in {"identifier", "mode"}}
        assert result["applied"] == args and not result["omissions"]
        if index == 0:
            revision, total = raw["revision"], raw["total"]
        assert revision == raw["revision"] == result["read"]["revision"] and revision in text
        data = result["data"]
        assert data["requested"] == identifier and data["identifier"] == raw["identifier"]
        assert data["family"] == raw["family"] == family
        page = data["page"]
        assert page["start"] == raw["start"] == (len(seen) + 1 if total else 0)
        assert page["total"] == raw["total"] == total
        assert page["received"] == page["represented"] == len(raw["items"])
        assert result["state"] == ("ok" if total else "empty")
        sources = {source["key"]: source for source in result["sources"]}
        for row, original in zip(data["items"], raw["items"], strict=True):
            (key,) = row["refs"]
            assert text.count(f"[{key}] = ") == 1
            content = row["content"]
            if family == "references":
                assert content == original["data"]
                provenance = {k: v for k, v in original.items() if k != "data"}
            else:
                provenance = original["provenance"]
                for claim, raw_claim in zip(content["claims"], original["claims"], strict=True):
                    assert claim == {**raw_claim, "refs": [key]}
                    assert inline(claim["support"]) in text
                assert content["sources"] == original["sources"]
                assert content["resource_id"] == original["resource_id"]
            assert all(sources[key][k] == v for k, v in provenance.items())
            assert sources[key]["url"] == content["url"] and content["url"] not in seen
            seen.add(content["url"])
        cursor = page["next_cursor"]
        assert cursor == raw["next_cursor"]
        if cursor is None:
            break
        assert cursor in text and cursor != args.get("cursor")
        args["cursor"] = cursor
    assert cursor is None and len(seen) == total
    if identifier == "CVE-2021-44228" and family == "references":
        assert total > 100
    if limit == 1:
        assert total > 1
