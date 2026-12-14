"""Check public aggregate and bounded search results against their respective API reads."""

from datetime import datetime

import pytest

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS

WINDOW = {"published_from": "2024-01-31T00:00:00Z", "published_before": "2024-02-02T00:00:00Z"}


@pytest.mark.parametrize(
    "group_by,levels",
    [
        ("none", None),
        ("severity", None),
        ("severity", ["LOW", "HIGH"]),
        ("publication_month", None),
    ],
)
async def test_count_matches_one_api_aggregate(v4_live, group_by, levels):
    server, api = v4_live
    filters = WINDOW if levels is None else dict(WINDOW, severity=levels)
    args = {"filters": filters, "group_by": group_by}
    wire = await server.call_tool("count_advisories", args)
    assert len(wire.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
    result = wire.structured_content
    assert result["state"] == "ok", result["issue"]
    ((path, params, raw),) = api.reads
    assert path == "/api/v1/vulnerabilities/counts"
    assert params == dict(filters, group_by=group_by)
    assert result["read"]["revision"] == raw["revision"]
    assert result["applied"] == args
    data = result["data"]
    assert data == {k: v for k, v in raw.items() if k != "revision"}
    assert data["group_by"] == group_by and data["total"] > 0
    assert data["filters"] == (WINDOW if levels is None else dict(WINDOW, severity=sorted(levels)))
    if group_by == "none":
        assert data["groups"] == [] and data["missing"] == 0
    else:
        assert sum(g["count"] for g in data["groups"]) + data["missing"] == data["total"]
        keys = [g["key"] for g in data["groups"]]
        if levels:
            assert set(keys) <= set(levels) and data["missing"] == 0
        if group_by == "publication_month":
            assert keys == ["2024-01", "2024-02"] and data["missing"] == 0


async def test_search_upper_bound_holds_on_both_pages(v4_live):
    server, api = v4_live
    args = {"filters": WINDOW, "limit": 3}
    seen = set()
    lower = datetime.fromisoformat(WINDOW["published_from"])
    upper = datetime.fromisoformat(WINDOW["published_before"])
    for page in range(2):
        wire = await server.call_tool("search_advisories", args)
        result = wire.structured_content
        assert result["state"] == "ok", result["issue"]
        ((path, params, raw),) = api.reads[page:]
        assert path == "/api/v1/vulnerabilities"
        assert params == dict(
            WINDOW, limit=3, sort="published", **({"cursor": args["cursor"]} if page else {})
        )
        data = result["data"]
        assert data["published_before"] == raw["published_before"] == WINDOW["published_before"]
        assert len(data["items"]) == 3
        for item, source in zip(data["items"], raw["items"], strict=True):
            assert item["identifier"] == source["identifier"]
            assert item["published"] == source["published_at"]
            assert lower <= datetime.fromisoformat(item["published"]) < upper
            assert source["entity_id"] not in seen
            seen.add(source["entity_id"])
        token = data["page"]["next_cursor"]
        assert token == raw["next_cursor"]
        if not page:
            assert token
            args["cursor"] = token
