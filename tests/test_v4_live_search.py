"""Opt-in public metadata checks against the very page the MCP server received."""

import os
from datetime import datetime, timedelta

import pytest

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS

pytestmark = pytest.mark.skipif(
    not os.environ.get("EIP_MCP_TEST_API_BASE_URL"),
    reason="set EIP_MCP_TEST_API_BASE_URL to run live tests",
)


async def checked_search(live, **args):
    server, api = live
    start = len(api.reads)
    wire = await server.call_tool("search_advisories", args)
    assert len(wire.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
    assert not wire.is_error, wire.structured_content["issue"]
    ((path, params, raw),) = api.reads[start:]
    applied = {"limit": 10, "sort": "published", "filters": {}, **args}
    expected = {"limit": applied["limit"], "sort": applied["sort"], **applied["filters"]}
    if "query" in args:
        expected["q"] = args["query"]
    if "cursor" in args:
        expected["cursor"] = args["cursor"]
    assert path == "/api/v1/vulnerabilities" and params == expected

    result, text = wire.structured_content, wire.content[0].text
    data = result["data"]
    rows, cursor = raw["items"], raw["next_cursor"]
    assert result["state"] == ("ok" if rows else "empty")
    assert result["applied"] == applied and data["sort"] == applied["sort"]
    assert data["page"] == {
        "mode": "cursor",
        "total": None,
        "received": len(rows),
        "represented": len(rows),
        "has_more": cursor is not None,
        "next_cursor": cursor,
    }
    sources = {s["key"]: (s["source"], s["provider"]) for s in result["sources"]}
    pos = 0
    for item, row in zip(data["items"], rows, strict=True):
        assert item["identifier"] == row["identifier"]
        assert item["published"] == row["published_at"]
        if applied["filters"].get("without_pocs"):
            assert item["poc_count"] == row["poc_count"] == 0
        else:
            assert "poc_count" not in item
        for value in (item["identifier"], item["published"]):
            if value:
                pos = text.index(value, pos) + len(value)
        if row["title"] is None:
            assert item["title"] is None
        else:
            title = item["title"]
            assert title["state"] == "reported" and title["value"] == row["title"]
            (key,) = title["refs"]
            assert sources[key] == (row["title_source"], row["title_provider"])
    if cursor:
        assert cursor in text[pos:]
    if "query" not in args and len(rows) > 1:
        key = {"published": "published_at", "cvss": "cvss_score", "epss": "epss_score"}[
            applied["sort"]
        ]
        values = [row[key] for row in rows if row[key] is not None]
        assert all(row[key] is None for row in rows[len(values) :])
        if key == "published_at":
            values = [datetime.fromisoformat(value) for value in values]
        assert values == sorted(values, reverse=True)
    return rows, data["page"]["next_cursor"]


@pytest.mark.parametrize("limit", [10, 25, 100])
async def test_complete_pages_and_continuation(v4_live, limit):
    first, cursor = await checked_search(v4_live, limit=limit)
    assert len(first) == limit and cursor
    assert sum(row["published_at"] is not None for row in first) > 1
    if limit == 100:
        second, following = await checked_search(v4_live, limit=limit, cursor=cursor)
        assert len(second) == limit and following and following != cursor
        assert {r["entity_id"] for r in first}.isdisjoint(r["entity_id"] for r in second)


@pytest.mark.parametrize("sort", ["cvss", "epss"])
async def test_score_sort_preserves_api_order(v4_live, sort):
    rows, _ = await checked_search(v4_live, sort=sort, limit=10)
    assert len(rows) == 10 and sum(row[f"{sort}_score"] is not None for row in rows) > 1


async def test_identifier_query_kev_and_inclusive_publication_boundary(v4_live):
    rows, _ = await checked_search(v4_live, filters={"cisa_kev": True})
    assert rows and all(row["cisa_kev"] for row in rows)
    sample = next(r for r in rows if r["published_at"] and r["identifier"].startswith("CVE-"))
    query = sample["identifier"]
    when = datetime.fromisoformat(sample["published_at"])
    for cutoff in (when, when + timedelta(microseconds=1)):
        hits, _ = await checked_search(
            v4_live, query=query, filters={"published_from": cutoff.isoformat()}, limit=5
        )
        assert all(datetime.fromisoformat(r["published_at"]) >= cutoff for r in hits)
        if cutoff == when:
            assert hits and hits[0]["identifier"] == query
        else:
            assert sample["entity_id"] not in {r["entity_id"] for r in hits}


async def test_zero_linked_pocs_filter_and_continuation(v4_live):
    filters = {
        "published_from": "2026-01-01T00:00:00Z",
        "severity": ["CRITICAL", "HIGH"],
        "without_pocs": True,
    }
    first, cursor = await checked_search(v4_live, filters=filters, limit=10)
    assert len(first) == 10 and cursor
    second, following = await checked_search(v4_live, filters=filters, limit=10, cursor=cursor)
    assert len(second) == 10 and following != cursor
    assert {row["entity_id"] for row in first}.isdisjoint(row["entity_id"] for row in second)
    server, api = v4_live
    before = len(api.reads)
    detail = await server.call_tool(
        "get_advisory", {"identifier": first[0]["identifier"], "include": ["summary"]}
    )
    assert not detail.is_error
    assert detail.structured_content["data"]["available"]["pocs"] == 0
    assert len(api.reads) == before + 1

    with_pocs, _ = await checked_search(v4_live, query="CVE-2021-44228", limit=1)
    assert with_pocs[0]["identifier"] == "CVE-2021-44228"
    assert with_pocs[0]["poc_count"] > 0
    filtered, _ = await checked_search(
        v4_live, query="CVE-2021-44228", filters={"without_pocs": True}, limit=1
    )
    assert all(row["entity_id"] != with_pocs[0]["entity_id"] for row in filtered)


async def test_severity_and_weakness_membership(v4_live):
    levels = ["MEDIUM", "LOW"]
    rows, _ = await checked_search(v4_live, filters={"severity": levels})
    assert rows and all(r["cvss_severity"] in levels for r in rows)
    _, api = v4_live
    directory = await api.get("/api/v1/weaknesses", {"limit": 1})
    cwe = directory["items"][0]["cwe_id"]
    rows, _ = await checked_search(v4_live, filters={"cwe": cwe})
    assert rows and all(cwe in r["cwe_ids"] for r in rows)


@pytest.mark.parametrize(
    "scope,member,field",
    [("vendor", "product", "product"), ("ecosystem", "package", "package_name")],
)
async def test_directory_filters_restrict_search(v4_live, scope, member, field):
    # Search rows omit these relationships. Use directory values and change just
    # one predicate per negative control to detect a silently ignored filter.
    _, api = v4_live
    directory = await api.get(f"/api/v1/{scope}s", {"limit": 1})
    name = directory["items"][0][scope]
    members = await api.get(f"/api/v1/{member}s", {scope: name, "limit": 1})
    for key, extra in [(scope, {}), (member, {member: members["items"][0][field]})]:
        filters = {scope: name, **extra}
        rows, _ = await checked_search(v4_live, filters=filters, limit=3)
        assert rows
        filters[key] = "eip-test-no-such-entry-8fcad7f3"
        empty, _ = await checked_search(v4_live, filters=filters, limit=3)
        assert not empty
