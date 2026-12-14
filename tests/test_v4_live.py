"""Opt-in comparisons against bounded public metadata from the same API read."""

import os

import pytest

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS
from eip_mcp_v3.text import inline

pytestmark = pytest.mark.skipif(
    not os.environ.get("EIP_MCP_TEST_API_BASE_URL"),
    reason="set EIP_MCP_TEST_API_BASE_URL to run live tests",
)


async def _call(live, tool, **arguments):
    server, api = live
    result = await server.call_tool(tool, arguments)
    out = result.structured_content
    assert not result.is_error, out["issue"]
    assert len(result.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
    assert out["read"]["consistency"] == "single_read"
    ((path, params, raw),) = api.reads
    assert not params
    if "identifier" in arguments:
        assert path == "/api/v1/vulnerabilities/" + arguments["identifier"].upper()
    else:
        assert path == "/api/v1/statistics/trends"
    return raw, out, result.content[0].text


def _citation(out, text, refs, provenance, url=None):
    (key,) = refs
    (source,) = [s for s in out["sources"] if s["key"] == key]
    assert {k: source[k] for k in provenance} == provenance
    assert source["url"] == url
    assert text.count(f"[{key}]") >= 2
    if url:
        assert inline(url, max_len=DEFAULT_MAX_OUTPUT_CHARS) in text


async def test_completed_publication_window(v4_live):
    start, stop = "2024-12-01", "2026-12-01"
    raw, out, text = await _call(
        v4_live, "get_statistics", measure="cve_publications", from_period=start, before_period=stop
    )
    assert out["state"] == "ok"
    assert out["read"]["data_as_of"] == raw["as_of"] and raw["as_of"] in text
    data = out["data"]
    assert (data["from_period"], data["before_period"], data["gaps"]) == (start, stop, [])
    expected = [
        (p["period"], p["count"])
        for p in raw["cve_published"]["points"]
        if start <= p["period"] < stop
    ]
    assert len(expected) == 24
    assert [(p["period"], p["count"]) for p in data["points"]] == expected
    assert [line for line in text.splitlines() if line.startswith("- ")] == [
        f"- {inline(month)} {inline(count)}" for month, count in expected
    ]


async def test_alias_summary_and_provenance(v4_live):
    alias = "GHSA-rf94-f4r9-6gxh"
    raw, out, text = await _call(v4_live, "get_advisory", identifier=alias, include=["summary"])
    data = out["data"]
    assert data["requested"] == alias and alias in text
    assert data["identifier"] == raw["identifier"] == "CVE-2025-0282"
    assert data["identifiers"] == raw["identifiers"]
    assert data["canonical"] == "/vuln/" + raw["identifier"] and data["canonical"] in text
    assert data["available"]["references"] == raw["references"]["total"]
    for field in ("title", "description", "published", "tracked_since"):
        fact = data["summary"][field]
        if raw[field] is None:
            assert fact == {"state": "absent", "value": None, "refs": []}
        else:
            assert fact["value"] == raw[field]["value"]
            _citation(out, text, fact["refs"], raw[field]["provenance"])


async def test_rejected_lifecycle_preserves_source_reasons(v4_live):
    raw, out, text = await _call(
        v4_live, "get_advisory", identifier="CVE-2023-1015", include=["lifecycle"]
    )
    data = out["data"]
    assert data["rejected"] is raw["rejected"] is True
    assert data["withdrawn"] is raw["withdrawn"] is False
    assert data["search_excluded"] is raw["search_excluded"]
    assert any(row["rejected"] and row["reasons"] for row in data["lifecycle"])
    for row, source in zip(data["lifecycle"], raw["lifecycle"]["items"], strict=True):
        _citation(out, text, row["refs"], {k: v for k, v in source.items() if k != "data"})
        original = source["data"]
        for field in ("state", "vulnerability_id", "rejected", "withdrawn"):
            assert row[field] == original[field]
        assert row["reasons"] == [
            {"lang": r["lang"], "value": r["value"]} for r in original["reasons"]
        ]
        assert all(inline(r["value"]) in text for r in row["reasons"])


async def test_affected_prefix_keeps_detail_boundaries(v4_live):
    raw, out, text = await _call(
        v4_live, "list_evidence", identifier="CVE-2024-46886", family="affected", limit=5
    )
    collection = raw["affected"]
    page = out["data"]["page"]
    assert out["state"] == "partial" and collection["truncated"]
    assert page["total"] == collection["total"] > page["received"] == len(collection["items"])
    assert page["represented"] == 5 and page["next_cursor"] is None
    assert {o["reason"] for o in out["omissions"]} == {"api_prefix", "mcp_limit"}
    for row, original in zip(out["data"]["items"], collection["items"][:5], strict=True):
        assert row["content"] == original["data"]
        _citation(out, text, row["refs"], {k: v for k, v in original.items() if k != "data"})


@pytest.mark.parametrize(
    "identifier, family, field",
    [
        ("CVE-2021-44228", "references", "references"),
        ("CVE-2026-15409", "research", "research_resources"),
    ],
)
async def test_evidence_prefix_preserves_whole_cited_rows(v4_live, identifier, family, field):
    limit = 5
    raw, out, text = await _call(
        v4_live, "list_evidence", identifier=identifier, family=family, limit=limit
    )
    collection = raw[field]
    received = len(collection["items"])
    rows = out["data"]["items"]
    n = len(rows)
    assert out["state"] == "partial"
    assert 0 < n <= limit and n == len(out["sources"])
    assert out["data"]["page"] == {
        "mode": "prefix",
        "received": received,
        "represented": n,
        "total": collection["total"],
        "has_more": True,
        "next_cursor": None,
    }
    omitted = {o["reason"] for o in out["omissions"]}
    assert ("api_prefix" in omitted) == collection["truncated"]
    if family == "references":
        assert collection["total"] > 25 and n == limit and "mcp_limit" in omitted
    else:
        assert n < min(received, limit) and "mcp_budget" in omitted
        assert any(row["content"]["claims"] for row in rows)
    for row, source in zip(rows, collection["items"][:n], strict=True):
        if family == "references":
            assert row["content"] == source["data"]
            origin = {k: v for k, v in source.items() if k != "data"}
            _citation(out, text, row["refs"], origin, source["data"]["url"])
            continue
        _citation(out, text, row["refs"], source["provenance"], source["url"])
        content = row["content"]
        assert content["resource_id"] == source["resource_id"]
        assert content["sources"] == source["sources"]
        for claim, original in zip(content["claims"], source["claims"], strict=True):
            assert claim == dict(original, refs=row["refs"])
            fields = [
                claim["support"],
                claim["category"],
                claim["statement"],
                *claim["source_urls"],
            ]
            spans = [inline(value, max_len=DEFAULT_MAX_OUTPUT_CHARS) for value in fields]
            marker = f"[{row['refs'][0]}]"
            assert any(
                marker in line and all(s in line for s in spans) for line in text.splitlines()
            )
