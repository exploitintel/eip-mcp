"""Match whole affected statements and their exact sources across the detail cap."""

import pytest

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS


@pytest.mark.parametrize(
    "identifier,limit",
    [
        ("CVE-2024-46886", 25),
        ("CVE-2024-0841", 3),
        ("CVE-2021-44228", 5),
        ("CVE-2023-1015", 5),
    ],
)
async def test_affected_pages_keep_visible_statements_separate(v4_live, identifier, limit):
    server, api = v4_live
    args = {"identifier": identifier, "family": "affected", "mode": "page", "limit": limit}
    rows = []
    revision = total = None
    for index in range(20):
        wire = await server.call_tool("list_evidence", args)
        result, text = wire.structured_content, wire.content[0].text
        assert not wire.is_error, result["issue"]
        assert len(wire.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
        assert len(api.reads) == index + 1
        path, params, raw = api.reads[-1]
        assert path == f"/api/v1/vulnerabilities/{identifier}/evidence"
        assert params == {k: v for k, v in args.items() if k not in {"identifier", "mode"}}
        assert result["applied"] == args and not result["omissions"]
        if index == 0:
            revision, total = raw["revision"], raw["total"]
        assert revision == raw["revision"] == result["read"]["revision"] and revision in text
        assert result["state"] == ("ok" if total else "empty")
        data = result["data"]
        assert data["family"] == raw["family"] == "affected"
        page = data["page"]
        assert page["total"] == raw["total"] == total
        assert page["start"] == raw["start"] == (len(rows) + 1 if total else 0)
        assert page["received"] == page["represented"] == len(raw["items"])
        for item, source, claim in zip(data["items"], result["sources"], raw["items"], strict=True):
            assert item["content"] == claim["data"]
            assert item["refs"] == [source["key"]]
            assert all(source[k] == v for k, v in claim.items() if k != "data")
            assert text.count(f"[{source['key']}] = ") == 1
            assert text.count(f"[{source['key']}]") >= 2
            rows.append(item["content"])
        cursor = page["next_cursor"]
        assert cursor == raw["next_cursor"]
        if cursor is None:
            break
        assert cursor in text and cursor != args.get("cursor")
        args["cursor"] = cursor
    assert cursor is None and len(rows) == total
    if identifier == "CVE-2024-46886":
        assert total > 100
    elif identifier == "CVE-2024-0841":
        assert any(r["product"] and r["package_name"] for r in rows)
        assert any(
            r["versions"] and not {"ranges", "versions"} & r["versions"].keys() for r in rows
        )
    elif identifier == "CVE-2021-44228":
        assert any(r["product"] and not r["package_name"] for r in rows)
        assert any(r["package_name"] and not r["product"] for r in rows)
        assert any(r["versions"] == {} for r in rows)
        assert any("ranges" in r["versions"] for r in rows)
    else:
        assert total == 0 and data["rejected"]
