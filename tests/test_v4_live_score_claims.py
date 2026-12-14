"""Compare the first two CVSS claims to their individual public evidence reads."""

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS
from eip_mcp_v3.v4.result import span


async def test_provider_claims_keep_policy_and_selection_across_pages(v4_live):
    server, api = v4_live
    identifier = "CVE-2021-44228"
    args = {"identifier": identifier, "family": "score_claims", "mode": "page", "limit": 1}
    claims = set()
    for position in (1, 2):
        wire = await server.call_tool("list_evidence", args)
        result, text = wire.structured_content, wire.content[0].text
        assert not wire.is_error and result["state"] == "ok", result["issue"]
        assert len(wire.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
        assert len(api.reads) == position
        path, params, raw = api.reads[-1]
        assert path == f"/api/v1/vulnerabilities/{identifier}/evidence"
        assert params == {k: v for k, v in args.items() if k not in {"identifier", "mode"}}
        assert result["applied"] == args and not result["omissions"]
        if position == 1:
            revision, policy, total = raw["revision"], raw["selection"], raw["total"]
        data = result["data"]
        assert data["family"] == raw["family"] == "score_claims"
        assert data["selection"] == raw["selection"] == policy
        assert all(span(v) in text for v in policy.values())
        assert result["read"]["revision"] == raw["revision"] == revision
        page = data["page"]
        assert page["total"] == raw["total"] == total >= 2
        assert page["start"] == raw["start"] == position
        assert page["received"] == page["represented"] == 1
        (item,) = data["items"]
        (source,) = result["sources"]
        (claim,) = raw["items"]
        assert item == {"content": claim["data"], "refs": [source["key"]]}
        assert item["content"]["selected"] is (position == 1)
        assert all(source[k] == v for k, v in claim.items() if k != "data")
        assert text.count(f"[{source['key']}]") == 2
        claims.add((source["source"], source["native_id"], item["content"]["claim_ordinal"]))
        assert len(claims) == position
        assert page["next_cursor"] == raw["next_cursor"]
        if position == 1:
            args["cursor"] = page["next_cursor"]
            assert args["cursor"] and args["cursor"] in text
