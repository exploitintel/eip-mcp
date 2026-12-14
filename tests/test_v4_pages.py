"""One public evidence page per call, including the real client error boundary."""

import httpx2
import pytest
from markdown_it import MarkdownIt

from eip_mcp_v3.api_client import EipApiClient
from eip_mcp_v3.config import Settings
from eip_mcp_v3.text import inline
from eip_mcp_v3.v4.server import create_v4_server

REVISION = "sha256:" + "0123456789abcdef" * 4
TOKEN = "``[link](https://example.invalid/)+/=._-"
IDENTITY = ("identifier", "identifiers", "rejected", "withdrawn", "search_excluded")


async def test_evidence_path_is_get_only():
    def unexpected_request(request):
        pytest.fail("A forbidden evidence request reached the transport")

    api = EipApiClient(
        Settings("https://example.invalid"), transport=httpx2.MockTransport(unexpected_request)
    )
    try:
        with pytest.raises(ValueError, match="GET only"):
            await api.post("/api/v1/vulnerabilities/CVE-2021-44228/evidence", {})
    finally:
        await api.aclose()


def _page(detail, family="references", *, limit=5, offset=0):
    field = "research_resources" if family == "research" else family
    items = detail[field]["items"]
    return {
        **{key: detail[key] for key in IDENTITY},
        "family": family,
        "limit": limit,
        "revision": REVISION,
        "total": len(items),
        "start": offset + 1 if items else 0,
        "items": items[offset : offset + limit],
        "next_cursor": TOKEN if len(items) > offset + limit else None,
    }


async def _call(payload, *, status=200, budget=40_000, **params):
    seen = []

    def handle(request):
        seen.append(request)
        return httpx2.Response(status, json=payload)

    settings = Settings("https://example.invalid", max_output_chars=budget)
    api = EipApiClient(settings, transport=httpx2.MockTransport(handle))
    args = {"identifier": "CVE-2026-15409", "family": "references", "mode": "page", **params}
    try:
        wire = await create_v4_server(settings, api).call_tool("list_evidence", args)
    finally:
        await api.aclose()
    assert len(wire.model_dump_json()) <= budget
    result = wire.structured_content
    if status == 200 and result["state"] == "invalid":
        assert not seen
    else:
        (request,) = seen
        assert request.method == "GET"
        path = f"/api/v1/vulnerabilities/{args['identifier'].upper()}"
        query = {}
        if args["mode"] == "page":
            path += "/evidence"
            query = {"family": args["family"], "limit": str(args.get("limit", 5))}
            if "cursor" in args:
                query["cursor"] = args["cursor"]
        assert request.url.path == path and dict(request.url.params) == query
    if wire.is_error:
        assert result["state"] == result["issue"]["code"]
        assert result["data"] is result["applied"] is result["read"]["revision"] is None
        assert not result["sources"] and not result["omissions"]
    return result, wire.content[0].text


@pytest.mark.parametrize(
    ("family", "limit", "reason"),
    [("references", 1, "mcp_limit"), ("affected", 1, "mcp_limit"), ("research", 4, "mcp_budget")],
)
async def test_mcp_only_prefix_omissions_lead_to_a_fresh_page(research, family, limit, reason):
    if family == "research":
        collection = research["research_resources"]
        collection.update(items=collection["items"] * 4, total=4)
    alias = research["identifiers"][-1].lower()
    args = {"identifier": alias, "family": family}
    prefix, text = await _call(research, **args, mode="prefix", limit=limit)
    assert prefix["state"] == "partial" and prefix["data"]["page"]["next_cursor"] is None
    (omission,) = prefix["omissions"]
    assert omission["field"] == family and omission["reason"] == reason
    assert "mode='page', limit=1" in omission["recovery"] and omission["recovery"] in text

    page, _ = await _call(_page(research, family, limit=1), **args, mode="page", limit=1)
    assert page["state"] == "ok" and page["data"]["page"]["start"] == 1
    assert page["data"]["items"] == prefix["data"]["items"][:1]
    assert page["data"]["page"]["next_cursor"] == TOKEN


async def test_alias_page_round_trip_keeps_full_citations_and_position(research):
    alias = research["identifiers"][-1].lower()
    args = {"identifier": alias, "family": "references", "mode": "page", "limit": 2}
    items = []
    for offset in (0, 2):
        raw = _page(research, limit=2, offset=offset)
        result, text = await _call(raw, **args)
        assert result["state"] == "ok" and result["applied"] == args
        assert result["read"]["revision"] == REVISION and REVISION in text
        assert not result["omissions"]
        data = result["data"]
        assert data["requested"] == alias and alias in text
        assert all(data[key] == raw[key] for key in IDENTITY)
        assert data["canonical"] == "/vuln/" + raw["identifier"]
        assert data["page"] == {
            "mode": "cursor",
            "start": offset + 1,
            "total": 3,
            "received": len(raw["items"]),
            "represented": len(raw["items"]),
            "has_more": offset == 0,
            "next_cursor": raw["next_cursor"],
        }
        assert f"start {inline(offset + 1)}" in text
        for item, source, row in zip(data["items"], result["sources"], raw["items"], strict=True):
            assert item["refs"] == [source["key"]]
            assert source["url"] == row["data"]["url"]
            assert all(source[k] == v for k, v in row.items() if k != "data")
            assert text.count(f"[{source['key']}]") == 2
            items.append(item["content"])
        if not offset:
            args["cursor"] = data["page"]["next_cursor"]
            tokens = MarkdownIt("commonmark").parse(text)
            spans = [c for t in tokens for c in t.children or []]
            assert any(c.type == "code_inline" and c.content == TOKEN for c in spans)
            assert all(c.type != "link_open" for c in spans)
        else:
            assert TOKEN not in text
    assert items == [row["data"] for row in research["references"]["items"]]


async def test_research_page_retains_all_claims_attribution_and_default_limit(research):
    result, text = await _call(_page(research, "research"), family="research")
    assert result["state"] == "ok" and result["applied"]["limit"] == 5
    (item,) = result["data"]["items"]
    (raw,) = research["research_resources"]["items"]
    (source,) = result["sources"]
    assert item["refs"] == [source["key"]]
    assert f"published ` {raw['published_at']} ` [{source['key']}]" in text
    assert all(source[k] == v for k, v in raw["provenance"].items())
    assert item["content"] == {
        **{k: v for k, v in raw.items() if k != "provenance"},
        "claims": [dict(c, refs=item["refs"]) for c in raw["claims"]],
    }
    for claim in raw["claims"]:
        assert claim["statement"] in text and claim["support"] in text


async def test_empty_evidence_page_is_revision_bound(log4shell):
    raw = _page(log4shell, "research")
    result, text = await _call(raw, identifier=raw["identifier"], family="research")
    assert result["state"] == "empty" and result["read"]["revision"] == REVISION
    page = result["data"]["page"]
    assert page["start"] == page["total"] == page["received"] == page["represented"] == 0
    assert page["next_cursor"] is None and not page["has_more"]
    assert REVISION in text and not result["sources"]


def _score_page(*, offset=0, limit=3):
    identifier = "CVE-2099-0001"

    def claim(source, provider, role, ordinal, score, vector):
        return {
            "source": source,
            "native_id": identifier,
            "provider": provider,
            "pointer": f"#/metrics/{ordinal}",
            "record_key": None,
            "fingerprint": None,
            "data": {
                "version": "3.1" if vector else None,
                "score": score,
                "vector": vector,
                "severity": "NONE" if score == 0 else None,
                "authority_role": role,
                "claim_ordinal": ordinal,
                "selected": provider == "A",
            },
        }

    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    detail = {
        "identifier": identifier,
        "identifiers": [identifier],
        "withdrawn": False,
        "rejected": False,
        "search_excluded": False,
        "score_claims": {
            "items": [
                claim("nvd", "A", "primary", 0, 0.0, vector),
                claim("cvelistV5", "B", "adp", 0, 0.0, vector),
                claim("nvd", "C", "secondary", 1, None, vector),
                claim("nvd", None, None, 2, 5.3, None),
            ]
        },
    }
    return _page(detail, "score_claims", limit=limit, offset=offset) | {
        "selection": {"policy_revision": "eip-api-view-v46", "rule": "Reported selection rule"}
    }


async def test_score_claim_pages_keep_equal_claims_separate_and_preserve_nulls():
    args = {"family": "score_claims", "limit": 3, "identifier": "CVE-2099-0001"}
    for offset in (0, 3):
        raw = _score_page(offset=offset)
        result, text = await _call(raw, **args)
        assert result["state"] == "ok" and result["read"]["revision"] == REVISION
        data = result["data"]
        assert data["selection"] == raw["selection"]
        assert all(inline(v) in text for v in data["selection"].values())
        assert data["page"]["total"] == 4
        for item, source, row in zip(data["items"], result["sources"], raw["items"], strict=True):
            assert item == {"content": row["data"], "refs": [source["key"]]}
            assert all(source[k] == v for k, v in row.items() if k != "data")
            assert text.count(f"[{source['key']}]") == 2
        if not offset:
            assert text.count("Selected claim") == 1 and text.count(inline(0.0)) == 2
            assert "score absent" in text and data["page"]["next_cursor"] == TOKEN
            args["cursor"] = TOKEN
        else:
            assert "Selected claim" not in text and "version absent" in text
            assert data["page"]["next_cursor"] is None
            raw["items"][0]["data"]["selected"] = True
            result, _ = await _call(raw, **args)
            assert result["state"] == "unavailable"


async def test_selected_vector_without_score_and_hostile_values_stay_attributed():
    raw = _score_page(limit=1)
    hostile = "``` ![image](https://example.invalid/) <img src=x>"
    raw["selection"]["rule"] = hostile
    raw["items"][0]["provider"] = hostile
    claim = raw["items"][0]["data"]
    claim.update(vector=hostile, score=None, severity=None)
    args = {"family": "score_claims", "limit": 1, "identifier": raw["identifier"]}
    result, text = await _call(raw, **args)
    assert result["state"] == "ok" and "Selected claim" in text and "score absent" in text
    assert result["data"]["items"][0]["content"] == claim
    tokens = MarkdownIt("commonmark").parse(text)
    unsafe = {"link_open", "image", "html_inline", "html_block", "fence"}
    assert not any(t.type in unsafe for token in tokens for t in (token, *(token.children or [])))
    assert sum(t.content == hostile for token in tokens for t in token.children or []) == 3
    claim["vector"] = "x" * 5000
    result, text = await _call(raw, **args, budget=4096)
    assert result["state"] == "too_large" and TOKEN not in text
    assert "output budget" in text and "smaller limit" not in text


async def test_empty_score_claims_still_require_policy():
    raw = _score_page()
    raw.update(items=[], start=0, total=0, next_cursor=None)
    args = {"family": "score_claims", "limit": 3, "identifier": raw["identifier"]}
    result, _ = await _call(raw, **args)
    assert result["state"] == "empty" and not result["sources"]
    assert result["data"]["selection"] == raw.pop("selection")
    result, _ = await _call(raw, **args)
    assert result["state"] == "unavailable"


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p["selection"].update(policy_revision="other"),
        lambda p: p["selection"].update(rule=" "),
        lambda p: p["items"][0]["data"].update(selected=False),
        lambda p: p["items"][2]["data"].update(selected=True),
        lambda p: p["items"][2]["data"].update(claim_ordinal=0),
        lambda p: p["items"][2]["data"].update(claim_ordinal=-1),
        lambda p: p["items"][2]["data"].update(vector=None),
        lambda p: p["items"][2]["data"].update(score=10.1),
        lambda p: p["items"][2]["data"].update(score="0"),
        lambda p: p["items"][2]["data"].pop("severity"),
        lambda p: p["items"][2].pop("provider"),
        lambda p: p["items"][2].update(pointer=""),
        lambda p: p["items"][2].update(fingerprint="unpublished"),
        lambda p: p["items"][2].update(source="before"),
    ],
)
async def test_invalid_score_claim_or_policy_rejects_entire_page(change):
    raw = _score_page()
    change(raw)
    result, text = await _call(raw, family="score_claims", limit=3, identifier=raw["identifier"])
    assert result["state"] == "unavailable" and TOKEN not in text


async def test_affected_pages_preserve_mixed_version_schemes_and_source_boundaries(log4shell):
    args = {"identifier": log4shell["identifier"], "family": "affected", "limit": 5}
    rows = log4shell["affected"]["items"]
    recovered = []
    for offset in range(0, len(rows), 5):
        raw = _page(log4shell, "affected", offset=offset)
        if raw["next_cursor"]:
            raw["next_cursor"] = f"{TOKEN}{offset}"
        result, text = await _call(raw, **args)
        assert result["state"] == "ok" and result["read"]["revision"] == REVISION
        data = result["data"]
        assert data["family"] == "affected" and data["page"]["start"] == offset + 1
        assert data["page"]["total"] == len(rows)
        assert data["page"]["next_cursor"] == raw["next_cursor"]
        for item, source, row in zip(data["items"], result["sources"], raw["items"], strict=True):
            assert item == {"content": row["data"], "refs": [source["key"]]}
            assert source["url"] is None
            assert all(source[k] == v for k, v in row.items() if k != "data")
            assert text.count(f"[{source['key']}]") == 2
            recovered.append(item["content"])
        if not offset:
            assert "Empty version object" in text
            assert all(key in text for key in ("custom", "unaffected", "ECOSYSTEM", "fixed"))
        args["cursor"] = data["page"]["next_cursor"]
    assert args["cursor"] is None and recovered == [r["data"] for r in rows]
    assert not any(row["product"] and row["package_name"] for row in recovered)


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["data"].pop("ecosystem"),
        lambda r: r["data"].update(package_name=3),
        lambda r: r["data"].update(versions=None),
        lambda r: r["data"].update(versions=[]),
        lambda r: r["data"].update(versions="unknown"),
        lambda r: r.update(pointer=None),
        lambda r: r.update(provider=""),
        lambda r: r.update(native_id=None),
    ],
)
async def test_invalid_affected_row_blocks_whole_page(log4shell, change):
    page = _page(log4shell, "affected")
    change(page["items"][-1])
    result, text = await _call(page, identifier=page["identifier"], family="affected")
    assert result["state"] == "unavailable" and TOKEN not in text


@pytest.mark.parametrize("mode", ["prefix", "page"])
async def test_large_versions_move_intact_to_structured_then_fail_closed(research, mode):
    args = {"family": "affected", "mode": mode, "limit": 1, "budget": 6500}
    versions = research["affected"]["items"][0]["data"]["versions"]
    versions["extension"] = "x" * 3000
    payload = research if mode == "prefix" else _page(research, "affected", limit=1)
    result, text = await _call(payload, **args)
    assert result["state"] == ("partial" if mode == "prefix" else "ok")
    assert "Source fields in structured content" in text and "x" * 40 not in text
    assert result["data"]["items"][0]["content"]["versions"] == versions
    assert result["data"]["page"]["next_cursor"] == (None if mode == "prefix" else TOKEN)
    versions["extension"] *= 3
    result, text = await _call(payload, **args)
    assert result["state"] == "too_large" and TOKEN not in text


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "prefix", "cursor": TOKEN},
        {"mode": "cursor"},
        {"cursor": None},
        {"cursor": ""},
        {"cursor": "x y"},
        {"cursor": "a" * 2049},
        {"revision": REVISION},
        {"limit": False},
    ],
)
async def test_invalid_navigation_never_reaches_api(changes):
    result, _ = await _call({}, **changes)
    assert result["state"] == "invalid"


@pytest.mark.parametrize(
    "change",
    [
        {"family": "research"},
        {"limit": 3},
        {"identifiers": ["CVE-2000-1234"]},
        {"identifier": "CVE-2000-1234"},
        {"rejected": 0},
        {"revision": "sha256:" + "A" * 64},
        {"revision": "0" * 64},
        {"revision": None},
        {"start": 0},
        {"start": 2},
        {"total": 1},
        {"total": 2},
        {"next_cursor": None},
        {"next_cursor": "bad token"},
        {"next_cursor": "a" * 2049},
        {"items": []},
    ],
)
async def test_inconsistent_pages_fail_closed(research, change):
    raw = _page(research, limit=2)
    result, text = await _call(raw | change, limit=2)
    assert result["state"] == "unavailable" and TOKEN not in text


@pytest.mark.parametrize(
    "start,cursor", [(1, "previous"), (2, "previous"), (3, TOKEN), (7, "prev")]
)
async def test_repeated_or_misaligned_continuation_fails_closed(log4shell, start, cursor):
    raw = _page(log4shell, limit=2, offset=2)
    raw.update(start=start, total=6)
    result, _ = await _call(raw, identifier=raw["identifier"], limit=2, cursor=cursor)
    assert result["state"] == "unavailable"


async def test_invalid_later_row_prevents_any_cursor_or_partial_evidence(research):
    page = _page(research, limit=2)
    del page["items"][1]["pointer"]
    result, _ = await _call(page, limit=2)
    assert result["state"] == "unavailable"
    page = _page(research, "research")
    del page["items"][0]["claims"][0]["support"]
    result, _ = await _call(page, family="research")
    assert result["state"] == "unavailable"


async def test_oversized_continuation_never_skips_a_row_or_exposes_a_cursor(research):
    research["research_resources"]["items"] *= 5
    raw = _page(research, "research", limit=2, offset=2)
    result, text = await _call(raw, family="research", limit=2, cursor="previous", budget=16_000)
    assert result["state"] == "too_large"
    assert "without a cursor" in text and "smaller limit" in text
    assert TOKEN not in text and "previous" not in text and REVISION not in text
    single = _page(research, "research", limit=1)
    result, _ = await _call(single, family="research", limit=1, budget=16_000)
    assert result["state"] == "ok"


@pytest.mark.parametrize(
    "status,body,args,state",
    [
        (409, {"detail": "evidence revision changed"}, {"cursor": TOKEN}, "stale"),
        (409, {"detail": "evidence revision changed"}, {}, "unavailable"),
        (409, {"detail": "evidence revision changed"}, {"mode": "prefix"}, "unavailable"),
        (409, {"detail": "private conflict"}, {"cursor": TOKEN}, "unavailable"),
        (409, {"detail": ["evidence revision changed"]}, {"cursor": TOKEN}, "unavailable"),
        (
            409,
            {"detail": "evidence revision changed", "extra": 1},
            {"cursor": TOKEN},
            "unavailable",
        ),
        (404, {"detail": "Not Found"}, {}, "unavailable"),
        (404, {"detail": "vulnerability not found"}, {}, "unresolved"),
        (422, {"detail": "private cursor error"}, {"cursor": TOKEN}, "invalid"),
    ],
)
async def test_evidence_error_scope_and_no_fallback(status, body, args, state):
    result, text = await _call(body, status=status, **args)
    assert result["state"] == state
    assert "private" not in text and TOKEN not in text
    if state == "stale":
        assert not result["issue"]["retryable"]
        assert "Restart without a cursor" in text and "different revisions" in text
