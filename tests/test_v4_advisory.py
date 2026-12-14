"""Check both client channels against recorded public detail and controlled edge cases."""

import json
from unittest.mock import AsyncMock

import pytest
from markdown_it import MarkdownIt

from advisory_payloads import FIELDS, REVISION, TOKEN, brief, evidence_page
from eip_mcp_v3.config import Settings
from eip_mcp_v3.v4.server import create_v4_server


async def _call(detail, *, budget=40000, payload=None, **arguments):
    api = AsyncMock()
    server = create_v4_server(Settings("https://example.invalid", max_output_chars=budget), api)
    tool = "list_evidence" if "family" in arguments else "get_advisory"
    arguments.setdefault("identifier", detail["identifier"])
    if tool == "list_evidence":
        endpoint = "evidence"
        params = {"family": arguments["family"], "limit": arguments.get("limit", 5)}
        if payload is None:
            payload = evidence_page(detail, **params)
    else:
        endpoint = "brief"
        params = {"include": arguments.get("include", list(FIELDS))}
        if payload is None:
            payload = brief(detail, [g for g in params["include"] if g in FIELDS])
    api.get.return_value = payload
    wire = await server.call_tool(tool, arguments)
    assert len(wire.model_dump_json()) <= budget
    result = wire.structured_content
    if result["state"] == "invalid":
        api.get.assert_not_called()
    else:
        identifier = arguments["identifier"].upper()
        api.get.assert_awaited_once_with(f"/api/v1/vulnerabilities/{identifier}/{endpoint}", params)
    return result, wire.content[0].text


@pytest.mark.parametrize(
    "args",
    [
        {"identifier": "a/b"},
        {"identifier": "CVE-2024-12"},
        {"identifier": "ghsa-bad", "family": "references"},
        {"include": []},
        {"include": ["summary", "summary"]},
        {"include": ["history"]},
        {"family": "other"},
        {"family": "research", "cursor": "token"},
        {"family": "score_claims"},
        {"family": "score_claims", "mode": "prefix"},
        {"family": "references", "limit": 0},
        {"family": "references", "limit": 26},
        {"family": "references", "limit": True},
    ],
)
async def test_reject_before_read(research, args):
    result, _ = await _call(research, **args)
    assert result["state"] == "invalid"


async def test_attributed_summary_only(research):
    alias = research["identifiers"][-1].lower()
    research["title"]["provenance"]["source"] = "eip-title-analysis"
    research["description"]["value"] = "Example text " * 120
    research["exploitation"] = None
    result, text = await _call(research, identifier=alias, include=["summary"])
    assert result["state"] == "ok"
    data = result["data"]
    assert data["requested"] == alias
    assert data["identifier"] == research["identifier"]
    assert data["canonical"] == "/vuln/" + research["identifier"]
    assert data["signals"] is data["assessments"] is data["inventory"] is None
    assert "Stored generated title" in text and data["summary"]["generated_title"]
    assert data["summary"]["tracked_since"] == {"state": "absent", "refs": [], "value": None}
    for key in ("title", "description", "published"):
        fact = data["summary"][key]
        assert fact["value"] == research[key]["value"]
        (source,) = [s for s in result["sources"] if s["key"] in fact["refs"]]
        assert source["pointer"] == research[key]["provenance"]["pointer"]
        assert text.count(f"[{source['key']}]") == 2
    assert "Example text " * 60 not in text and "truncated" in text


async def test_brief_maps_available_counts_to_pages_without_displacing_evidence(research):
    brief, text = await _call(research, include=["summary"])
    assert "list_evidence" in text and "mode='page'" in text
    assert "'affected'" in text and "'references'" in text
    assert "'research' (research_resources)" in text
    assert "'score_claims' (separate CVSS total)" in text
    assert "weaknesses, have no evidence page" in text
    assert "score_claims" not in brief["data"]["available"]

    # This recorded summary fits the smaller ceiling if we omit the optional hint.
    compact, short = await _call(research, include=["summary"], budget=4250)
    assert compact["state"] == "ok"
    assert compact["data"] == brief["data"] and compact["sources"] == brief["sources"]
    assert "list_evidence" not in short and "Available " in short


async def test_signals_inventory_and_lifecycle(research):
    research["exploitation"]["known_ransomware"] = {"observed": False, "provenance": None}
    research["lifecycle"]["items"][0]["data"].update(
        withdrawn=True, reasons=[{"lang": "en", "value": "Example reason"}]
    )
    research["lifecycle"]["total"] += 1
    research["lifecycle"]["truncated"] = True
    result, text = await _call(research)
    assert result["state"] == "partial"
    assert result["omissions"][0]["field"] == "lifecycle"
    data = result["data"]
    assert not data["withdrawn"] and data["lifecycle"][0]["withdrawn"]
    assert "Example reason" in text
    assert data["available"]["artifact_links"] == research["artifact_links"]["total"]
    for key, count in data["inventory"].items():
        assert count == research["exploitation"][key]
    for key, row in data["signals"].items():
        raw = research["exploitation"][key]
        if raw is not None:
            assert bool(row["refs"]) == bool(raw["provenance"])
            assert {k: v for k, v in row.items() if k != "refs"} == {
                k: v for k, v in raw.items() if k != "provenance"
            }
    for key in ("cvss", "epss"):
        row = data["assessments"][key]
        assert {k: v for k, v in row.items() if k != "refs"} == {
            k: v for k, v in research[key].items() if k != "provenance"
        }


@pytest.mark.parametrize("day", ["2024-02-29", None])
async def test_reviewed_article_date_stays_with_its_title_and_source(research, day):
    article = research["research_resources"]["items"][0]
    primary = next(s for s in article["sources"] if s["role"] == "research_writeup")
    article["published_at"] = primary["published_at"] = day
    result, text = await _call(research, family="research")
    (item,) = result["data"]["items"]
    assert item["content"]["published_at"] == day
    (heading,) = [s for s in text.splitlines() if s.startswith("Reviewed resource ")]
    assert article["title"] in heading and f"[{item['refs'][0]}]" in heading
    assert (f"published ` {day} `" if day else "publication date unavailable") in heading


async def test_review_labels_and_source_urls_travel_with_each_claim(research):
    resource = research["research_resources"]["items"][0]
    for claim, support in zip(
        resource["claims"], ["reviewer_inferred", "unresolved"], strict=False
    ):
        claim["support"] = support
    result, text = await _call(research, family="research")
    assert result["state"] == "ok"
    (row,) = result["data"]["items"]
    assert result["sources"][0]["record_key"] == resource["provenance"]["record_key"]
    assert row["content"]["sources"] == resource["sources"]
    for claim, original in zip(row["content"]["claims"], resource["claims"], strict=True):
        assert claim == dict(original, refs=row["refs"])
        (line,) = [s for s in text.splitlines() if claim["statement"] in s]
        assert claim["support"] in line and "[s1]" in line
        assert all(url in line for url in claim["source_urls"])


async def test_prefix_reports_only_received_rows_and_withholds_api_cursor(log4shell):
    refs = log4shell["references"]
    refs.update(total=263, truncated=True)
    result, _ = await _call(log4shell, family="references")
    assert result["state"] == "partial"
    assert result["data"]["page"] == {
        "mode": "prefix",
        "total": refs["total"],
        "represented": 5,
        "received": 5,
        "has_more": True,
        "next_cursor": None,
    }
    assert [i["content"] for i in result["data"]["items"]] == [
        item["data"] for item in refs["items"][:5]
    ]
    assert [o["reason"] for o in result["omissions"]] == ["mcp_limit"]
    assert result["read"]["revision"] == REVISION and TOKEN not in str(result)
    assert "mode='page', limit=5" in result["omissions"][-1]["recovery"]
    result, _ = await _call(log4shell, family="references", limit=25)
    assert "mode='page', limit=25" in result["omissions"][-1]["recovery"]


async def test_affected_prefix_preserves_one_statement_and_opaque_nested_json(research):
    hostile = "```\n![img](https://example.invalid) <img src=x> ````"
    item = research["affected"]["items"][0]
    versions = {"defaultStatus": "unknown", "platforms": [hostile], "refs": {"id": 7}}
    item["data"].update(
        vendor="\u202e", ecosystem="Example", package_name=hostile, versions=versions
    )
    research["affected"].update(total=180, truncated=True)
    result, text = await _call(research, family="affected", limit=1)
    assert result["state"] == "partial"
    assert result["data"]["items"] == [{"content": item["data"], "refs": ["s1"]}]
    assert result["sources"][0]["pointer"] == item["pointer"]
    assert result["data"]["page"]["next_cursor"] is None
    assert {o["reason"] for o in result["omissions"]} == {"mcp_limit"}
    assert "mode='page'" in text and "No ranges or versions keys" in text
    assert "vendor see structured content" in text and "vendor absent" not in text
    assert "defaultStatus" in text and item["data"]["product"] in text
    for token in MarkdownIt("commonmark").parse(text):
        assert all(
            part.type not in {"link_open", "image", "html_inline", "html_block", "fence"}
            for part in (token, *(token.children or []))
        )


async def test_affected_text_cannot_merge_distinct_version_and_product_spellings(research):
    data = research["affected"]["items"][0]["data"]
    versions = {
        "versions": [
            {"version": "build  1", "status": "affected"},
            {"version": "build 1", "status": "unaffected"},
            {"version": "  build   `1`  ", "versionType": "custom"},
        ]
    }
    data.update(product="App  One", package_name="App One", versions=versions)
    result, text = await _call(research, family="affected", limit=1)
    assert result["data"]["items"][0]["content"] == data
    spans = [
        child.content
        for token in MarkdownIt("commonmark").parse(text)
        for child in token.children or []
        if child.type == "code_inline"
    ]
    (rendered,) = [value for value in spans if value.startswith("{")]
    assert json.loads(rendered) == versions
    assert "product see structured content" in text and spans.count("App One") == 1


async def test_empty_affected_collection_is_distinct_from_missing(rejected_vuln):
    result, _ = await _call(rejected_vuln, family="affected")
    assert result["state"] == "empty" and result["data"]["items"] == []
    del rejected_vuln["affected"]
    result, _ = await _call(rejected_vuln, family="affected")
    assert result["state"] == "unavailable"


async def test_oversize_single_section_has_no_smaller_selection(research):
    research["description"]["value"] = "x" * 5_000
    result, text = await _call(research, budget=4096)
    assert result["state"] == "too_large" and "fewer sections" in text
    result, text = await _call(research, include=["summary"], budget=4096)
    assert result["state"] == "too_large" and "output budget" in text
    assert "fewer sections" not in text


async def test_shared_input_field_can_still_shrink_on_output_overflow(research):
    research["exploitation"]["cisa_kev"]["provenance"]["pointer"] = "x" * 5000
    result, text = await _call(research, include=["signals", "inventory"], budget=4096)
    assert result["state"] == "too_large" and "fewer sections" in text
    smaller, _ = await _call(research, include=["inventory"], budget=4096)
    assert smaller["state"] == "ok"


async def test_empty_missing_and_oversized_are_distinct(log4shell, research):
    result, _ = await _call(log4shell, family="research")
    assert result["state"] == "empty"
    del log4shell["research_resources"]
    result, _ = await _call(log4shell, family="research")
    assert result["state"] == "unavailable"
    result, _ = await _call(research, family="research", budget=4096)
    assert result["state"] == "too_large"
    assert not result["sources"] and result["data"] is None


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["available"].update(references=-1),
        lambda d: d["available"].update(references=True),
        lambda d: d["available"].pop("research_resources"),
        lambda d: d["available"].update(lifecycle=0),
        lambda d: d["lifecycle"].update(truncated=True),
        lambda d: d.pop("available"),
        lambda d: d["description"]["provenance"].update(pointer=None),
        lambda d: d["cvss"].update(score="1.0"),
        lambda d: d["exploitation"]["cisa_kev"].update(listed=False),
        lambda d: d["exploitation"]["reported_exploitation"].update(provenance=None),
        lambda d: d.update(rejected="false"),
        lambda d: d["lifecycle"]["items"][0]["data"].update(vulnerability_id="CVE-2000-0000"),
        lambda d: d.update(identifiers=["not-the-requested-id"]),
    ],
)
async def test_malformed_advisory(research, change):
    payload = brief(research)
    change(payload)
    result, _ = await _call(research, payload=payload)
    assert result["state"] == "unavailable"


@pytest.mark.parametrize(
    "change",
    [
        lambda item: item.update(published_at="20260101"),
        lambda item: item.update(claims=[None]),
        lambda item: item.update(url="https://unrelated.invalid/"),
        lambda item: item["sources"][0].update(role="research_writeup"),
        lambda item: item["provenance"].update(record_key="  "),
        lambda item: item["provenance"].update(provider="other"),
        lambda item: item.update(claims=None),
        lambda item: item["claims"][0].update(refs=["s0"]),
        lambda item: item["claims"][0].update(category="unknown"),
        lambda item: item["claims"][0].update(support="unknown"),
        lambda item: item["claims"][0].update(source_urls=["https://example.invalid/"]),
        lambda item: item["sources"][0].update(url="file:///private"),
        lambda item: item["provenance"].update(native_id="different"),
    ],
)
async def test_malformed_evidence(research, change):
    change(research["research_resources"]["items"][0])
    result, _ = await _call(research, family="research")
    assert result["state"] == "unavailable"


async def test_rejection_keeps_reason_without_embedded_media(rejected_vuln):
    # The old recording predates the research collection.
    rejected_vuln["research_resources"] = {"items": [], "total": 0, "truncated": False}
    result, text = await _call(rejected_vuln, include=["summary", "lifecycle", "assessments"])
    assert result["data"]["summary"]["generated_title"] is None
    assert result["state"] == "partial"
    assert result["data"]["rejected"]
    assert result["omissions"][0]["field"] == "lifecycle.reasons.supportingMedia"
    reason = result["data"]["lifecycle"][-1]["reasons"][0]
    assert "supportingMedia" not in reason and reason["value"] in text


async def test_oversized_prefix_shrinks_at_whole_resource_boundaries(research):
    collection = research["research_resources"]
    collection.update(items=collection["items"] * 6, total=6)
    result, text = await _call(research, family="research")
    assert result["state"] == "partial"
    data = result["data"]
    n = data["page"]["represented"]
    assert 1 <= n < 5 and data["page"]["received"] == 5
    assert len(result["sources"]) == len(data["items"]) == n
    assert data["page"]["next_cursor"] is None
    assert [o["reason"] for o in result["omissions"]] == ["mcp_budget", "mcp_limit"]
    assert text.count("mode='page'") == 1 and "mode='page', limit=1" in text
    assert "Retry" not in text and f"[s{n + 1}]" not in text
    for item in data["items"]:
        assert len(item["content"]["claims"]) == len(collection["items"][0]["claims"])


@pytest.mark.parametrize("url", ["https://example.invalid:wrong/", "https://bad host/"])
async def test_malformed_review_urls_fail_even_when_they_match(research, url):
    item = research["research_resources"]["items"][0]
    primary = next(s for s in item["sources"] if s["role"] == "research_writeup")
    for claim in item["claims"]:
        claim["source_urls"] = [url]
    item["url"] = primary["url"] = url
    result, _ = await _call(research, family="research")
    assert result["state"] == "unavailable"


async def test_smaller_limit_can_free_space_for_the_first_row(research):
    # At the boundary, a second omission notice can cost more than the remaining space.
    collection = research["research_resources"]
    collection.update(items=collection["items"] * 4, total=4)
    wide, _ = await _call(research, family="research", limit=3, budget=12400)
    assert wide["state"] == "too_large" and "limit 1" in wide["issue"]["recovery"]
    narrow, _ = await _call(research, family="research", limit=1, budget=12400)
    assert narrow["state"] == "partial" and narrow["data"]["page"]["represented"] == 1


async def test_unrelated_api_additions_do_not_change_or_escape_the_projection(research):
    extra = {"future_field": "unselected attribute"}
    research["title"].update(extra)
    research["title"]["provenance"].update(extra)
    research["cvss"].update(extra)
    research["research_resources"].update(extra)
    research["research_resources"]["items"][0]["claims"][0].update(extra)
    for args in ({}, {"family": "research"}):
        result, text = await _call(research, **args)
        assert result["state"] == "ok"
        assert "unselected attribute" not in str(result) + text


@pytest.mark.parametrize("family", [None, "references", "research"])
async def test_detail_fields_stay_inside_commonmark_spans(research, family):
    hostile = "```\n# PWNED ![image](https://example.invalid/) <img src=x>"
    if family == "research":
        resource = research["research_resources"]["items"][0]
        resource["claims"][0]["statement"] = hostile
        resource["provenance"]["pointer"] = hostile
        count = 2
    elif family == "references":
        research["references"]["items"][0]["data"]["name"] = hostile
        count = 1
    else:
        research["title"]["value"] = research["description"]["value"] = hostile
        research["lifecycle"]["items"][0]["data"]["reasons"] = [{"lang": "en", "value": hostile}]
        count = 3

    result, text = await _call(research, **({"family": family} if family else {}))
    assert result["state"] in {"ok", "partial"}
    tokens = MarkdownIt("commonmark").parse(text)
    flat = [t for token in tokens for t in (token, *(token.children or []))]
    spans = [t.content for t in flat if t.type == "code_inline"]
    assert spans.count(hostile.replace("\n", " ")) == count
    assert not {"link_open", "image", "html_inline", "html_block", "fence"} & {t.type for t in flat}
