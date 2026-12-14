"""One-page search fidelity, strict predicates and the wire-size boundary."""

from unittest.mock import AsyncMock

import pytest
from markdown_it import MarkdownIt

from eip_mcp_v3.api_client import EipApiClient
from eip_mcp_v3.config import Settings
from eip_mcp_v3.v4.server import create_v4_server

PATH = "/api/v1/vulnerabilities"
DATE = "2024-06-28T12:00:00.123456-04:00"
DATE_UTC = "2024-06-28T16:00:00.123456Z"


def row(identifier="EX-2", title="Example title", provider="Publisher"):
    return {
        "identifier": identifier,
        "published_at": DATE,
        "title": title,
        "title_source": "registry",
        "title_provider": provider,
        "description_excerpt": "not selected",
    }


def page(*items, limit=10, cursor=None):
    return {"items": list(items), "limit": limit, "next_cursor": cursor}


async def call(response, args, *, budget=40_000):
    api = AsyncMock(spec=EipApiClient)
    api.get.return_value = response
    settings = Settings(api_base_url="https://example.invalid", max_output_chars=budget)
    result = await create_v4_server(settings, api).call_tool("search_advisories", args)
    assert len(result.model_dump_json()) <= budget
    return api.get, result.structured_content, result.content[0].text


async def test_public_page_preserves_scope_order_duplicate_ids_and_attribution():
    filters = {
        "vendor": "Example",
        "product": "Widget",
        "ecosystem": "Example Registry",
        "package": "PkgName",
        "cwe": "CWE-123",
        "severity": ["MEDIUM", "LOW"],
        "cisa_kev": True,
    }
    args = {"query": "Widget", "filters": filters, "sort": "cvss", "limit": 4, "cursor": "first"}
    response = page(
        row(),
        row("EX-1", "Another", "Publisher B"),
        row("EX-2", "Third"),
        dict(row("EX-9", None, None), published_at=None, title_source=None),
        limit=4,
        cursor="opaque+/=._-",
    )
    get, result, text = await call(response, args)
    get.assert_awaited_once_with(
        PATH, dict(filters, q="Widget", sort="cvss", limit=4, cursor="first")
    )
    assert result["state"] == "ok"
    assert result["applied"] == args
    data = result["data"]
    assert data["visibility"] == "public_search"
    assert data["sort"] == "cvss"
    assert data["page"] == {
        "mode": "cursor",
        "received": 4,
        "represented": 4,
        "total": None,
        "has_more": True,
        "next_cursor": response["next_cursor"],
    }
    assert [item["identifier"] for item in data["items"]] == ["EX-2", "EX-1", "EX-2", "EX-9"]
    assert [item["published"] for item in data["items"]] == [DATE, DATE, DATE, None]
    assert data["items"][-1]["title"] is None
    sources = {s["key"]: (s["source"], s["provider"]) for s in result["sources"]}
    assert len(sources) == 2
    for item, raw in zip(data["items"][:3], response["items"][:3], strict=True):
        title = item["title"]
        assert title["value"] == raw["title"]
        assert title["state"] == "reported"
        (key,) = title["refs"]
        assert sources[key] == ("registry", raw["title_provider"])
        assert f"[{key}]" in text
    assert text.count("EX-2") == 2
    assert text.count(DATE) == 3
    assert text.count("Cite the search for IDs and dates.") == 1
    assert "Source markers on these rows apply only to titles." in text
    assert response["next_cursor"] in text
    assert "not selected" not in text


async def test_search_without_titles_does_not_suggest_title_markers():
    _, result, text = await call(page(row(title=None, provider=None)), {})
    assert result["state"] == "ok" and result["sources"] == []
    assert DATE in text and "apply only to titles" not in text


async def test_without_pocs_filters_before_paging_and_exposes_zero_counts():
    filters = {
        "published_from": "2026-01-01T00:00:00Z",
        "severity": ["CRITICAL", "HIGH"],
        "without_pocs": True,
    }
    first = page(
        dict(row("CVE-2026-1000"), published_at="2026-06-28T12:00:00Z", poc_count=0),
        dict(row("CVE-2026-1001"), published_at="2026-06-28T12:00:00Z", poc_count=0),
        limit=2,
        cursor="second-page",
    )
    get, result, text = await call(first, {"filters": filters, "limit": 2})
    get.assert_awaited_once_with(PATH, dict(filters, sort="published", limit=2))
    assert result["state"] == "ok"
    assert result["applied"]["filters"] == filters
    assert [item["poc_count"] for item in result["data"]["items"]] == [0, 0]
    assert result["data"]["page"]["next_cursor"] == "second-page"
    assert "zero EIP-linked PoCs" in text

    second = page(
        dict(row("CVE-2026-1002"), published_at="2026-06-28T12:00:00Z", poc_count=0),
        limit=2,
    )
    args = {"filters": filters, "limit": 2, "cursor": "second-page"}
    get, result, text = await call(second, args)
    get.assert_awaited_once_with(
        PATH, dict(filters, sort="published", limit=2, cursor="second-page")
    )
    assert result["state"] == "ok"
    assert [item["poc_count"] for item in result["data"]["items"]] == [0]
    assert result["data"]["page"]["next_cursor"] is None
    assert "zero EIP-linked PoCs" in text


@pytest.mark.parametrize("count", [None, 1, -1, False, True, 0.0, "0"])
async def test_without_pocs_rejects_unproved_zero_count(count):
    item = row("CVE-2026-1000")
    if count is not None:
        item["poc_count"] = count
    get, result, _ = await call(
        page(item, limit=1, cursor="next"),
        {"filters": {"without_pocs": True}, "limit": 1},
    )
    get.assert_awaited_once()
    assert result["state"] == "unavailable"
    assert result["data"] is None
    assert result["sources"] == []


async def test_ordinary_search_omits_linked_poc_counts():
    get, result, text = await call(page(dict(row(), poc_count=3)), {})
    get.assert_awaited_once_with(PATH, {"sort": "published", "limit": 10})
    assert result["state"] == "ok"
    assert "poc_count" not in result["data"]["items"][0]
    assert "EIP-linked PoCs" not in text
    get, result, _ = await call(page(dict(row(), poc_count="malformed")), {})
    get.assert_awaited_once()
    assert result["state"] == "ok"
    assert "poc_count" not in result["data"]["items"][0]


async def test_false_linked_poc_filter_has_precise_recovery():
    get, result, _ = await call(page(), {"filters": {"without_pocs": False}})
    get.assert_not_awaited()
    assert result["state"] == "invalid"
    assert result["issue"]["recovery"] == "Omit without_pocs to remove the linked PoC filter."


async def test_empty_zero_linked_poc_page_preserves_applied_scope():
    get, result, text = await call(page(), {"filters": {"without_pocs": True}})
    get.assert_awaited_once_with(PATH, {"sort": "published", "limit": 10, "without_pocs": True})
    assert result["state"] == "empty"
    assert result["applied"]["filters"]["without_pocs"] is True
    assert result["data"]["items"] == []
    assert result["data"]["page"]["next_cursor"] is None
    assert "zero EIP-linked PoCs" in text


async def test_empty_page_is_a_single_read_without_an_invented_total():
    get, result, _ = await call(page(), {})
    get.assert_awaited_once_with(PATH, {"sort": "published", "limit": 10})
    assert result["state"] == "empty"
    assert result["data"]["items"] == []
    assert result["data"]["page"]["total"] is None
    assert result["data"]["page"]["has_more"] is False
    assert result["data"]["page"]["next_cursor"] is None


async def test_distinguishes_generated_and_publisher_titles_with_the_same_provider():
    response = page(row(), dict(row("EX-3"), title_source="eip-title-analysis"))
    _, result, text = await call(response, {})
    first, second = result["data"]["items"]
    assert first["title"]["refs"] != second["title"]["refs"]
    (key,) = second["title"]["refs"]
    assert f"[{key}] are generated by a model" in text


@pytest.mark.parametrize(
    "args",
    [
        {"limit": "5"},
        {"limit": True},
        {"limit": 0},
        {"limit": 101},
        {"query": "  "},
        {"query": "\x1f"},
        {"query": "query\x00"},
        {"filters": {"product": "product\x00"}},
        {"filters": {"vendor": "\x1c"}},
        {"filters": {"product": "\x1d"}},
        {"filters": {"ecosystem": "\x1e"}},
        {"filters": {"ecosystem": "registry", "package": "\x1c"}},
        {"filters": {"published_from": "2025-01-01T00:00:00.0000001Z"}},
        {"cursor": "bad token"},
        {"cursor": "a" * 2049},
        {"sort": "custom"},
        {"filters": '{"cisa_kev": true}'},
        {"filters": {"cisa_kev": False}},
        {"filters": {"cisa_kev": 1}},
        {"filters": {"cisa_kev": "true"}},
        {"filters": {"package": "PkgName"}},
        {"filters": {"ecosystem": None}},
        {"filters": {"severity": ["HIGH", "HIGH"]}},
        {"filters": {"severity": "HIGH"}},
        {"filters": {"published_from": "2024-02-30T10:00:00Z"}},
        {"filters": {"published_from": "2024-06-01T10:00:00"}},
        {"filters": {"published_from": "2024-06-01T10:00:00+00:70"}},
        {"filters": {"published_before": "2024-06-01T10:00:00"}},
        {"filters": {"published_from": DATE, "published_before": DATE_UTC}},
        {"filters": {"published_from": DATE, "published_before": "2024-06-28T16:00:00.123455Z"}},
        {"filters": {"with_pocs": True}},
        {"filters": {"without_pocs": False}},
        {"filters": {"without_pocs": 1}},
        {"filters": {"without_pocs": "true"}},
        {"filters": {"without_pocs": None}},
        {"publication_url": "https://example.invalid/", "filters": {}},
    ],
)
async def test_invalid_filters_never_broaden_a_read(args):
    get, result, _ = await call(page(), args)
    get.assert_not_awaited()
    assert result["state"] == "invalid"


@pytest.mark.parametrize("published", [None, "2024-06-28T16:00:00.123455Z", DATE_UTC])
async def test_lower_only_search_checks_dates_before_returning_a_cursor(published):
    response = page(dict(row(), published_at=published), limit=1, cursor="next")
    get, result, _ = await call(response, {"filters": {"published_from": DATE}, "limit": 1})
    get.assert_awaited_once_with(PATH, dict(published_from=DATE, limit=1, sort="published"))
    if published == DATE_UTC:
        assert result["state"] == "ok" and result["data"]["page"]["next_cursor"] == "next"
    else:
        assert result["state"] == "unavailable" and result["data"] is None


@pytest.mark.parametrize("lower", [None, "2020-01-01T00:00:00Z", DATE])
async def test_search_upper_bound_accepts_equal_lower_and_last_microsecond(lower):
    end = "2024-06-28T16:00:00.123457Z"
    filters = {"published_before": "2024-06-28T12:00:00.123457-04:00"}
    if lower:
        filters["published_from"] = lower
    response = dict(page(row(), limit=1, cursor="next"), published_before=end)
    args = {"filters": filters, "limit": 1, "cursor": "first"}
    get, result, _ = await call(response, args)
    get.assert_awaited_once_with(PATH, dict(filters, sort="published", limit=1, cursor="first"))
    assert result["state"] == "ok"
    assert result["applied"]["filters"] == filters
    assert result["data"]["published_before"] == end
    assert result["data"]["items"][0]["published"] == DATE
    assert result["data"]["page"]["next_cursor"] == "next"


@pytest.mark.parametrize(
    "response",
    [
        page(),
        dict(page(), published_before="2024-07-01T00:00:00Z"),
        dict(page(row(), limit=1, cursor="next"), published_before=DATE_UTC),
        dict(page(dict(row(), published_at=None)), published_before=DATE_UTC),
        dict(page(dict(row(), published_at="2024-05-30T23:59:59Z")), published_before=DATE_UTC),
    ],
)
async def test_search_refuses_unconfirmed_or_violated_date_scope(response):
    filters = {"published_from": "2024-06-01T00:00:00Z", "published_before": DATE}
    args = {"filters": filters, "limit": response["limit"]}
    get, result, _ = await call(response, args)
    get.assert_awaited_once()
    assert result["state"] == "unavailable" and result["data"] is None


@pytest.mark.parametrize(
    "response",
    [
        {},
        dict(page(), published_before=DATE_UTC),
        {"items": [], "limit": 10},
        page(limit=9),
        page(*[row()] * 11),
        page(cursor="skip"),
        page(row(), cursor="skip"),
        page(row(), cursor="first"),
        page(row(), cursor="bad\ntoken"),
        page(row(), cursor="a" * 2049),
        page(dict(row(), identifier="")),
        page(dict(row(), title_source=None)),
        page(dict(row(), published_at="not a date")),
        page({k: v for k, v in row().items() if k != "published_at"}),
    ],
)
async def test_malformed_api_page_never_becomes_an_empty_result_or_continuation(response):
    get, result, _ = await call(response, {"cursor": "first"})
    get.assert_awaited_once()
    assert result["state"] == "unavailable"
    assert result["data"] is None


async def test_both_channels_keep_every_identity_and_continuation_under_pressure():
    rows = [row(f"EX-{i:04}", f"{i} " + "x" * 126) for i in reversed(range(100))]
    token = "opaque" + "_" * 700
    args = {"limit": 100, "sort": "epss", "cursor": "first"}
    get, result, text = await call(page(*rows, limit=100, cursor=token), args)
    get.assert_awaited_once()
    assert result["state"] == "ok"
    items = result["data"]["items"]
    assert len(items) == result["data"]["page"]["represented"] == 100
    for raw, item in zip(rows, items, strict=True):
        assert raw["identifier"] == item["identifier"] and raw["identifier"] in text
        assert raw["title"] == item["title"]["value"]
        assert raw["published_at"] == item["published"]
    assert text.count(DATE) == 100
    assert "structured result" in text
    assert "apply only to titles" not in text
    assert result["data"]["page"]["next_cursor"] == token and token in text
    get, _, _ = await call(page(limit=100), dict(args, cursor=f" {token} "))
    get.assert_awaited_once_with(PATH, dict(args, cursor=token))


async def test_oversize_page_returns_neither_fragment_nor_cursor():
    token = "opaque" + "_" * 2042
    get, result, text = await call(page(row(), cursor=token, limit=1), {"limit": 1}, budget=4096)
    get.assert_awaited_once()
    assert result["state"] == "too_large"
    assert result["data"] is None and result["sources"] == []
    assert "opaque" not in text and "EX-2" not in text
    assert "smaller limit" not in text and "output budget" in text
    assert result["issue"]["recovery"] in text


async def test_oversized_multirow_search_can_restart_at_a_smaller_limit():
    rows = [row(f"EX-{i}", "x" * 1_500) for i in range(2)]
    _, result, text = await call(page(*rows, limit=2), {"limit": 2}, budget=4096)
    assert result["state"] == "too_large"
    assert "without a cursor" in text and "smaller limit" in text
    _, result, _ = await call(page(rows[0], limit=1, cursor="next"), {"limit": 1}, budget=4096)
    assert result["state"] == "ok" and result["data"]["page"]["next_cursor"] == "next"


async def test_title_provider_and_cursor_are_inert_in_markdown():
    title = "```\n# Example ![image](https://example.invalid/)"
    provider = "`<img src=x>"
    cursor = "``[link](https://example.invalid/)"
    _, result, text = await call(
        page(row(title=title, provider=provider), cursor=cursor, limit=1), {"limit": 1}
    )
    assert result["data"]["items"][0]["title"]["value"] == title
    assert result["sources"][0]["provider"] == provider
    tokens = MarkdownIt("commonmark").parse(text)
    all_tokens = [t for token in tokens for t in (token, *(token.children or []))]
    unsafe = {"link_open", "image", "html_inline", "html_block", "fence"}
    assert not any(t.type in unsafe for t in all_tokens)
    assert any(t.type == "code_inline" and t.content == cursor for t in all_tokens)
