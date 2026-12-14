"""One exact aggregate, including the applied population and any missing values."""

import httpx2
import pytest
from jsonschema import Draft202012Validator
from markdown_it import MarkdownIt

from eip_mcp_v3.api_client import EipApiClient
from eip_mcp_v3.config import Settings
from eip_mcp_v3.v4.server import create_v4_server

TOOL = "count_advisories"
PATH = "/api/v1/vulnerabilities/counts"
BOUNDS = {"published_from": "2024-01-31T00:00:00Z", "published_before": "2024-02-02T00:00:00Z"}


async def _call(payload, *, filters=BOUNDS, group_by="severity", status=200, budget=40_000):
    args = {"filters": filters}
    if group_by is not None:
        args["group_by"] = group_by
    requests = []

    def respond(request):
        requests.append(request)
        return httpx2.Response(status, json=payload)

    settings = Settings("https://example.invalid", max_output_chars=budget)
    api = EipApiClient(settings, transport=httpx2.MockTransport(respond))
    try:
        wire = await create_v4_server(settings, api).call_tool(TOOL, args)
    finally:
        await api.aclose()
    (request,) = requests
    assert request.method == "GET" and request.url.path == PATH
    assert request.url.params == httpx2.QueryParams(dict(filters, group_by=group_by or "none"))
    result = wire.structured_content
    assert len(wire.model_dump_json()) <= budget
    assert not result["sources"] and not result["omissions"]
    if wire.is_error:
        assert result["state"] == result["issue"]["code"]
        assert result["data"] is result["applied"] is result["read"]["revision"] is None
        assert result["read"]["consistency"] == "unknown"
    else:
        assert result["state"] == "ok"
        assert result["applied"] == dict(args, group_by=group_by or "none")
        assert result["data"] == {k: v for k, v in payload.items() if k != "revision"}
        assert result["read"]["revision"] == payload["revision"]
        assert result["read"]["consistency"] == "single_read"
    return result, wire.content[0].text


async def test_count_request_contract_and_unsupported_options_never_reach_transport():
    def no_read(request):
        pytest.fail("invalid count reached transport")

    settings = Settings("https://example.invalid")
    api = EipApiClient(settings, transport=httpx2.MockTransport(no_read))
    try:
        with pytest.raises(ValueError, match="GET only"):
            await api.post(PATH, {})
        server = create_v4_server(settings, api)
        tool = next(tool for tool in await server.list_tools() if tool.name == TOOL)
        schema = Draft202012Validator(tool.input_schema)
        valid = {"filters": BOUNDS}
        schema.validate(valid)
        invalid = [
            {},
            {"filters": {}},
            {"filters": {"published_from": BOUNDS["published_from"]}},
            {"filters": {"published_before": BOUNDS["published_before"]}},
            {"filters": dict(BOUNDS, published_before="2024-02-02")},
            {"filters": dict(BOUNDS, published_before="2024-02-02T00:00:00.0000001Z")},
            {"filters": dict(BOUNDS, published_before=None)},
            {"filters": dict(BOUNDS, cisa_kev=False)},
            {"filters": dict(BOUNDS, cisa_kev=1)},
            {"filters": dict(BOUNDS, without_pocs=True)},
            {"filters": dict(BOUNDS, severity=["LOW", "LOW"])},
            {"filters": dict(BOUNDS, severity=["OTHER"])},
            {"filters": dict(BOUNDS, package="name")},
            {"filters": dict(BOUNDS, vendor="v\x00")},
            {"filters": dict(BOUNDS, unsupported=True)},
            dict(valid, group_by="vendor"),
            dict(valid, group_by=None),
            *(dict(valid, **{key: "unexpected"}) for key in ("query", "sort", "cursor", "limit")),
        ]
        for args in invalid:
            assert not schema.is_valid(args), args
        invalid.extend(
            {"filters": dict(BOUNDS, **override)}
            for override in [
                {"published_before": "2024-01-30T20:00:00-04:00"},
                {"published_before": "2024-01-31T00:30:00+01:00"},
                {"published_before": "2025-01-31T00:00:00.000001Z"},
                {"published_before": "9999-12-31T23:59:59-01:00"},
                {"product": "  "},
            ]
        )
        for args in invalid:
            wire = await server.call_tool(TOOL, args)
            assert wire.is_error and wire.structured_content["state"] == "invalid", args
            if isinstance(args.get("filters"), dict) and args["filters"].get("without_pocs"):
                assert "without_pocs" not in wire.structured_content["issue"]["recovery"]
    finally:
        await api.aclose()


async def test_exact_severity_partition_keeps_missing_and_other_distinct(advisory_counts):
    result, text = await _call(advisory_counts)
    assert result["state"] == "ok"
    assert "exact" in text.lower() and "missing" in text.lower() and "undated" in text.lower()
    assert "HIGH" in text and "OTHER" in text and advisory_counts["revision"] in text


async def test_scoped_count_checks_normalized_api_values_and_renders_hostile_names(advisory_counts):
    hostile = "``` ![image](https://example.invalid/) <img src=x>"
    filters = dict(
        BOUNDS,
        published_from="2024-01-30T19:00:00-05:00",
        published_before="2024-02-02T02:00:00+02:00",
        cwe="CWE-0079",
        cisa_kev=True,
        severity=["LOW", "HIGH"],
        vendor=hostile,
        product="Model  22",
        ecosystem="Registry",
        package="Example",
    )
    applied = dict(filters, **BOUNDS, cwe="CWE-79", severity=["HIGH", "LOW"])
    raw = dict(advisory_counts, filters=applied, groups=[{"key": "LOW", "count": 6}], missing=0)
    result, text = await _call(raw, filters=filters)
    assert result["state"] == "ok"
    assert "Model 22" not in text and "structured" in text
    tokens = MarkdownIt("commonmark").parse(text)
    unsafe = {"link_open", "image", "html_inline", "html_block", "fence"}
    assert not any(t.type in unsafe for token in tokens for t in (token, *(token.children or [])))
    assert any(t.content == hostile for token in tokens for t in token.children or [])
    for change in (
        {"package": "example"},
        {"cisa_kev": 1},
        {"severity": ["LOW"]},
        {"severity": ["LOW", "HIGH"]},
    ):
        result, _ = await _call(dict(raw, filters=applied | change), filters=filters)
        assert result["state"] == "unavailable"
    for change in (
        {"groups": [{"key": "HIGH", "count": 5}], "missing": 1},
        {"groups": [{"key": "MEDIUM", "count": 6}]},
    ):
        result, _ = await _call(raw | change, filters=filters)
        assert result["state"] == "unavailable"


async def test_366_days_can_intersect_fourteen_utc_months(advisory_counts):
    filters = {
        "published_from": "2023-01-31T12:00:00Z",
        "published_before": "2024-02-01T12:00:00Z",
    }
    months = [f"2023-{m:02d}" for m in range(1, 13)] + ["2024-01", "2024-02"]
    raw = dict(
        advisory_counts,
        filters=filters,
        group_by="publication_month",
        total=14,
        groups=[{"key": month, "count": 1} for month in months],
        missing=0,
    )
    result, _ = await _call(raw, filters=filters, group_by="publication_month")
    assert result["state"] == "ok"
    # Shift to exactly midnight UTC. February is now entirely outside the interval.
    end = dict(filters, published_before="2024-02-01T00:00:00Z")
    result, _ = await _call(dict(raw, filters=end), filters=end, group_by="publication_month")
    assert result["state"] == "unavailable"


async def test_zero_is_a_complete_result_but_unavailable_is_never_zero(advisory_counts):
    raw = dict(advisory_counts, group_by="none", total=0, groups=[], missing=0)
    result, _ = await _call(raw, group_by=None)
    assert result["state"] == "ok" and result["data"]["total"] == 0
    for status in (404, 503):
        result, text = await _call({"detail": "hidden"}, group_by=None, status=status)
        assert result["state"] == "unavailable" and "hidden" not in text
    result, _ = await _call(dict(raw, groups=[{"key": "HIGH", "count": 1}], total=1), group_by=None)
    assert result["state"] == "unavailable"


@pytest.mark.parametrize(
    "change",
    [
        {"precision": "estimate"},
        {"population": "public_cves"},
        {"date_basis": "tracked"},
        {"interval": "[from,before]"},
        {"exclusions": ["undated"]},
        {"undated_total": 0},
        {"revision": "unstable"},
        {"filters": dict(BOUNDS, published_from="2024-01-01T00:00:00Z")},
        {"filters": dict(BOUNDS, cwe="CWE-79")},
        {"group_by": "none"},
        {"total": 5},
        {"total": "6"},
        {"total": True, "missing": 1, "groups": []},
        {"missing": -1, "total": 3},
        {"groups": [{"key": "UNKNOWN", "count": 4}]},
        {"groups": [{"key": "HIGH", "count": 0}, {"key": "LOW", "count": 4}]},
        {"groups": [{"key": "LOW", "count": 1}, {"key": "HIGH", "count": 3}]},
        {"groups": [{"key": "LOW", "count": 1}, {"key": "LOW", "count": 3}]},
    ],
)
async def test_inconsistent_count_is_not_data(advisory_counts, change):
    result, _ = await _call(advisory_counts | change)
    assert result["state"] == "unavailable"


async def test_oversize_never_drops_applied_filters_or_groups(advisory_counts):
    filters = dict(BOUNDS, product="X" * 2048)
    raw = dict(advisory_counts, filters=filters)
    result, text = await _call(raw, filters=filters, budget=4096)
    assert result["state"] == "too_large" and "Omit group_by" in text
    raw.update(group_by="none", groups=[], missing=0)
    result, text = await _call(raw, filters=filters, group_by=None, budget=4096)
    assert result["state"] == "too_large" and "output budget" in text
    assert "group_by" not in text
