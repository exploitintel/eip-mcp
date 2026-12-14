"""Final MCP responses for one source-dated publication series."""

import pytest

from eip_mcp_v3.config import Settings
from eip_mcp_v3.text import inline
from eip_mcp_v3.v4.server import create_v4_server

MEASURE = {"measure": "cve_publications"}
TRENDS = "/api/v1/statistics/trends"


class TrendsAPI:
    def __init__(self, payload):
        self.payload = payload
        self.paths = []

    async def get(self, path):
        self.paths.append(path)
        return self.payload


async def call(api, arguments, *, limit=40_000):
    server = create_v4_server(
        Settings(api_base_url="https://api.test", max_output_chars=limit), api
    )
    return await server.call_tool("get_statistics", arguments)


async def test_publications_selects_only_the_requested_24_months_in_both_channels(trends):
    api = TrendsAPI(trends)
    args = dict(MEASURE, from_period="2024-07-01", before_period="2026-07-01")
    result = await call(api, args)
    assert api.paths == [TRENDS]
    assert not result.is_error
    out = result.structured_content
    assert out["state"] == "ok"
    assert out["applied"] == args
    assert out["read"]["data_as_of"] == trends["as_of"]
    assert out["omissions"] == []
    data = out["data"]
    assert data["measure"] == args["measure"]
    assert data["grain"] == "month"
    assert data["from_period"] == args["from_period"]
    assert data["before_period"] == args["before_period"]
    assert data["gaps"] == []
    expected = [
        (p["period"], p["count"])
        for p in trends["cve_published"]["points"]
        if args["from_period"] <= p["period"] < args["before_period"]
    ]
    assert len(expected) == 24
    assert [(p["period"], p["count"]) for p in data["points"]] == expected
    assert {p["series"] for p in data["points"]} == {trends["cve_published"]["key"]}
    text = result.content[0].text
    assert trends["as_of"] in text
    assert [line for line in text.splitlines() if line.startswith("- ")] == [
        f"- {inline(period)} {inline(count)}" for period, count in expected
    ]
    assert "cve_weaknesses" not in result.model_dump_json()


async def test_default_window_uses_projection_in_utc_and_keeps_holes_and_reported_zero(trends):
    # Locally September, still August in UTC. The last observed point is June.
    trends["as_of"] = "2026-09-01T00:30:00+02:00"
    trends["cve_published"]["points"] = [
        {"period": "2025-07-01", "count": 70},
        {"period": "2026-06-01", "count": 0, "future_api_field": "ignored"},
        {"period": "2025-08-01", "count": 90},
    ]
    result = await call(TrendsAPI(trends), MEASURE)
    assert not result.is_error
    out = result.structured_content
    assert out["state"] == "partial"
    data = out["data"]
    assert data["from_period"] == "2025-08-01"
    assert data["before_period"] == "2026-08-01"
    assert [(p["period"], p["count"]) for p in data["points"]] == [
        ("2026-06-01", 0),
        ("2025-08-01", 90),
    ]
    assert len(data["gaps"]) == 10
    assert data["gaps"][-1] == "2026-07-01"
    assert out["omissions"][0]["represented"] == 2
    text = result.content[0].text
    assert all(m in text for m in data["gaps"])
    assert f"{inline('2026-06-01')} {inline(0)}" in text


async def test_no_reported_points_preserves_scope_without_implying_zero(trends):
    trends["cve_published"]["points"] = []
    args = dict(MEASURE, from_period="2024-12-01", before_period="2025-02-01")
    result = await call(TrendsAPI(trends), args)
    out = result.structured_content
    assert out["state"] == "partial"
    assert out["data"]["points"] == []
    assert out["data"]["gaps"] == ["2024-12-01", "2025-01-01"]
    assert out["omissions"][0]["represented"] == 0


@pytest.mark.parametrize(
    "bounds", [{}, {"from_period": "2025-01-01", "before_period": "2025-04-01"}]
)
async def test_omitted_measure_preserves_the_explicit_series_and_applied_scope(trends, bounds):
    api = TrendsAPI(trends)
    implicit = await call(api, bounds)
    explicit = await call(api, MEASURE | bounds)
    assert api.paths == [TRENDS, TRENDS]
    assert not implicit.is_error and implicit.content == explicit.content
    assert implicit.structured_content["applied"] == MEASURE | bounds
    for field in ("state", "applied", "data", "omissions", "sources"):
        assert implicit.structured_content[field] == explicit.structured_content[field]


@pytest.mark.parametrize(
    "arguments",
    [
        {"measure": None},
        {"measure": "unsupported"},
        dict(MEASURE, extra=True),
        dict(MEASURE, from_period="2026-02-01"),
        dict(MEASURE, before_period="2026-02-01"),
        dict(MEASURE, from_period=None, before_period=None),
        dict(MEASURE, from_period="2025-12-03", before_period="2026-01-01"),
        dict(MEASURE, from_period="2025-13-01", before_period="2026-01-01"),
        dict(MEASURE, from_period="2026-01-01", before_period="2026-01-01"),
        dict(MEASURE, from_period="2026-02-01", before_period="2026-01-01"),
        dict(MEASURE, from_period="2020-12-01", before_period="2026-01-01"),
    ],
)
async def test_invalid_window_or_measure_is_rejected_before_io(arguments):
    api = TrendsAPI({})
    result = await call(api, arguments)
    assert result.is_error
    assert api.paths == []


async def test_explicit_incomplete_month_is_rejected_without_silent_clipping(trends):
    args = dict(MEASURE, from_period="2026-07-01", before_period="2026-09-01")
    result = await call(TrendsAPI(trends), args)
    assert result.is_error
    assert result.structured_content["state"] == "invalid"
    assert result.structured_content["data"] is None


@pytest.mark.parametrize(
    "patch",
    [
        {"as_of": None},
        {"as_of": "2026-08-01T19:00:00"},
        {"as_of": "2026-02-30T11:00:00Z"},
        {"as_of": "0001-01-01T00:00:00+10:00"},
        {"cve_published": {}},
        {"cve_published": {"key": "published", "label": "Published"}},
    ],
)
async def test_invalid_projection_does_not_become_an_empty_result(trends, patch):
    result = await call(TrendsAPI(trends | patch), MEASURE)
    assert result.is_error
    assert result.structured_content["state"] == "unavailable"


@pytest.mark.parametrize(
    "point",
    [
        {"period": "2026-07-01", "count": 10},  # Duplicate period
        {"period": "2026-07-17", "count": 10},
        {"period": "2026-07-01", "count": -1},
        {"period": "2026-07-01", "count": True},
        {"period": "2026-07-01", "count": "10"},
    ],
)
async def test_invalid_or_duplicate_month_is_a_failed_read(trends, point):
    trends["cve_published"]["points"].append(point)
    result = await call(TrendsAPI(trends), MEASURE)
    assert result.is_error
    assert result.structured_content["state"] == "unavailable"


async def test_full_sixty_months_or_a_non_advancing_size_error(trends):
    args = dict(MEASURE, from_period="2021-08-01", before_period="2026-08-01")
    result = await call(TrendsAPI(trends), args)
    assert len(result.structured_content["data"]["points"]) == 60
    small = await call(TrendsAPI(trends), args, limit=4_096)
    assert small.is_error
    assert small.structured_content["state"] == "too_large"
    assert small.structured_content["data"] is None
    assert "shorter interval" in small.content[0].text
    assert len(small.model_dump_json()) <= 4_096


async def test_upstream_series_label_is_structured_data_only(trends):
    hostile = "```\n# PWNED ![image](https://example.invalid/) <img src=x>"
    trends["cve_published"]["label"] = hostile
    result = await call(TrendsAPI(trends), MEASURE)
    points = result.structured_content["data"]["points"]
    assert points and all(point["label"] == hostile for point in points)
    assert "PWNED" not in result.content[0].text
