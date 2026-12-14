"""Compare each submitted batch to its own read, including every original citation."""

import pytest

from eip_mcp_v3.config import DEFAULT_MAX_OUTPUT_CHARS

FIRST = "CVE-2021-44228"
SECOND = "CVE-2024-0841"
EXCLUDED = "CVE-2023-1015"


def _check_value(cell, raw, sources):
    field = cell["field"]
    assert field == raw["field"]
    if raw["value"] is None or field in {"research_count", "reference_count"}:
        assert cell == raw
        return

    def cited(got, expected, provenance):
        if provenance is None:
            assert got == dict(expected, refs=[])
            return
        (key,) = got["refs"]
        assert got == dict(expected, refs=[key])
        assert all(sources[key][k] == v for k, v in provenance.items())

    def measurement(got, original):
        if original is None:
            assert got is None
            return
        values = {k: v for k, v in original.items() if k != "provenance"}
        cited(got, values, original["provenance"])

    value = cell["value"]
    if field in {"catalogs", "signals"}:
        assert value.keys() == raw["value"].keys()
        for name, entry in raw["value"].items():
            measurement(value[name], entry)
    elif field in {"lifecycle", "weaknesses"}:
        for claim, entry in zip(value, raw["value"], strict=True):
            cited(claim, entry["data"], {k: v for k, v in entry.items() if k != "data"})
    else:
        measurement(value, raw["value"])


@pytest.mark.parametrize(
    "fields",
    [
        [],
        ["reference_count", "cvss", "research_count", "epss"],
        ["weaknesses", "lifecycle"],
        ["signals", "catalogs"],
    ],
)
async def test_aliases_and_selected_cells_share_one_call(v4_live, fields):
    server, api = v4_live
    ids = ["ghsa-jfh8-c2jp-5v3q", FIRST, SECOND, "CVE-2099-9999999999", EXCLUDED, " " + SECOND]
    args = {"identifiers": ids}
    if fields:
        args["fields"] = fields
    name = "compare_advisories" if fields else "resolve_advisories"
    wire = await server.call_tool(name, args)
    result = wire.structured_content
    assert result["state"] == "ok", result["issue"]
    assert len(wire.model_dump_json()) <= DEFAULT_MAX_OUTPUT_CHARS
    ((path, body, raw),) = api.reads
    assert path == "/api/v1/advisory-summaries" and body == result["applied"] == args
    assert result["read"]["consistency"] == "single_read"
    assert result["read"]["revision"] is None
    data = result["data"]
    assert data["consistency"] == raw["consistency"] == "repeatable_read"
    assert data["fields"] == raw["fields"] == fields
    assert [item["input"] for item in data["outcomes"]] == ids
    assert [item["resolution"] for item in data["outcomes"]] == [
        "resolved",
        "resolved",
        "resolved",
        "unresolved",
        "excluded",
        "invalid",
    ]
    for i, (got, original) in enumerate(zip(data["outcomes"], raw["outcomes"], strict=True)):
        assert got["position"] == i
        assert got["duplicate_of"] == (0 if i == 1 else None)
        if i < 3:
            preferred = FIRST if i < 2 else SECOND
            assert got["matched_identifier"] == ids[i].upper()
            assert got["preferred_identifier"] == preferred
            assert got == dict(original, canonical="/vuln/" + preferred)
        else:
            assert got == original and "canonical" not in got

    sources = {source["key"]: source for source in result["sources"]}
    assert [row["identifier"] for row in data["rows"]] == ([FIRST, SECOND] if fields else [])
    for row, original in zip(data["rows"], raw["rows"], strict=True):
        assert row["identifier"] == original["identifier"]
        assert [cell["field"] for cell in row["cells"]] == fields
        for cell, entry in zip(row["cells"], original["cells"], strict=True):
            _check_value(cell, entry, sources)
