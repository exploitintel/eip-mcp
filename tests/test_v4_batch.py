"""Batched advisory reads preserve identity, scope and evidence as one complete result."""

import json

import httpx2
import pytest
from jsonschema import Draft202012Validator
from markdown_it import MarkdownIt

from eip_mcp_v3.api_client import EipApiClient
from eip_mcp_v3.config import Settings
from eip_mcp_v3.v4.server import create_v4_server

PATH = "/api/v1/advisory-summaries"
RESOLVE = "resolve_advisories"
COMPARE = "compare_advisories"
HOSTILE = "```\n# TITLE ![image](https://example.invalid/) <img src=x>"


async def _call(name, payload, args, *, status=200, budget=40_000):
    requests = []

    def respond(request):
        requests.append(request)
        return httpx2.Response(status, json=payload)

    settings = Settings("https://api.invalid", max_output_chars=budget)
    api = EipApiClient(settings, transport=httpx2.MockTransport(respond))
    try:
        wire = await create_v4_server(settings, api).call_tool(name, args)
    finally:
        await api.aclose()
    (request,) = requests
    assert request.method == "POST" and request.url.path == PATH and not request.url.query
    assert json.loads(request.content) == args
    assert len(wire.model_dump_json()) <= budget
    result = wire.structured_content
    if wire.is_error:
        assert result["data"] is result["applied"] is None
        assert result["read"]["consistency"] == "unknown" and not result["sources"]
        assert "private" not in wire.model_dump_json()
    else:
        assert result["applied"] == args and not result["omissions"]
        assert result["read"]["revision"] is result["read"]["data_as_of"] is None
        assert result["data"]["consistency"] == "repeatable_read"
    return result, wire.content[0].text


async def test_published_schema_and_runtime_reject_invalid_batches_before_transport():
    def unexpected(request):
        pytest.fail("A malformed batch reached the transport")

    settings = Settings("https://api.invalid")
    api = EipApiClient(settings, transport=httpx2.MockTransport(unexpected))
    try:
        with pytest.raises(ValueError, match="POST only"):
            await api.get(PATH)
        server = create_v4_server(settings, api)
        schemas = {t.name: Draft202012Validator(t.input_schema) for t in await server.list_tools()}
        ids = {"identifiers": ["bad", "bad"]}
        fields = {"fields": ["cvss"]}
        too_many = [
            "cvss",
            "epss",
            "catalogs",
            "signals",
            "weaknesses",
            "lifecycle",
            "research_count",
        ]
        schemas[RESOLVE].validate({"identifiers": [""]})
        schemas[COMPARE].validate(ids | fields)
        for name, args in [
            (RESOLVE, ids | fields),
            (RESOLVE, {"identifiers": []}),
            (RESOLVE, {"identifiers": ["x"] * 11}),
            (RESOLVE, {"identifiers": ["x" * 201]}),
            (RESOLVE, {"identifiers": ["x", None]}),
            (COMPARE, ids),
            (COMPARE, {"identifiers": ["x"], **fields}),
            (COMPARE, ids | {"fields": []}),
            (COMPARE, ids | {"fields": ["cvss", "cvss"]}),
            (COMPARE, ids | {"fields": ["cvss", "private"]}),
            (COMPARE, ids | fields | {"private": True}),
            (COMPARE, ids | {"fields": too_many}),
        ]:
            assert not schemas[name].is_valid(args)
            wire = await server.call_tool(name, args)
            assert wire.is_error and wire.structured_content["state"] == "invalid"
            assert "private" not in wire.model_dump_json()
    finally:
        await api.aclose()


def _assert_inert(text):
    for block in MarkdownIt("commonmark").parse(text):
        for token in (block, *(block.children or [])):
            assert token.type not in {"link_open", "image", "html_inline", "html_block", "fence"}


async def test_resolution_preserves_original_positions_aliases_and_non_matches(batch_cases):
    raw, args = batch_cases[RESOLVE]
    excluded = "CVE-2023-1015"
    for name, resolution, duplicate in [
        (excluded, "excluded", None),
        ("CVE-2099-1234", "ambiguous", None),
        ("cve-2099-1234", "ambiguous", 5),
        (" CVE-2023-1015", "invalid", None),
        (HOSTILE, "invalid", None),
        (HOSTILE, "invalid", 8),
    ]:
        args["identifiers"].append(name)
        key = excluded if resolution == "excluded" else None
        raw["outcomes"].append(
            {
                "position": len(raw["outcomes"]),
                "input": name,
                "resolution": resolution,
                "preferred_identifier": key,
                "matched_identifier": key,
                "duplicate_of": duplicate,
            }
        )
    result, text = await _call(RESOLVE, raw, args)
    assert result["state"] == "ok" and not result["sources"]
    data = result["data"]
    assert data["fields"] == data["rows"] == []
    for got, expected in zip(data["outcomes"], raw["outcomes"], strict=True):
        if expected["resolution"] == "resolved":
            expected = dict(expected, canonical="/vuln/" + expected["preferred_identifier"])
            assert expected["canonical"] in text
        assert got == expected
    assert f"/vuln/{excluded}" not in text
    _assert_inert(text)


async def test_comparison_preserves_first_occurrence_order_and_distinguishes_totals(batch_cases):
    raw, args = batch_cases[COMPARE]
    result, text = await _call(COMPARE, raw, args)
    assert result["state"] == "ok"
    data = result["data"]
    assert data["fields"] == args["fields"]
    assert [row["duplicate_of"] for row in data["outcomes"]] == [None, None, 0, None]
    assert "reviewed research resources" in text and "advisory references" in text
    for got, row, source in zip(data["rows"], raw["rows"], result["sources"], strict=True):
        assert got["identifier"] == row["identifier"]
        cvss, research, references = got["cells"]
        assert [research, references] == row["cells"][1:]
        score = row["cells"][0]["value"].copy()
        assert all(source[k] == v for k, v in score.pop("provenance").items())
        assert cvss == {"field": "cvss", "value": dict(score, refs=[source["key"]])}
        assert score["version"] in text and text.count(f"[{source['key']}]") >= 2


@pytest.mark.parametrize("conflict", ["unresolved", "ambiguous"])
async def test_matched_alias_requires_a_unique_preferred_identifier(batch_cases, conflict):
    raw, args = batch_cases[RESOLVE]
    alias, _, preferred, _ = raw["outcomes"]
    assert preferred["input"] == alias["preferred_identifier"]
    preferred.update(
        resolution=conflict,
        matched_identifier=None,
        preferred_identifier=None,
        duplicate_of=None,
    )
    result, _ = await _call(RESOLVE, raw, args)
    assert result["state"] == "unavailable"


async def test_no_resolved_entities_still_returns_every_input_outcome(batch_cases):
    raw, args = batch_cases[COMPARE]
    unknown = raw["outcomes"][-1]["input"]
    ids = [unknown, "", unknown.lower(), "CVE-2023-１０１５"]
    args["identifiers"] = ids
    raw["rows"] = []
    raw["outcomes"] = [
        dict(
            raw["outcomes"][-1],
            input=name,
            position=i,
            resolution="invalid" if i % 2 else "unresolved",
            duplicate_of=0 if i == 2 else None,
        )
        for i, name in enumerate(ids)
    ]
    result, text = await _call(COMPARE, raw, args)
    assert result["state"] == "ok" and not result["sources"]
    assert result["data"] == raw and "No second distinct advisory" in text


async def test_flags_keep_separate_evidence_and_lifecycle_keeps_the_source_alias(
    batch_cases, research, log4shell
):
    raw, args = batch_cases[COMPARE]
    fields = ["catalogs", "signals", "lifecycle", "epss"]
    raw["fields"] = args["fields"] = fields
    for row, detail in zip(raw["rows"], [research, log4shell], strict=True):
        facts = detail["exploitation"]
        claims = detail["lifecycle"]["items"]
        for item in claims:
            item["data"].pop("reasons")
        catalogs = {k: facts[k] for k in ("cisa_kev", "vulncheck_kev")}
        signals = {k: facts[k] for k in ("reported_exploitation", "known_ransomware", "ssvc")}
        values = [catalogs, signals, claims, detail["epss"]]
        row["cells"] = [
            {"field": key, "value": value} for key, value in zip(fields, values, strict=True)
        ]
    negative = raw["rows"][0]["cells"][0]["value"]["cisa_kev"]
    negative.update(listed=False, added_at=None, provenance=None)
    result, _ = await _call(COMPARE, raw, args)
    assert result["state"] == "ok"
    catalogs, signals, lifecycle, epss = [
        cell["value"] for cell in result["data"]["rows"][0]["cells"]
    ]
    assert catalogs["cisa_kev"] == {"listed": False, "added_at": None, "refs": []}
    assert catalogs["vulncheck_kev"]["refs"] != signals["reported_exploitation"]["refs"]
    assert [item["vulnerability_id"] for item in lifecycle] == [
        item["data"]["vulnerability_id"] for item in research["lifecycle"]["items"]
    ]
    assert epss["percentile"] == research["epss"]["percentile"]
    negative.update(added_at="2025-01-01T00:00:00Z")
    failed, _ = await _call(COMPARE, raw, args)
    assert failed["state"] == "unavailable"


@pytest.mark.parametrize("foreign", ["other", "unresolved", "excluded"])
async def test_lifecycle_cannot_contradict_the_batch(batch_cases, research, log4shell, foreign):
    raw, args = batch_cases[COMPARE]
    raw["fields"] = args["fields"] = ["lifecycle"]
    for row, detail in zip(raw["rows"], [research, log4shell], strict=True):
        claim = detail["lifecycle"]["items"][0]
        claim["data"].pop("reasons")
        row["cells"] = [{"field": "lifecycle", "value": [claim]}]
    first, second = raw["rows"]
    if foreign == "other":
        first["cells"], second["cells"] = second["cells"], first["cells"]
    else:
        outcome = raw["outcomes"][-1]
        name = outcome["input"]
        if foreign == "excluded":
            outcome.update(
                resolution="excluded", preferred_identifier=name, matched_identifier=name
            )
        first["cells"][0]["value"][0]["data"]["vulnerability_id"] = name.lower()
    result, _ = await _call(COMPARE, raw, args)
    assert result["state"] == "unavailable"


async def test_single_distinct_advisory_retains_absence_reasons_and_hostile_claims(
    batch_cases,
    research,
):
    raw, args = batch_cases[COMPARE]
    del args["identifiers"][1]
    del raw["outcomes"][1]
    for i, outcome in enumerate(raw["outcomes"]):
        outcome["position"] = i
    raw["rows"].pop()
    claim = research["weaknesses"]["items"][0]
    claim["data"] = {"cwe_id": HOSTILE}
    claim["provider"] = HOSTILE
    cells = [
        {"field": "weaknesses", "value": [claim]},
        {"field": "lifecycle", "value": None, "reason": "too_many_claims"},
        {"field": "epss", "value": None, "reason": "not_reported"},
    ]
    raw["rows"][0]["cells"] = cells
    args["fields"] = raw["fields"] = [item["field"] for item in cells]
    result, text = await _call(COMPARE, raw, args)
    assert result["state"] == "ok" and "No second distinct advisory" in text
    (row,) = result["data"]["rows"]
    (source,) = result["sources"]
    assert source["provider"] == HOSTILE
    assert row["cells"][0]["value"] == [{"cwe_id": HOSTILE, "refs": [source["key"]]}]
    assert row["cells"][1:] == cells[1:]
    _assert_inert(text)


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r.update(consistency="unknown"),
        lambda r: r["fields"].reverse(),
        lambda r: r["outcomes"].pop(),
        lambda r: r["outcomes"][1].update(position=0),
        lambda r: r["outcomes"][0].update(input="private"),
        lambda r: r["outcomes"][0].update(matched_identifier="CVE-2099-0000"),
        lambda r: r["outcomes"][0].update(canonical="/vuln/private"),
        lambda r: r["outcomes"][0].update(preferred_identifier="../private"),
        lambda r: r["outcomes"][2].update(duplicate_of=1),
        lambda r: r["outcomes"][2].update(resolution="excluded"),
        lambda r: r["outcomes"][3].update(resolution="invalid"),
        lambda r: r["rows"].reverse(),
        lambda r: r["rows"].append(r["rows"][0]),
        lambda r: r["rows"][0]["cells"].pop(),
        lambda r: r["rows"][0]["cells"].reverse(),
        lambda r: r["rows"][0]["cells"][0]["value"]["provenance"].update(pointer=""),
        lambda r: r["rows"][0]["cells"][0].update(value=None, reason="too_many_claims"),
        lambda r: r["rows"][0]["cells"][1].update(value=False),
        lambda r: r["rows"][0]["cells"][1].update(value=-1),
    ],
)
async def test_inconsistent_batch_is_never_a_successful_partial_answer(change, batch_cases):
    raw, args = batch_cases[COMPARE]
    change(raw)
    result, _ = await _call(COMPARE, raw, args)
    assert result["state"] == "unavailable"


@pytest.mark.parametrize(
    "ids,fields,hint",
    [
        (2, 1, "output budget"),
        (2, 2, "fewer fields"),
        (3, 1, "fewer identifiers"),
        (3, 2, "fewer fields or identifiers"),
    ],
)
async def test_oversize_comparison_only_suggests_valid_reductions(batch_cases, ids, fields, hint):
    raw, args = batch_cases[COMPARE]
    raw["outcomes"] = raw["outcomes"][:ids]
    args["identifiers"] = args["identifiers"][:ids]
    args["fields"] = raw["fields"] = raw["fields"][:fields]
    for row in raw["rows"]:
        row["cells"] = row["cells"][:fields]
    raw["rows"][0]["cells"][0]["value"]["provenance"]["pointer"] = "x" * 5_000
    result, text = await _call(COMPARE, raw, args, budget=4096)
    assert result["state"] == "too_large" and hint in text
    assert ("fields" in text) == (fields > 1)
    assert ("identifiers" in text) == (ids > 2)


@pytest.mark.parametrize("name", [RESOLVE, COMPARE])
async def test_missing_endpoint_or_oversized_batch_never_yields_a_subset(name, batch_cases):
    raw, args = batch_cases[name]
    failed, _ = await _call(name, {"detail": "private"}, args, status=404)
    assert failed["state"] == "unavailable"
    if name == COMPARE:
        raw["rows"][1]["cells"][0]["value"]["provenance"]["pointer"] = "x" * 5_000
    else:
        for i in range(4, 10):
            key = "CVE-2099-" + str(i) * 191
            args["identifiers"].append(key)
            raw["outcomes"].append(
                dict(
                    raw["outcomes"][0],
                    position=i,
                    input=key,
                    matched_identifier=key,
                    preferred_identifier=key,
                )
            )
    result, _ = await _call(name, raw, args, budget=4096)
    assert result["state"] == "too_large"
