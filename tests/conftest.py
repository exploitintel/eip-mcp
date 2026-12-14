import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

from eip_mcp_v3.api_client import EipApiClient
from eip_mcp_v3.config import Settings
from eip_mcp_v3.v4.server import create_v4_server

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
async def v4_live():
    """Compare each answer with its own read, even if the projection changes between calls."""

    class RecordingAPI(EipApiClient):
        def __init__(self, settings):
            super().__init__(settings)
            self.reads = []

        async def get(self, path, params=None):
            payload = await super().get(path, params)
            self.reads.append((path, deepcopy(params), deepcopy(payload)))
            return payload

        async def post(self, path, body):
            assert path == "/api/v1/advisory-summaries"
            payload = await super().post(path, body)
            self.reads.append((path, deepcopy(body), deepcopy(payload)))
            return payload

    base = os.environ.get("EIP_MCP_TEST_API_BASE_URL", "").strip()
    if not base:
        pytest.skip("set EIP_MCP_TEST_API_BASE_URL to run live tests")
    settings = Settings.from_env({"EIP_API_BASE_URL": base})
    api = RecordingAPI(settings)
    try:
        yield create_v4_server(settings, api), api
    finally:
        await api.aclose()


@pytest.fixture
def log4shell() -> dict:
    return load_fixture("vuln_log4shell.json")


@pytest.fixture
def research() -> dict:
    """A record whose research HAS been run: one analyst writeup, six claims.

    Recorded whole from the live API. `vuln_log4shell.json` carries
    `research_resources: {total: 0}` - research not yet run for it - which is
    what made the collection look empty and kept it unrendered for so long.
    """
    return load_fixture("vuln_research.json")


@pytest.fixture
def rejected_vuln() -> dict:
    return load_fixture("vuln_rejected.json")


@pytest.fixture
def advisory_counts():
    return {
        "filters": {
            "published_from": "2024-01-31T00:00:00Z",
            "published_before": "2024-02-02T00:00:00Z",
        },
        "population": "distinct_public_advisories",
        "date_basis": "selected_publication",
        "interval": "[from,before)",
        "exclusions": ["search_excluded", "undated"],
        "undated_total": None,
        "precision": "exact",
        "group_by": "severity",
        "groups": [{"key": "HIGH", "count": 3}, {"key": "OTHER", "count": 1}],
        "missing": 2,
        "total": 6,
        "revision": "sha256:" + "abc1" * 16,
    }


@pytest.fixture
def batch_cases(research, log4shell):
    """Both batch operations over the same recorded identities, scores and totals."""
    first, alias = research["identifiers"]
    second = log4shell["identifier"]
    ids = [alias.lower(), second, first, "CVE-2099-9999999999"]
    outcomes = [
        {
            "position": i,
            "input": ids[i],
            "resolution": "resolved" if preferred else "unresolved",
            "matched_identifier": ids[i].upper() if preferred else None,
            "preferred_identifier": preferred,
            "duplicate_of": 0 if i == 2 else None,
        }
        for i, preferred in enumerate([first, second, first, None])
    ]
    base = {"consistency": "repeatable_read", "outcomes": outcomes}
    fields = ["cvss", "research_count", "reference_count"]
    rows = [
        {
            "identifier": item["identifier"],
            "cells": [
                {"field": "cvss", "value": item["cvss"]},
                {"field": "research_count", "value": item["research_resources"]["total"]},
                {"field": "reference_count", "value": item["references"]["total"]},
            ],
        }
        for item in (research, log4shell)
    ]
    return {
        "resolve_advisories": (dict(base, fields=[], rows=[]), {"identifiers": ids}),
        "compare_advisories": (
            dict(base, fields=fields, rows=rows),
            {"identifiers": ids, "fields": fields.copy()},
        ),
    }


@pytest.fixture
def poc_trojan() -> dict:
    return load_fixture("poc_trojan.json")


@pytest.fixture
def poc_unlinked() -> dict:
    return load_fixture("poc_unlinked.json")


@pytest.fixture
def pocs_page() -> dict:
    return load_fixture("pocs_page.json")


@pytest.fixture
def search_kev() -> dict:
    return load_fixture("search_kev.json")


@pytest.fixture
def codesearch_jndi() -> dict:
    return load_fixture("codesearch_jndi.json")


@pytest.fixture
def statistics() -> dict:
    return load_fixture("statistics.json")


@pytest.fixture
def trends() -> dict:
    return load_fixture("trends.json")


@pytest.fixture
def readiness() -> dict:
    return load_fixture("readiness.json")
