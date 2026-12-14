"""Exact public advisory totals over one bounded publication interval."""

import re
from collections.abc import Iterable
from datetime import timedelta
from itertools import pairwise
from typing import Literal, Self, get_args

from pydantic import Field, TypeAdapter, model_validator

from ..api_client import ADVISORY_COUNTS_PATH, EipApiClient
from ..text import one_line
from .result import Answer, Invalid, Model, Request, Revision, Timestamp, span
from .search import AdvisoryFilters, Severity, check_publication_time, publication_time

GroupBy = Literal["none", "severity", "publication_month"]
_TIMESTAMP = TypeAdapter(Timestamp)


class CountFilters(AdvisoryFilters):
    published_from: Timestamp = Field(description="Inclusive publication time with a UTC offset.")
    published_before: Timestamp = Field(description="Exclusive upper bound, up to 366 days later.")

    @model_validator(mode="after")
    def check_length(self) -> Self:
        duration = publication_time(self.published_before) - publication_time(self.published_from)
        if duration > timedelta(days=366):
            raise Invalid("Choose an interval of at most 366 days.")
        return self


class CountRequest(Request):
    filters: CountFilters
    group_by: GroupBy = "none"


class _Group(Model):
    key: str
    count: int = Field(gt=0)


class AdvisoryCounts(Model):
    precision: Literal["exact"]
    population: Literal["distinct_public_advisories"]
    date_basis: Literal["selected_publication"]
    interval: Literal["[from,before)"]
    exclusions: list[str]
    undated_total: None
    filters: dict[str, str | bool | list[str]]
    group_by: GroupBy
    total: int = Field(ge=0)
    # A 366-day interval may include two partial months and 12 complete months.
    groups: list[_Group] = Field(max_length=14)
    missing: int = Field(ge=0)

    def check_scope(self, request: CountRequest) -> None:
        if self.group_by != request.group_by or self.exclusions != ["search_excluded", "undated"]:
            raise ValueError("Unexpected count scope.")
        expected = request.filters.applied()
        for key in ("published_from", "published_before"):
            echo = _TIMESTAMP.validate_python(self.filters[key], strict=True)
            check_publication_time(echo, expected[key])
            expected[key] = echo
        if cwe := request.filters.cwe:
            expected["cwe"] = f"CWE-{int(cwe[4:])}"
        if selected := request.filters.severity:
            values = self.filters["severity"]
            if (
                not isinstance(values, list)
                or set(values) != set(selected)
                or any(a >= b for a, b in pairwise(values))
            ):
                raise ValueError("Wrong severity filters.")
            expected["severity"] = values
        if self.filters != expected:
            raise ValueError("Mismatched count filters.")

    def check_groups(self, filters: CountFilters) -> None:
        if self.group_by == "none":
            if self.groups or self.missing:
                raise ValueError("Unexpected groups.")
            return
        if sum(group.count for group in self.groups) + self.missing != self.total:
            raise ValueError("Inconsistent count total.")
        keys = [group.key for group in self.groups]
        if any(a >= b for a, b in pairwise(keys)):
            raise ValueError("Duplicate or unordered counts.")
        if self.group_by == "severity":
            allowed = filters.severity or (*get_args(Severity), "OTHER")
            if (filters.severity and self.missing) or any(key not in allowed for key in keys):
                raise ValueError("Unexpected severity group.")
        else:
            start = publication_time(filters.published_from)
            last = publication_time(filters.published_before) - timedelta(microseconds=1)
            if self.missing or any(
                not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", key)
                or not start.isoformat()[:7] <= key <= last.isoformat()[:7]
                for key in keys
            ):
                raise ValueError("Unexpected publication month.")


class _Response(AdvisoryCounts):
    # The revision belongs to read.revision in the common result envelope.
    revision: Revision = Field(exclude=True)


async def count_advisories(api: EipApiClient, request: CountRequest) -> Iterable[Answer]:
    params = {**request.filters.applied(), "group_by": request.group_by}
    data = _Response.model_validate(await api.get(ADVISORY_COUNTS_PATH, params))
    data.check_scope(request)
    data.check_groups(request.filters)
    lines = [
        f"The exact count is {span(data.total)} distinct public advisories.",
        f"Selected publication from {span(data.filters['published_from'])} inclusive "
        f"to {span(data.filters['published_before'])} exclusive in UTC.",
        "Selected publication can be a catalog date. Only dated records visible in public "
        "search qualify. The undated total is unavailable.",
    ]
    for key, value in data.filters.items():
        if key in {"published_from", "published_before"}:
            continue
        # Never make distinct exact names appear identical by sanitizing whitespace.
        if isinstance(value, str) and one_line(value, max_len=len(value)) != value:
            lines.append(f"Filter {span(key)} in structured content.")
        else:
            lines.append(f"Filter {span(key)} {span(value)}.")
    if data.group_by != "none":
        lines.append(f"Grouped by {span(data.group_by)}. Missing {span(data.missing)}.")
        lines.extend(f"- {span(group.key)} {span(group.count)}" for group in data.groups)
    lines.append(f"Revision {span(data.revision)}.")
    return [Answer(data=data, lines=lines, revision=data.revision)]
