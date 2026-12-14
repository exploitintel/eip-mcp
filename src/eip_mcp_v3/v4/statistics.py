"""One completed UTC publication window from the public trends projection."""

from collections.abc import Iterable
from datetime import UTC, date, datetime
from typing import Annotated, Literal, Self

from pydantic import ConfigDict, Field, field_validator, model_validator

from ..api_client import EipApiClient
from .result import Answer, Invalid, Model, Omission, Request, Timestamp, span

Month = Annotated[
    str,
    Field(pattern=r"^[0-9]{4}-(0[1-9]|1[0-2])-01$", json_schema_extra={"format": "date"}),
]


def _month_number(period: str) -> int:
    month = date.fromisoformat(period)
    return month.year * 12 + month.month - 1


def _month_start(number: int) -> str:
    year, month = divmod(number, 12)
    return date(year, month + 1, 1).isoformat()


class StatisticsRequest(Request):
    model_config = ConfigDict(
        json_schema_extra={
            "dependentRequired": {
                "from_period": ["before_period"],
                "before_period": ["from_period"],
            }
        }
    )

    measure: Literal["cve_publications"] = "cve_publications"
    from_period: Month | None = Field(
        default=None,
        description="Inclusive UTC month start (YYYY-MM-01). Supply both bounds or neither.",
    )
    before_period: Month | None = Field(
        default=None,
        description="Exclusive UTC month start. Maximum 60 completed months, default 12.",
    )

    @field_validator("from_period", "before_period")
    @classmethod
    def calendar_month(cls, value: str) -> str:
        # The month-start pattern alone permits year zero.
        date.fromisoformat(value)
        return value

    @model_validator(mode="after")
    def check_window(self) -> Self:
        if self.from_period is None and self.before_period is None:
            return self
        if self.from_period is None or self.before_period is None:
            raise Invalid("Supply both from_period and before_period or omit both.")
        if not 1 <= _month_number(self.before_period) - _month_number(self.from_period) <= 60:
            raise Invalid("Choose an increasing range of 1 to 60 completed UTC months.")
        return self


class _Bucket(Model):
    period: Month
    count: int = Field(ge=0)


class _Series(Model):
    key: Literal["published"]
    label: str = Field(min_length=1, max_length=120)
    points: list[_Bucket]


class _Trends(Model):
    as_of: Timestamp
    cve_published: _Series


class _Point(_Bucket):
    series: str
    label: str
    denominator: None = None
    lower_bound: None = None
    upper_bound: None = None


class Statistics(Model):
    measure: Literal["cve_publications"]
    population: str = "Current search-visible entities with a CVE and a publication date"
    unit: str = "distinct entities"
    grain: Literal["month"] = "month"
    from_period: Month
    before_period: Month
    points: list[_Point]
    gaps: list[Month]
    exclusions: list[str] = ["Undated records", "Incomplete months"]


async def get_statistics(api: EipApiClient, request: StatisticsRequest) -> Iterable[Answer]:
    payload = await api.get("/api/v1/statistics/trends")
    trends = _Trends.model_validate(payload, extra="ignore")
    series = trends.cve_published
    # The projection date defines completeness even if the server clock is newer.
    as_of = datetime.fromisoformat(trends.as_of).astimezone(UTC)
    boundary = as_of.date().replace(day=1).isoformat()
    before_period = request.before_period or boundary
    if before_period > boundary:
        raise Invalid("Use completed UTC months only. Omit both dates for the latest 12.")
    stop = _month_number(before_period)
    from_period = request.from_period or _month_start(stop - 12)
    missing = dict.fromkeys(_month_start(i) for i in range(_month_number(from_period), stop))
    points = []
    for row in series.points:
        if from_period <= row.period < before_period:
            if row.period not in missing:
                raise ValueError("Duplicate monthly count")
            del missing[row.period]
            points.append(
                _Point(series=series.key, label=series.label, period=row.period, count=row.count)
            )

    data = Statistics(
        measure=request.measure,
        from_period=from_period,
        before_period=before_period,
        points=points,
        gaps=list(missing),
    )
    lines = [
        "# CVE publications by month",
        f"{data.population}, counted as {data.unit}.",
        f"Projection as of {span(trends.as_of)}.",
        f"Completed UTC months from {span(data.from_period)} up to but excluding "
        f"{span(data.before_period)}.",
        "",
        *(f"- {span(p.period)} {span(p.count)}" for p in data.points),
    ]
    omissions = []
    if data.gaps:
        lines.append("No count was reported for " + ", ".join(map(span, data.gaps)) + ".")
        omissions.append(
            Omission(
                field="points",
                reason="The API did not supply a count for every requested month",
                available=None,
                represented=len(data.points),
                recovery="Treat missing months as unknown. Do not fill them with zero.",
            )
        )
    return [Answer(data=data, lines=lines, omissions=omissions, data_as_of=trends.as_of)]
