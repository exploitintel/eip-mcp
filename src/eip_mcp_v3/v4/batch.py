"""One snapshot for a submitted list of public advisory identifiers."""

from collections.abc import Iterable
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator

from ..api_client import ADVISORY_SUMMARIES_PATH, EipApiClient
from ..tools import CVE_RE, GHSA_RE
from .advisory import (
    _CVSS,
    _EPSS,
    Catalogs,
    Count,
    LifecycleStatus,
    Observations,
    Text,
    _attributed,
    _claim,
    _field,
    _with_refs,
)
from .result import Answer, Model, Request, Source, span

# Spelling errors are individual outcomes. Never trim, fold or discard inputs.
Submission = Annotated[str, Field(max_length=200)]
Column = Literal[
    "cvss",
    "epss",
    "weaknesses",
    "lifecycle",
    "catalogs",
    "signals",
    "research_count",
    "reference_count",
]


class ResolveRequest(Request):
    identifiers: list[Submission] = Field(min_length=1, max_length=10)


class CompareRequest(ResolveRequest):
    identifiers: list[Submission] = Field(min_length=2, max_length=10)
    fields: list[Column] = Field(
        min_length=1, max_length=6, json_schema_extra={"uniqueItems": True}
    )

    @field_validator("fields")
    @classmethod
    def distinct(cls, fields: list[Column]) -> list[Column]:
        if len(fields) != len(set(fields)):
            raise ValueError("Choose each field only once.")
        return fields


def _valid(value: str) -> bool:
    return value.isascii() and bool(
        CVE_RE.fullmatch(value.upper()) or GHSA_RE.fullmatch(value.upper())
    )


class _Outcome(Model):
    position: Count
    input: Submission
    resolution: Literal["resolved", "excluded", "unresolved", "invalid", "ambiguous"]
    matched_identifier: Submission | None
    preferred_identifier: Submission | None
    duplicate_of: Count | None
    canonical: str | None = Field(default=None, exclude_if=lambda v: v is None)

    def line(self) -> str:
        # Sanitizing an invalid input can turn it into a valid-looking alias.
        label = span(self.input) if self.resolution != "invalid" else "see structured input"
        line = f"- Input {self.position} ({label}) {span(self.resolution)}"
        if self.preferred_identifier:
            line += f", preferred {span(self.preferred_identifier)}"
        if self.canonical:
            line += f" {span(self.canonical)}"
        if self.duplicate_of is not None:
            line += f", duplicate of input {self.duplicate_of}"
        return line


def _check_outcomes(inputs: list[str], outcomes: list[_Outcome]) -> list[str]:
    """Verify the API mapping without assigning any resolution from client observations."""
    first: dict[tuple[str, str], int] = {}
    mappings: dict[str, tuple[str, str | None]] = {}
    preferred: list[str] = []
    for index, (original, outcome) in enumerate(zip(inputs, outcomes, strict=True)):
        if (
            outcome.position != index
            or outcome.input != original
            or "canonical" in outcome.model_fields_set
        ):
            raise ValueError("Wrong input position or spelling.")
        status = outcome.resolution
        malformed = not _valid(original)
        if malformed != (status == "invalid"):
            raise ValueError("Inconsistent identifier grammar.")
        alias = original if malformed else original.upper()
        target = outcome.preferred_identifier
        if mappings.setdefault(alias, (status, target)) != (status, target):
            raise ValueError("Conflicting outcomes for an identifier.")
        if status in {"resolved", "excluded"}:
            if not target or not _valid(target) or outcome.matched_identifier != alias:
                raise ValueError("Invalid advisory mapping.")
            key = ("entity", target.upper())
            if status == "resolved":
                outcome.canonical = f"/vuln/{target}"
                if key not in first:
                    preferred.append(target)
        else:
            if target is not None or outcome.matched_identifier is not None:
                raise ValueError("Unexpected advisory mapping.")
            key = (status, alias)
        previous = first.get(key)
        if outcome.duplicate_of != previous:
            raise ValueError("Wrong duplicate position.")
        if previous is None:
            first[key] = index
        elif (status, target) != (
            outcomes[previous].resolution,
            outcomes[previous].preferred_identifier,
        ):
            raise ValueError("Conflicting advisory visibility.")
    # The API checks the destination even for an alias-only request.
    for resolution, target in mappings.values():
        if target and (direct := mappings.get(target.upper())) is not None:
            if direct != (resolution, target):
                raise ValueError("Conflicting preferred identifier.")
    return preferred


class _Weakness(Model):
    cwe_id: Text | None
    refs: list[str]


class _Cell(Model):
    field: Column
    value: (
        _CVSS
        | _EPSS
        | Catalogs
        | Observations
        | list[_Weakness]
        | list[LifecycleStatus]
        | Count
        | None
    )
    reason: Literal["not_reported", "too_many_claims"] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )


class _Row(Model):
    identifier: Submission
    cells: list[_Cell]


class _Scope(Model):
    consistency: Literal["repeatable_read"]
    fields: list[Column]
    outcomes: list[_Outcome] = Field(min_length=1, max_length=10)


class _ApiRow(Model):
    identifier: Submission
    cells: list[dict[str, Any]] = Field(min_length=1, max_length=6)


class _Response(_Scope):
    rows: list[_ApiRow] = Field(max_length=10)


class BatchData(_Scope):
    rows: list[_Row] = Field(max_length=10)


def _check_lifecycle(data: BatchData) -> None:
    # A claim can use an unsubmitted source alias. Reject contradictions
    # with known mappings, including preferred names found through aliases.
    targets: dict[str, str | None] = {}
    for item in data.outcomes:
        if item.resolution in {"invalid", "ambiguous"}:
            continue
        target = item.preferred_identifier if item.resolution == "resolved" else None
        targets[item.input.upper()] = target
        if item.preferred_identifier:
            targets[item.preferred_identifier.upper()] = target
    for row in data.rows:
        for cell in row.cells:
            if cell.field == "lifecycle" and isinstance(cell.value, list):
                for claim in cell.value:
                    if not isinstance(claim, LifecycleStatus):
                        raise ValueError("Invalid lifecycle row.")
                    name = claim.vulnerability_id.upper()
                    if name in targets and targets[name] != row.identifier:
                        raise ValueError("Conflicting lifecycle advisory.")


class _CvssGroup(Model):
    cvss: _CVSS


class _EpssGroup(Model):
    epss: _EPSS


_COUNTS = {
    "research_count": "reviewed research resources",
    "reference_count": "advisory references",
}


def _cell(field: Column, raw: Any, sources: list[Source], lines: list[str]) -> _Cell:
    if _field(raw, "field") != field:
        raise ValueError("Unexpected comparison field.")
    value = _field(raw, "value")
    claims = field in {"weaknesses", "lifecycle"}
    if value is None:
        reason = _field(raw, "reason")
        if not (claims or field in {"cvss", "epss"}) or (
            reason != "not_reported" and not (claims and reason == "too_many_claims")
        ):
            raise ValueError("Missing value without a valid reason.")
        cell = _Cell.model_validate(raw)
        lines.append(f"{field} {span(cell.reason)}.")
        return cell

    if set(raw) != {"field", "value"}:
        raise ValueError("Unexpected cell attributes.")
    if claims:
        if not isinstance(value, list) or not 1 <= len(value) <= 25:
            raise ValueError("Invalid claim count.")
        items: list[_Weakness | LifecycleStatus] = []
        for item in value:
            data = _field(item, "data")
            cited = _with_refs(data, _claim(item, sources))
            if field == "weaknesses":
                weakness = _Weakness.model_validate(cited)
                items.append(weakness)
                lines.append(
                    f"Weakness {span(weakness.cwe_id) or 'CWE absent'} [{weakness.refs[0]}]"
                )
            else:
                status = LifecycleStatus.model_validate(cited)
                items.append(status)
                lines.append(status.line())
        value = items
    elif field in {"cvss", "epss"}:
        group = _CvssGroup if field == "cvss" else _EpssGroup
        value = getattr(_attributed({field: value}, group, sources, lines, exact=True), field)
    elif field in {"catalogs", "signals"}:
        value = _attributed(
            value, Catalogs if field == "catalogs" else Observations, sources, lines, exact=True
        )
    else:
        if type(value) is not int:
            raise ValueError("Invalid advisory count.")
        lines.append(f"{field} {span(value)} {_COUNTS[field]}.")
    return _Cell(field=field, value=value)


async def _batch(api: EipApiClient, request: ResolveRequest) -> Iterable[Answer]:
    raw = _Response.model_validate(await api.post(ADVISORY_SUMMARIES_PATH, request.applied()))
    fields = request.fields if isinstance(request, CompareRequest) else []
    if raw.fields != fields:
        raise ValueError("Unexpected field selection.")
    # Validate the scope before unpacking any server-supplied measurements.
    preferred = _check_outcomes(request.identifiers, raw.outcomes)
    lines = ["One repeatable-read snapshot. Input positions start at zero."]
    lines.extend(item.line() for item in raw.outcomes)
    sources: list[Source] = []
    if fields and len(preferred) < 2:
        lines.append("No second distinct advisory was resolved.")
    if "catalogs" in fields or "signals" in fields:
        lines.append("False means no such listing or observation in this response.")
    rows: list[_Row] = []
    for identifier, row in zip(preferred if fields else [], raw.rows, strict=True):
        if row.identifier != identifier:
            raise ValueError("Unexpected advisory row.")
        lines.append(f"## {span(identifier)}")
        cells = [
            _cell(name, item, sources, lines) for name, item in zip(fields, row.cells, strict=True)
        ]
        rows.append(_Row(identifier=identifier, cells=cells))
    data = BatchData(
        consistency=raw.consistency, fields=raw.fields, outcomes=raw.outcomes, rows=rows
    )
    if "lifecycle" in fields:
        _check_lifecycle(data)
    return [Answer(data=data, lines=lines, sources=sources)]


async def resolve_advisories(api: EipApiClient, request: ResolveRequest) -> Iterable[Answer]:
    return await _batch(api, request)


async def compare_advisories(api: EipApiClient, request: CompareRequest) -> Iterable[Answer]:
    return await _batch(api, request)
