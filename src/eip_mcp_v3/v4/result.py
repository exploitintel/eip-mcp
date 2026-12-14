"""Whole-answer budgeting for the v4 research profile."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from mcp.types import CallToolResult, TextContent
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    GetJsonSchemaHandler,
    model_validator,
)
from pydantic_core import CoreSchema

from ..format_common import CURSOR_MAX_CHARS
from ..text import UNTRUSTED_NOTE, inline


def _timestamp(value: str) -> str:
    # Keep the published spelling, even when validation needs a UTC conversion.
    try:
        datetime.fromisoformat(value).astimezone(UTC)
    except (ValueError, OverflowError) as error:
        raise ValueError("Invalid timestamp") from error
    return value


Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:+-]{1,255}$")]
Cursor = Annotated[str, Field(pattern=r"^[!-~]+$", max_length=CURSOR_MAX_CHARS)]
Revision = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Timestamp = Annotated[
    str,
    Field(
        max_length=40,
        pattern=(
            r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?"
            r"(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$"
        ),
        json_schema_extra={"format": "date-time"},
    ),
    AfterValidator(_timestamp),
]


class Invalid(Exception):
    """A caller error with a static, safe explanation."""


class Model(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class Request(Model):
    """Omit optional arguments. Explicit null could otherwise remove a constraint."""

    def applied(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude_none=True)

    @model_validator(mode="before")
    @classmethod
    def _reject_null(cls, value: Any) -> Any:
        # Required nulls should reach field validation so their recovery names
        # the missing value rather than suggesting the caller omit it.
        if isinstance(value, dict) and any(
            name in value and value[name] is None and not field.is_required()
            for name, field in cls.model_fields.items()
        ):
            raise Invalid("Omit optional parameters instead of passing null.")
        return value

    @classmethod
    def __get_pydantic_json_schema__(
        cls, schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> dict[str, Any]:
        result = handler.resolve_ref_schema(handler(schema))
        for prop in result.get("properties", {}).values():
            if {"type": "null"} in prop.get("anyOf", []):
                options = [opt for opt in prop.pop("anyOf") if opt != {"type": "null"}]
                if prop.get("default") is None:
                    prop.pop("default", None)
                prop.update(options[0] if len(options) == 1 else {"anyOf": options})
        return result


class Source(Model):
    key: str = Field(pattern=r"^s[1-9][0-9]*$")
    source: str = Field(min_length=1)
    provider: str | None = None
    native_id: str | None = None
    pointer: str | None = None
    record_key: str | None = None
    fingerprint: str | None = None
    url: str | None = None


class Fact(Model):
    value: str | int | float | bool | None
    state: Literal["reported", "absent", "unknown", "withheld", "not_applicable"]
    refs: list[str]


class Page(Model):
    mode: Literal["cursor", "prefix"]
    start: int | None = Field(default=None, ge=0, exclude_if=lambda value: value is None)
    received: int = Field(ge=0)
    represented: int = Field(ge=0)
    total: int | None = Field(ge=0)
    has_more: bool | None
    next_cursor: str | None


class RevisionPage(Model):
    """Position and continuation checks shared by both directions of evidence lookup."""

    limit: int = Field(ge=1)
    revision: Revision
    start: int = Field(ge=0)
    total: int = Field(ge=0)
    next_cursor: Cursor | None

    def check_position(self, limit: int, cursor: str | None, received: int) -> None:
        if self.limit != limit:
            raise ValueError("Unexpected page size.")
        if cursor is None:
            if self.start != (1 if self.total else 0):
                raise ValueError("Invalid first position.")
        elif not 1 < self.start <= self.total or (self.start - 1) % limit:
            raise ValueError("Invalid continuation position.")
        remaining = self.total - max(0, self.start - 1)
        if (
            received != min(limit, remaining)
            or bool(self.next_cursor) != (remaining > limit)
            or (self.next_cursor and self.next_cursor == cursor)
        ):
            raise ValueError("Inconsistent evidence page.")


class Omission(Model):
    field: str
    reason: str
    available: int | None = Field(ge=0)
    represented: int = Field(ge=0)
    recovery: str


@dataclass
class Answer:
    """One complete selection. A handler may offer a smaller alternative."""

    data: Model
    lines: list[str]
    sources: list[Source] = field(default_factory=list)
    omissions: list[Omission] = field(default_factory=list)
    empty: bool = False
    data_as_of: str | None = None
    revision: Revision | None = None


class Read(Model):
    observed_at: str
    data_as_of: str | None = None
    consistency: Literal["single_read", "unknown"]
    revision: Revision | None = None


class Issue(Model):
    code: str
    message: str
    retryable: bool
    recovery: str


Failure = Literal["invalid", "unresolved", "unavailable", "too_large", "stale"]


class Result(Model):
    version: Literal["eip-result-v4"]
    tool: str
    trust: Literal["untrusted-api-data"]
    state: Literal["ok", "empty", "partial"] | Failure
    read: Read
    applied: dict[str, Any] | None
    data: dict[str, Any] | None
    sources: list[Source]
    omissions: list[Omission]
    issue: Issue | None


def span(value: Any) -> str:
    """Use the existing containment rules, with room for both full delimiters."""
    return inline(value, max_len=3 * len(str(value)) + 4)


def _wire(result: Result, text: str) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        structured_content=result.model_dump(mode="json"),
        is_error=result.issue is not None,
    )


def failure(
    tool: str,
    observed: str,
    state: Failure,
    message: str,
    recovery: str,
    *,
    retryable: bool = False,
) -> CallToolResult:
    """Use only controlled text. Never echo rejected arguments or HTTP error bodies."""
    issue = Issue(code=state, message=message, recovery=recovery, retryable=retryable)
    result = Result(
        version="eip-result-v4",
        tool=tool,
        trust="untrusted-api-data",
        state=state,
        read=Read(observed_at=observed, consistency="unknown"),
        applied=None,
        data=None,
        sources=[],
        omissions=[],
        issue=issue,
    )
    return _wire(result, f"{state} - {message} {recovery}")


def _check_refs(node: Any, keys: set[str]) -> None:
    if isinstance(node, dict):
        if not keys.issuperset(node.get("refs", [])):
            raise ValueError("Unresolved citation")
        for child in node.values():
            _check_refs(child, keys)
    elif isinstance(node, list):
        for child in node:
            _check_refs(child, keys)


def _validate_selection(data: dict[str, Any], applied: dict[str, Any], answer: Answer) -> None:
    keys = {source.key for source in answer.sources}
    if len(keys) != len(answer.sources):
        raise ValueError("Duplicate citation")
    if applied.get("family") == "affected":
        # Affected statements have exactly one local citation each. Anything
        # named "refs" in their source-native version JSON is untrusted data.
        if [item["refs"] for item in data["items"]] != [[s.key] for s in answer.sources]:
            raise ValueError("Inconsistent affected statement citations")
    else:
        _check_refs(data, keys)
    for name in ("family", "measure", "sort"):
        if name in applied and data.get(name) != applied[name]:
            raise ValueError("Answer scope mismatch")
    if "identifier" in applied and data.get("requested") != applied["identifier"]:
        raise ValueError("Answer subject mismatch")
    if "page" in data:
        page = data["page"]
        n = len(data["items"])
        if page["represented"] != n or page["received"] < n:
            raise ValueError("Inconsistent page")
        if page["mode"] == "cursor":
            if page["received"] != n or bool(page["next_cursor"]) != page["has_more"]:
                raise ValueError("Incomplete page")
        elif (
            page["mode"] != "prefix"
            or page["next_cursor"] is not None
            or page["total"] is None
            or page["total"] < page["received"]
            or page["has_more"] != (page["total"] > n)
        ):
            raise ValueError("Unexpected continuation")


def _text(answer: Answer) -> str:
    lines = [UNTRUSTED_NOTE, "", *answer.lines]
    if answer.sources:
        lines.extend(["", "## Sources"])
        for source in answer.sources:
            values = source.model_dump(exclude_none=True, exclude={"key"})
            fields = ", ".join(f"{k} {span(v)}" for k, v in values.items())
            lines.append(f"- [{source.key}] = {fields}")
    for omitted in answer.omissions:
        total = "unknown" if omitted.available is None else str(omitted.available)
        lines.append(
            f"- Partial {span(omitted.field)} - {span(omitted.reason)}. "
            f"Represented {omitted.represented} of {total}. {span(omitted.recovery)}"
        )
    return "\n".join(lines)


_CHECK_BUDGET = "Check the configured output budget."


def size_recovery(tool: str, applied: dict[str, Any], data: dict[str, Any] | None = None) -> str:
    """Only suggest reductions that are available for this request."""
    # No projected data exists when the HTTP response itself exceeded the cap.
    fallback = (
        _CHECK_BUDGET
        if data is not None
        else "This read cannot be reduced further. Use another source or report the size limit."
    )
    if tool in {"search_advisories", "list_evidence"}:
        if applied["limit"] == 1 or (data is not None and data["page"]["received"] <= 1):
            return fallback
        if applied.get("mode") == "prefix":
            if data is None:
                return "Request a smaller prefix with limit 1."
            return "Try limit 1. If that also fails, check the output budget."
        return "Restart without a cursor and with a smaller limit."
    if (
        tool == "get_statistics"
        and data is not None
        and len(data["points"]) + len(data["gaps"]) > 1
    ):
        return "Request a shorter interval."
    if tool == "count_advisories" and applied["group_by"] != "none":
        if data is None:
            return "Omit group_by if a total is enough."
        return "Omit group_by if a total is enough, or check the configured output budget."
    if tool == "get_advisory" and len(applied["include"]) > 1:
        # Both groups read the same exploitation field but render independently.
        if data is None and set(applied["include"]) == {"signals", "inventory"}:
            return fallback
        return "Request fewer sections using include."
    if tool == "resolve_advisories" and len(applied["identifiers"]) > 1:
        if data is None:
            return "Submit fewer identifiers."
        return "Submit fewer identifiers or check the output budget."
    if tool == "compare_advisories":
        options = []
        if len(applied["fields"]) > 1:
            options.append("fields")
        if len(applied["identifiers"]) > 2:
            options.append("identifiers")
        if options:
            return f"Request fewer {' or '.join(options)}. Separate calls have separate reads."
    return fallback


def bounded(
    tool: str,
    request: Request,
    answers: Iterable[Answer],
    observed: str,
    limit: int,
    output: type[Model],
) -> CallToolResult:
    """Size the two channels together. Never cut the finished text or a JSON sub-tree."""
    applied = request.applied()
    recovery = _CHECK_BUDGET
    for answer in answers:
        if not isinstance(answer.data, output):
            raise ValueError("Unexpected result type")
        data = answer.data.model_dump(mode="json")
        _validate_selection(data, applied, answer)
        result = Result(
            version="eip-result-v4",
            tool=tool,
            trust="untrusted-api-data",
            state="partial" if answer.omissions else "empty" if answer.empty else "ok",
            read=Read(
                observed_at=observed,
                data_as_of=answer.data_as_of,
                consistency="single_read",
                revision=answer.revision,
            ),
            applied=applied,
            data=data,
            sources=answer.sources,
            omissions=answer.omissions,
            issue=None,
        )
        wire = _wire(result, _text(answer))
        if len(wire.model_dump_json()) <= limit:
            return wire
        recovery = size_recovery(tool, applied, data)
    return failure(
        tool,
        observed,
        "too_large",
        "The complete answer exceeds the output limit.",
        recovery,
    )
