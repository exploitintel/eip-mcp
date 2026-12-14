"""Single-read advisory briefs and cited evidence in API order."""

import json
from collections.abc import Iterable
from datetime import date
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import AfterValidator, ConfigDict, Field, JsonValue, field_validator, model_validator

from ..api_client import EipApiClient
from ..text import inline, one_line
from ..tools import _normalize_vulnerability_identifier
from .result import (
    Answer,
    Cursor,
    Fact,
    Identifier,
    Invalid,
    Model,
    Omission,
    Page,
    Request,
    RevisionPage,
    Source,
    Timestamp,
    span,
)

Group = Literal["summary", "assessments", "signals", "lifecycle", "inventory"]
Family = Literal["research", "references", "affected", "score_claims"]
Text = Annotated[str, Field(pattern=r"\S")]
Count = Annotated[int, Field(ge=0)]


class _DetailRequest(Request):
    identifier: Identifier

    @field_validator("identifier")
    @classmethod
    def known_family(cls, value: str) -> str:
        # Preserve the submitted spelling, while sharing v3's CVE and GHSA grammars.
        _normalize_vulnerability_identifier(value)
        return value


class AdvisoryRequest(_DetailRequest):
    include: list[Group] = Field(
        default=["summary", "assessments", "signals", "lifecycle", "inventory"],
        min_length=1,
        max_length=5,
        json_schema_extra={"uniqueItems": True},
    )

    @field_validator("include")
    @classmethod
    def distinct(cls, groups: list[Group]) -> list[Group]:
        if len(groups) != len(set(groups)):
            raise ValueError("Choose each group only once.")
        return groups


class EvidenceRequest(_DetailRequest):
    model_config = ConfigDict(
        json_schema_extra={
            "if": {
                "anyOf": [
                    {"required": ["cursor"]},
                    {"properties": {"family": {"const": "score_claims"}}},
                ]
            },
            "then": {"required": ["mode"], "properties": {"mode": {"const": "page"}}},
        }
    )

    family: Family
    mode: Literal["prefix", "page"] = "prefix"
    limit: int = Field(default=5, ge=1, le=25)
    cursor: Cursor | None = Field(default=None, description="Only for mode='page'.")

    @model_validator(mode="after")
    def cursor_scope(self) -> Self:
        if self.family == "score_claims" and self.mode != "page":
            raise Invalid("CVSS claims require mode='page'.")
        if self.cursor is not None and self.mode != "page":
            raise Invalid("A cursor requires mode='page'.")
        return self


class _Collection(Model):
    items: list[dict[str, Any]]
    total: Count
    truncated: bool

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.total < len(self.items) or self.truncated != (self.total > len(self.items)):
            raise ValueError("Inconsistent collection size.")
        return self


class _EvidencePage(RevisionPage):
    family: Family
    items: list[dict[str, Any]] = Field(max_length=25)

    def check(self, request: EvidenceRequest) -> None:
        if self.family != request.family:
            raise ValueError("Wrong evidence scope.")
        self.check_position(request.limit, request.cursor, len(self.items))


class _Identity(Model):
    requested: Identifier
    identifier: Identifier
    identifiers: list[Text]
    rejected: bool
    withdrawn: bool
    search_excluded: bool
    canonical: str
    resolution: Literal["current_detail"] = "current_detail"


def _field(row: Any, key: str) -> Any:
    if not isinstance(row, dict) or key not in row:
        raise ValueError("Incomplete detail response.")
    return row[key]


async def _read(
    api: EipApiClient, request: _DetailRequest
) -> tuple[dict[str, Any], _Identity, list[str]]:
    identifier = request.identifier
    path = f"/api/v1/vulnerabilities/{identifier.upper()}"
    if isinstance(request, EvidenceRequest) and request.mode == "page":
        params = request.model_dump(exclude={"identifier", "mode"}, exclude_none=True)
        raw = await api.get(f"{path}/evidence", params)
    else:
        raw = await api.get(path)
    preferred = _field(raw, "identifier")
    identity = _Identity(
        requested=identifier,
        identifier=preferred,
        identifiers=_field(raw, "identifiers"),
        rejected=_field(raw, "rejected"),
        withdrawn=_field(raw, "withdrawn"),
        search_excluded=_field(raw, "search_excluded"),
        canonical=f"/vuln/{preferred}",
    )
    aliases = {value.upper() for value in identity.identifiers}
    if not {identifier.upper(), preferred.upper()} <= aliases:
        raise ValueError("Inconsistent advisory identity.")
    lines = [
        f"Requested {span(identifier)}. Preferred {span(preferred)} {span(identity.canonical)}.",
        "Current detail does not establish alias uniqueness.",
        f"Rejected {span(identity.rejected)}, withdrawn {span(identity.withdrawn)}, "
        f"search excluded {span(identity.search_excluded)}.",
    ]
    return raw, identity, lines


def _cite(
    sources: list[Source],
    provenance: Any,
    *,
    url: str | None = None,
    tracked: bool = False,
    claim: bool = False,
) -> list[str]:
    if not isinstance(provenance, dict) or {"key", "url"} & provenance.keys():
        raise ValueError("Invalid provenance.")
    entry = Source.model_validate(
        {"key": f"s{len(sources) + 1}", "url": url, **provenance}, extra="ignore"
    )
    required = [entry.source, entry.native_id]
    if not tracked:
        required.append(entry.pointer)
    if claim:
        required.append(entry.provider)
    if not all(value and value.strip() for value in required):
        raise ValueError("Incomplete citation.")
    sources.append(entry)
    return [entry.key]


class _Summary(Model):
    title: Fact
    description: Fact
    published: Fact
    tracked_since: Fact
    generated_title: bool | None


class _CVSS(Model):
    version: Text
    score: float = Field(ge=0, le=10)
    severity: Text | None
    vector: Text | None
    refs: list[str]


class _EPSS(Model):
    score: float = Field(ge=0, le=1)
    percentile: float | None = Field(ge=0, le=1)
    refs: list[str]


class _Assessments(Model):
    cvss: _CVSS | None
    epss: _EPSS | None


class _Listing(Model):
    listed: bool
    added_at: Timestamp | None
    refs: list[str]


class _Observed(Model):
    observed: bool
    refs: list[str]


class _SSVC(Model):
    exploitation: Literal["none", "poc", "active"] | None
    automatable: Literal["no", "yes"] | None
    technical_impact: Literal["partial", "total"] | None
    role: str | None
    version: str | None
    evaluated_at: Timestamp | None
    refs: list[str]


class Catalogs(Model):
    cisa_kev: _Listing
    vulncheck_kev: _Listing


class Observations(Model):
    reported_exploitation: _Observed
    known_ransomware: _Observed
    ssvc: _SSVC | None


class _Signals(Observations, Catalogs):
    """Detail presents the catalog listings and source observations together."""


class _Inventory(Model):
    catalogued_exploit_count: Count
    repository_candidate_count: Count
    curated_repository_poc_count: Count
    nuclei_template_count: Count


class _Media(Model):
    type: str
    value: str
    base64: bool


class _Reason(Model):
    lang: str
    value: str
    supportingMedia: list[_Media] = Field(default_factory=list, exclude=True)


class LifecycleStatus(Model):
    vulnerability_id: Text
    state: Text | None
    rejected: bool
    withdrawn: bool
    published_at: Timestamp | None
    modified_at: Timestamp | None
    refs: list[str]

    def line(self) -> str:
        return (
            f"{span(self.vulnerability_id)} {span(self.state) or 'state absent'} rejected "
            f"{span(self.rejected)}, withdrawn {span(self.withdrawn)}, "
            f"published {span(self.published_at) or 'absent'}, "
            f"modified {span(self.modified_at) or 'absent'} "
            f"[{self.refs[0]}]"
        )


class _Lifecycle(LifecycleStatus):
    reasons: list[_Reason]


class AdvisoryData(_Identity):
    available: dict[str, Count]
    summary: _Summary | None = None
    assessments: _Assessments | None = None
    signals: _Signals | None = None
    lifecycle: list[_Lifecycle] | None = None
    inventory: _Inventory | None = None


class _TextValue(Model):
    value: Text
    provenance: dict[str, Any]


class _DateValue(_TextValue):
    value: Timestamp


def _summary(raw: dict[str, Any], sources: list[Source], lines: list[str]) -> _Summary:
    facts: dict[str, Fact] = {}
    generated = False
    for key, shape in (
        ("title", _TextValue),
        ("description", _TextValue),
        ("published", _DateValue),
        ("tracked_since", _DateValue),
    ):
        item = _field(raw, key)
        if item is None:
            facts[key] = Fact(value=None, state="absent", refs=[])
            lines.append(f"{key} absent.")
            continue
        selected = shape.model_validate(item, extra="ignore")
        refs = _cite(sources, selected.provenance, tracked=key == "tracked_since")
        facts[key] = Fact(value=selected.value, state="reported", refs=refs)
        if key == "title" and sources[-1].source == "eip-title-analysis":
            generated = True
        label = "Stored generated title" if key == "title" and generated else key
        lines.append(f"{label} {inline(selected.value, max_len=600)} [{refs[0]}]")
    lines.append("Selected publication may be a catalog date. Tracking is a separate date.")
    if facts["title"].state == "absent":
        return _Summary.model_validate({**facts, "generated_title": None})
    return _Summary.model_validate({**facts, "generated_title": generated})


def _with_refs(value: Any, refs: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or "refs" in value:
        raise ValueError("Invalid cited record.")
    return {**value, "refs": refs}


def _attributed(
    raw: dict[str, Any],
    group: type[Model],
    sources: list[Source],
    lines: list[str],
    *,
    exact: bool = False,
) -> Model:
    """Keep each selected measurement and all of its qualifiers in one cited row."""
    if exact and (not isinstance(raw, dict) or raw.keys() != group.model_fields.keys()):
        raise ValueError("Unexpected measurement group.")
    values: dict[str, Any] = {}
    for name in group.model_fields:
        item = _field(raw, name)
        if item is None:
            values[name] = None
            continue
        provenance = _field(item, "provenance")
        flag = {
            "cisa_kev": "listed",
            "vulncheck_kev": "listed",
            "reported_exploitation": "observed",
            "known_ransomware": "observed",
        }.get(name)
        negative = flag is not None and _field(item, flag) is False
        if negative and (provenance is not None or item.get("added_at") is not None):
            raise ValueError("Contradictory signal.")
        refs = [] if negative else _cite(sources, provenance)
        values[name] = _with_refs({k: v for k, v in item.items() if k != "provenance"}, refs)
    result = group.model_validate(values, extra="forbid" if exact else "ignore")
    for key, row in result.model_dump().items():
        if row is None:
            lines.append(f"{key} absent.")
            continue
        marker = "".join(f" [{ref}]" for ref in row.pop("refs"))
        rendered = ", ".join(f"{k} {span(v)}" for k, v in row.items() if v is not None)
        lines.append(f"{key} {rendered}{marker}")
    return result


def _claim(item: dict[str, Any], sources: list[Source], url: str | None = None) -> list[str]:
    return _cite(sources, {k: v for k, v in item.items() if k != "data"}, url=url, claim=True)


_COLLECTIONS = (
    "artifacts",
    "pocs",
    "related_artifacts",
    "nuclei_templates",
    "docker_labs",
    "artifact_links",
    "references",
    "writeups",
    "research_resources",
    "affected",
    "weaknesses",
    "lifecycle",
)


def _upstream(field: str, collection: _Collection, represented: int) -> Omission:
    return Omission(
        field=field,
        reason="api_prefix",
        available=collection.total,
        represented=represented,
        recovery=(
            "Start a new read with mode='page'."
            if field in ("research", "references", "affected")
            else "No API continuation is available."
        ),
    )


async def get_advisory(api: EipApiClient, request: AdvisoryRequest) -> Iterable[Answer]:
    raw, identity, lines = await _read(api, request)
    collections = {
        name: _Collection.model_validate(_field(raw, name), extra="ignore") for name in _COLLECTIONS
    }
    available = {name: col.total for name, col in collections.items()}
    sources: list[Source] = []
    omissions: list[Omission] = []
    groups: dict[str, Any] = {}
    if "summary" in request.include:
        groups["summary"] = _summary(raw, sources, lines)
    if "assessments" in request.include:
        groups["assessments"] = _attributed(raw, _Assessments, sources, lines)
    if "signals" in request.include:
        groups["signals"] = _attributed(_field(raw, "exploitation"), _Signals, sources, lines)
        lines.append("False means no such listing or observation in this response.")
    if "lifecycle" in request.include:
        lifecycle = collections["lifecycle"]
        rows = []
        media = 0
        aliases = {alias.upper() for alias in identity.identifiers}
        for item in lifecycle.items:
            refs = _claim(item, sources)
            row = _Lifecycle.model_validate(_with_refs(_field(item, "data"), refs), extra="ignore")
            if row.vulnerability_id.upper() not in aliases:
                raise ValueError("Unrelated lifecycle record.")
            rows.append(row)
            media += sum(len(reason.supportingMedia) for reason in row.reasons)
            lines.append(row.line())
            lines.extend(f"Reason {inline(r.value)} [{refs[0]}]" for r in row.reasons)
        groups["lifecycle"] = rows
        if media:
            omissions.append(
                Omission(
                    field="lifecycle.reasons.supportingMedia",
                    reason="metadata_only",
                    available=media,
                    represented=0,
                    recovery="Consult the cited provider record.",
                )
            )
        if lifecycle.truncated:
            omissions.append(_upstream("lifecycle", lifecycle, len(rows)))
    if "inventory" in request.include:
        counts = {k: _field(_field(raw, "exploitation"), k) for k in _Inventory.model_fields}
        inventory = _Inventory.model_validate(counts)
        groups["inventory"] = inventory
        lines.append(", ".join(f"{k} {span(v)}" for k, v in inventory.model_dump().items()))
        lines.append("Association assertions and artifacts are separate counts.")
    shown = tuple(available) if "inventory" in groups else ("references", "research_resources")
    lines.append("Available " + ", ".join(f"{k} {span(available[k])}" for k in shown))
    data = AdvisoryData(**identity.model_dump(), available=available, **groups)
    navigation = (
        "Use list_evidence with this identifier, mode='page' and family='affected', "
        "'references', 'research' (research_resources) or 'score_claims' (separate CVSS total). "
        "Other counts, including weaknesses, have no evidence page."
    )
    # Navigation is optional. Never displace a fact or its source to make room.
    return (
        Answer(data=data, lines=display, sources=sources, omissions=omissions)
        for display in ([*lines, navigation], lines)
    )


def _url(value: str) -> str:
    parsed = urlsplit(value)
    # urlsplit defers port validation and silently strips some controls.
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.port == 0
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError("Invalid research source URL.")
    return value


def _day(value: str) -> str:
    if date.fromisoformat(value).isoformat() != value:
        raise ValueError("Expected a publication date.")
    return value


URL = Annotated[str, AfterValidator(_url)]
Day = Annotated[str, AfterValidator(_day)]


class _Reference(Model):
    url: Text
    name: str | None
    tags: list[str]


def _statement_value(value: str | None) -> str:
    if value is None:
        return "absent"
    if not value or one_line(value, max_len=len(value)) != value:
        return "see structured content"
    return span(value)


class _Affected(Model):
    vendor: str | None
    product: str | None
    ecosystem: str | None
    package_name: str | None
    versions: dict[str, JsonValue]

    def lines(self, key: str) -> tuple[str, str]:
        # These fields belong to one API statement. Never combine adjacent
        # products, packages, statuses or version schemes.
        identity = ", ".join(
            f"{field} {_statement_value(getattr(self, field))}"
            for field in ("vendor", "product", "ecosystem", "package_name")
        )
        line = f"Affected statement [{key}] - {identity}."
        if not self.versions:
            line += " Empty version object."
            return line, line
        if "ranges" not in self.versions and "versions" not in self.versions:
            line += " No ranges or versions keys."
        # Compact ASCII JSON contains spaces only inside strings. Escape runs
        # before inline() can collapse distinct custom version spellings.
        raw = json.dumps(self.versions, ensure_ascii=True, separators=(",", ":"))
        raw = raw.replace("  ", r"\u0020\u0020")
        return f"{line} Source fields {span(raw)}", f"{line} Source fields in structured content."


class _ResearchSource(Model):
    role: Literal["reference", "research_writeup"]
    url: URL
    title: Text
    provider: Text
    source_type: Literal[
        "advisory",
        "research",
        "blog",
        "github",
        "tweet_thread",
        "paper",
        "gist",
        "exploit",
        "other",
    ]
    author_or_org: Text | None
    published_at: Day | None


class _Claim(Model):
    category: Literal[
        "root_cause",
        "technical_detail",
        "exploit_chain",
        "exploitation_observation",
        "poc_research",
        "detection",
        "mitigation",
        "research_context",
        "other",
    ]
    statement: Text
    support: Literal["source_stated", "reviewer_inferred", "unresolved"]
    source_urls: list[URL] = Field(min_length=1)
    refs: list[str]


class ReviewedPublication(Model):
    resource_id: Text
    url: URL
    title: Text
    resource_type: Text
    provider: Text
    author_or_org: Text | None
    published_at: Day | None

    def cited_title(self, key: str) -> str:
        date = (
            f"published {span(self.published_at)}"
            if self.published_at is not None
            else "publication date unavailable"
        )
        return f"{span(self.title)} {date} [{key}]"


class _Research(ReviewedPublication):
    subject: Text
    summary: Text
    claims: list[_Claim]
    sources: list[_ResearchSource] = Field(min_length=1)

    @model_validator(mode="after")
    def supported(self) -> Self:
        primary = [s for s in self.sources if s.role == "research_writeup"]
        if len(primary) != 1 or (
            primary[0].url != self.url
            or primary[0].title != self.title
            or primary[0].provider != self.provider
            or primary[0].source_type != self.resource_type
            or primary[0].author_or_org != self.author_or_org
            or primary[0].published_at != self.published_at
        ):
            raise ValueError("Inconsistent research writeup.")
        urls = {s.url for s in self.sources}
        if len(urls) != len(self.sources) or any(
            not urls.issuperset(c.source_urls) for c in self.claims
        ):
            raise ValueError("Ambiguous or missing research source.")
        return self


class _Selection(Model):
    policy_revision: Literal["eip-api-view-v46"]
    rule: Text


class _Score(Model):
    version: Text | None
    score: float | None = Field(ge=0, le=10)
    severity: Text | None
    vector: Text | None
    authority_role: Text | None
    selected: bool
    claim_ordinal: Count

    def line(self, key: str) -> str:
        label = "Selected claim" if self.selected else "Other claim"
        score = "absent" if self.score is None else span(self.score)
        return (
            f"{label} [{key}] - CVSS version {_statement_value(self.version)}, score {score}, "
            f"severity {_statement_value(self.severity)}, "
            f"role {_statement_value(self.authority_role)}, "
            f"vector {_statement_value(self.vector)}."
        )


class _ScoreClaim(Model):
    source: Text
    native_id: Text
    pointer: Text
    provider: Text | None
    record_key: None
    fingerprint: None
    data: _Score


class _Item(Model):
    content: _Research | _Reference | _Affected | _Score
    refs: list[str]


class EvidenceData(_Identity):
    family: Family
    items: list[_Item]
    page: Page
    selection: _Selection | None = Field(default=None, exclude_if=lambda value: value is None)


def _scores(
    page: _EvidencePage, selection: _Selection, sources: list[Source], lines: list[str]
) -> list[_Item]:
    lines.append(
        f"CVSS selection policy {span(selection.policy_revision)}. "
        f"Rule {_statement_value(selection.rule)}."
    )
    lines.append("Compare numeric scores only within the same reported CVSS version.")
    items: list[_Item] = []
    seen: set[tuple[str, str, int]] = set()
    previous = None
    for position, item in enumerate(page.items, start=page.start):
        claim = _ScoreClaim.model_validate(item)
        score = claim.data
        if score.score is None and score.vector is None:
            raise ValueError("Missing CVSS evidence.")
        # Only position one is selected. The rest follow the API's source key order.
        key = (claim.source, claim.native_id, score.claim_ordinal)
        if (
            score.selected != (position == 1)
            or key in seen
            or (previous is not None and key <= previous)
        ):
            raise ValueError("Inconsistent CVSS claims.")
        seen.add(key)
        if not score.selected:
            previous = key
        refs = _cite(sources, claim.model_dump(exclude={"data"}))
        lines.append(score.line(refs[0]))
        items.append(_Item(content=score, refs=refs))
    return items


def _research(item: dict[str, Any], sources: list[Source], lines: list[str]) -> _Item:
    refs = _cite(sources, _field(item, "provenance"), url=_field(item, "url"), claim=True)
    body = {k: v for k, v in item.items() if k != "provenance"}
    claims = _field(body, "claims")
    if not isinstance(claims, list):
        raise ValueError("Invalid research claims.")
    body["claims"] = [_with_refs(c, refs) for c in claims]
    resource = _Research.model_validate(body, extra="ignore")
    source = sources[-1]
    if (
        resource.resource_id != source.native_id
        or resource.provider != source.provider
        or not (source.record_key or "").strip()
    ):
        raise ValueError("Incomplete review identity.")
    lines.append(f"Reviewed resource {resource.cited_title(refs[0])}")
    for claim in resource.claims:
        urls = ", ".join(span(url) for url in claim.source_urls)
        lines.append(
            f"- {span(claim.support)} ({span(claim.category)}) "
            f"{span(claim.statement)} {urls} [{refs[0]}]"
        )
    return _Item(content=resource, refs=refs)


async def list_evidence(api: EipApiClient, request: EvidenceRequest) -> Iterable[Answer]:
    raw, identity, lines = await _read(api, request)
    collection: _Collection | _EvidencePage
    if request.mode == "page":
        collection = _EvidencePage.model_validate(raw, extra="ignore")
        collection.check(request)
    else:
        field = "research_resources" if request.family == "research" else request.family
        collection = _Collection.model_validate(_field(raw, field), extra="ignore")
    items: list[_Item] = []
    sources: list[Source] = []
    compact = lines.copy()
    boundaries = [(len(lines), 0)]
    selection = None
    if isinstance(collection, _EvidencePage) and request.family == "score_claims":
        selection = _Selection.model_validate(_field(raw, "selection"))
        items = _scores(collection, selection, sources, lines)
    else:
        for item in collection.items[: request.limit]:
            if request.family == "research":
                items.append(_research(item, sources, lines))
            elif request.family == "affected":
                statement = _Affected.model_validate(_field(item, "data"))
                refs = _claim(item, sources)
                full, brief = statement.lines(refs[0])
                lines.append(full)
                compact.append(brief)
                items.append(_Item(content=statement, refs=refs))
            else:
                reference = _Reference.model_validate(_field(item, "data"), extra="ignore")
                refs = _claim(item, sources, url=reference.url)
                lines.append(f"Reference {span(reference.name or reference.url)} [{refs[0]}]")
                items.append(_Item(content=reference, refs=refs))

            boundaries.append((len(lines), len(sources)))

    def render(end: int, footer: list[str]) -> Iterable[list[str]]:
        yield [*lines[:end], *footer]
        # Keep the complete version JSON in structured content before
        # shrinking a prefix or rejecting an oversized page.
        if request.family == "affected" and compact[:end] != lines[:end]:
            yield [*compact[:end], *footer]

    if isinstance(collection, _EvidencePage):
        n = len(items)
        page = Page(
            mode="cursor",
            start=collection.start,
            received=n,
            represented=n,
            total=collection.total,
            has_more=collection.next_cursor is not None,
            next_cursor=collection.next_cursor,
        )
        data = EvidenceData(
            **identity.model_dump(),
            family=request.family,
            items=items,
            page=page,
            selection=selection,
        )
        footer = [
            f"{request.family} page - start {span(collection.start)}, {n} shown, "
            f"{span(collection.total)} total. Revision {span(collection.revision)}."
        ]
        if collection.next_cursor:
            footer.append(
                "Repeat mode='page', identifier, family and limit unchanged "
                f"with cursor {span(collection.next_cursor)}"
            )
        revision = collection.revision
        return (
            Answer(data=data, lines=display, sources=sources, empty=not n, revision=revision)
            for display in render(len(lines), footer)
        )

    def prefixes() -> Iterable[Answer]:
        # A prefix has no cursor. Shrink only along complete, validated resource boundaries.
        received = len(collection.items)
        for n in range(len(items), 0, -1) if items else (0,):
            line_end, source_end = boundaries[n]
            page = Page(
                mode="prefix",
                received=received,
                represented=n,
                total=collection.total,
                has_more=n < collection.total,
                next_cursor=None,
            )
            data = EvidenceData(
                **identity.model_dump(), family=request.family, items=items[:n], page=page
            )
            status = (
                f"{request.family} prefix - {n} shown, {received} received, "
                f"{collection.total} total. No cursor."
            )
            omissions = [_upstream(request.family, collection, n)] if collection.truncated else []
            if n < len(items):
                omissions.append(
                    Omission(
                        field=request.family,
                        reason="mcp_budget",
                        available=len(items),
                        represented=n,
                        recovery="Restart with mode='page', limit=1.",
                    )
                )
            if len(items) < received:
                if n < len(items):
                    recovery = "A higher output budget may allow more rows."
                elif n == 25:
                    recovery = "The maximum prefix is 25. Start a new read with mode='page'."
                elif collection.truncated:
                    # The API omission already explains how to switch to paging.
                    recovery = f"Retry with limit {min(received, 25)} if the output budget permits."
                else:
                    recovery = f"Retry with mode='page', limit={n}."
                omissions.append(
                    Omission(
                        field=request.family,
                        reason="mcp_limit",
                        available=received,
                        represented=n,
                        recovery=recovery,
                    )
                )
            for display in render(line_end, [status]):
                yield Answer(
                    data=data,
                    lines=display,
                    sources=sources[:source_end],
                    omissions=omissions,
                    empty=collection.total == 0,
                )

    return prefixes()
