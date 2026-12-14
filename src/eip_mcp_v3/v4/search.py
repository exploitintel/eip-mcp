"""One public advisory search page. Navigation and complete rows travel together."""

import re
import unicodedata
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import Annotated, Any, Literal, Self
from urllib.parse import unquote, urlsplit

from pydantic import (
    AfterValidator,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from ..api_client import EipApiClient
from .advisory import Count, ReviewedPublication, Text
from .result import (
    Answer,
    Cursor,
    Fact,
    Identifier,
    Invalid,
    Model,
    Page,
    Request,
    Revision,
    RevisionPage,
    Source,
    Timestamp,
    span,
)

Sort = Literal["published", "cvss", "epss"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]


def publication_time(value: Timestamp) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


def check_publication_time(echo: Timestamp, requested: Timestamp) -> None:
    instant = datetime.fromisoformat(echo)
    if instant.utcoffset() != timedelta(0) or instant != publication_time(requested):
        raise ValueError("Mismatched publication bound.")


def _strip(value: object) -> object:
    # Match Python str.strip() at the API boundary, including ASCII separators.
    return value.strip() if isinstance(value, str) else value


Name = Annotated[str, Field(min_length=1, pattern=r"^[^\u0000]+$"), BeforeValidator(_strip)]


def _publication_url(value: str) -> str:
    # Check the input before sending it to EIP, preserving its exact spelling.
    # Only the API normalizes the publication key. Never fetch it or resolve DNS.
    if re.search(r"%(?![a-fA-F0-9]{2})", value) or any(
        c in "\\\ufffd" or unicodedata.category(c) in {"Cc", "Cf", "Cs"}
        for c in unquote(value, errors="strict")
    ):
        raise ValueError("Invalid publication URL.")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or "[" in parsed.netloc
        or parsed.netloc.endswith(":")
        or parsed.port == 0
    ):
        raise ValueError("Invalid publication authority.")
    host = parsed.hostname.encode("idna").decode("ascii").removesuffix(".")
    if len(host) > 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in host.split(".")
    ):
        raise ValueError("Invalid publication host.")
    return value


PublicationURL = Annotated[
    str,
    Field(min_length=1, max_length=4000, pattern=r"^[Hh][Tt][Tt][Pp][Ss]?://\S+$"),
    AfterValidator(_publication_url),
]


class AdvisoryFilters(Request):
    model_config = ConfigDict(json_schema_extra={"dependentRequired": {"package": ["ecosystem"]}})

    vendor: Annotated[Name, Field(max_length=256)] | None = None
    product: Annotated[Name, Field(max_length=2048)] | None = None
    ecosystem: Annotated[Name, Field(max_length=128)] | None = None
    package: (
        Annotated[
            Name,
            Field(
                max_length=2048, description="Exact, case-sensitive package name within ecosystem."
            ),
        ]
        | None
    ) = None
    cwe: Annotated[str, Field(pattern=r"^CWE-[0-9]+$", max_length=32)] | None = None
    severity: (
        Annotated[
            list[Severity],
            Field(min_length=1, max_length=5, json_schema_extra={"uniqueItems": True}),
        ]
        | None
    ) = None
    published_from: (
        Annotated[Timestamp, Field(description="Inclusive publication time with a UTC offset.")]
        | None
    ) = None
    published_before: (
        Annotated[Timestamp, Field(description="Exclusive publication time with a UTC offset.")]
        | None
    ) = None
    cisa_kev: Annotated[bool, Field(json_schema_extra={"const": True})] | None = None

    @field_validator("cisa_kev")
    @classmethod
    def positive_only(cls, value: bool) -> bool:
        if not value:
            raise Invalid("Omit cisa_kev to remove the membership filter.")
        return value

    @model_validator(mode="after")
    def check_scope(self) -> Self:
        if self.package is not None and self.ecosystem is None:
            raise Invalid("A package requires an ecosystem.")
        if self.severity and len(set(self.severity)) != len(self.severity):
            raise Invalid("Each severity may appear only once.")
        if (
            self.published_from
            and self.published_before
            and (publication_time(self.published_from) >= publication_time(self.published_before))
        ):
            raise Invalid("published_before must be later than published_from.")
        return self


class SearchFilters(AdvisoryFilters):
    without_pocs: (
        Annotated[
            bool,
            Field(
                json_schema_extra={"const": True},
                description="Only advisories with zero API-linked PoCs. "
                "Returned rows include poc_count.",
            ),
        ]
        | None
    ) = None

    @field_validator("without_pocs")
    @classmethod
    def zero_linked_pocs_only(cls, value: bool) -> bool:
        if not value:
            raise Invalid("Omit without_pocs to remove the linked PoC filter.")
        return value


class SearchRequest(Request):
    model_config = ConfigDict(
        json_schema_extra={
            "if": {"required": ["publication_url"]},
            "then": {"not": {"anyOf": [{"required": [k]} for k in ("query", "filters", "sort")]}},
        }
    )
    publication_url: PublicationURL | None = Field(
        default=None,
        description="Reviewed HTTP(S) article. Only limit and cursor may accompany it.",
    )
    query: Annotated[Name, Field(max_length=200)] | None = None
    filters: SearchFilters = Field(default_factory=SearchFilters)
    sort: Sort = "published"
    limit: int = Field(default=10, ge=1, le=100)
    cursor: Cursor | None = Field(default=None, description="Repeat all other arguments unchanged.")

    @model_validator(mode="after")
    def exclusive_lookup(self) -> Self:
        if self.publication_url is not None and self.model_fields_set & {
            "query",
            "filters",
            "sort",
        }:
            raise Invalid("Only limit and cursor can accompany publication_url.")
        return self

    def applied(self) -> dict[str, Any]:
        if self.publication_url is not None:
            # Don't apply the general search defaults to the dedicated lookup.
            return self.model_dump(exclude_none=True, exclude={"filters", "sort"})
        return super().applied()

    @field_validator("cursor", mode="before")
    @classmethod
    def unpad_cursor(cls, value: object) -> object:
        # Raw Markdown code spans add padding around their contents.
        return _strip(value)


class _ApiRow(Model):
    model_config = ConfigDict(extra="ignore")

    identifier: Identifier
    published_at: Timestamp | None
    title: str | None
    title_source: str | None
    title_provider: str | None
    # Ordinary search does not use this API field. Validate it only for the
    # zero-linked-PoC filter, where the result must prove the requested scope.
    poc_count: Any = None


class _ApiPage(Model):
    model_config = ConfigDict(extra="ignore")

    items: list[_ApiRow] = Field(max_length=100)
    next_cursor: Cursor | None
    limit: int
    published_before: Timestamp | None = None

    def check_window(self, filters: SearchFilters) -> None:
        # Older APIs ignore unknown query parameters. Require an explicit
        # acknowledgement even when there are no dates on this page to check.
        start = publication_time(filters.published_from) if filters.published_from else None
        stop = None
        if filters.published_before is None:
            if "published_before" in self.model_fields_set:
                raise ValueError("Unexpected upper bound.")
        else:
            if self.published_before is None:
                raise ValueError("Missing upper bound.")
            check_publication_time(self.published_before, filters.published_before)
            stop = publication_time(filters.published_before)
        if start is None and stop is None:
            return
        for row in self.items:
            if row.published_at is None:
                raise ValueError("Undated search result.")
            published = publication_time(row.published_at)
            if (stop is not None and published >= stop) or (
                start is not None and published < start
            ):
                raise ValueError("Publication outside the requested interval.")


class _DirectRow(_ApiRow):
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$")


class _Review(Model):
    source: Literal["eip-wiki-v3"]
    native_id: Text
    fingerprint: Revision
    record_key: Text
    provider: Text
    pointer: Text


class _ApiPublication(ReviewedPublication):
    provenance: _Review


class _Assignments(RevisionPage):
    requested_url: str
    publication_url: PublicationURL
    visibility: Literal["public_search"]
    sort: Literal["cve_id"]
    total: int = Field(ge=0, le=64)
    publication: _ApiPublication | None
    items: list[_DirectRow] = Field(max_length=64)

    def check(self, request: SearchRequest) -> None:
        self.check_position(request.limit, request.cursor, len(self.items))
        pub = self.publication
        if self.requested_url != request.publication_url or bool(self.total) != bool(pub):
            raise ValueError("Wrong publication scope.")
        if pub and (
            pub.url != self.publication_url
            or pub.resource_id != pub.provenance.native_id
            or pub.provider != pub.provenance.provider
            or pub.provenance.pointer != f"feed/records/{pub.resource_id}.json"
        ):
            raise ValueError("Inconsistent publication attribution.")
        if any(a.cve_id >= b.cve_id for a, b in pairwise(self.items)):
            raise ValueError("Out of order or duplicate direct assignment.")


class _Publication(ReviewedPublication):
    refs: list[str]


class SearchItem(Model):
    identifier: str
    published: Timestamp | None
    title: Fact | None
    poc_count: Count | None = Field(default=None, exclude_if=lambda value: value is None)


class _Assignment(SearchItem):
    cve_id: str
    refs: list[str]


class SearchPage(Model):
    visibility: Literal["public_search"] = "public_search"
    sort: Sort | Literal["cve_id"]
    published_before: Timestamp | None = Field(default=None, exclude_if=lambda v: v is None)
    publication_url: str | None = Field(default=None, exclude_if=lambda v: v is None)
    publication: _Publication | None = Field(default=None, exclude_if=lambda v: v is None)
    items: list[_Assignment | SearchItem]
    page: Page


def _render(
    page: SearchPage, sources: list[Source], *, show_titles: bool, without_pocs: bool
) -> list[str]:
    if page.publication_url:
        lines = [
            f"Publication lookup for {span(page.publication_url)}.",
            "Direct assignments in public search, sorted by CVE ID. "
            f"Page start {span(page.page.start)}, total {span(page.page.total)}.",
        ]
        if page.publication:
            lines.append(f"Article {page.publication.cited_title(page.publication.refs[0])}")
        else:
            lines.append("No direct assignments were found in public search.")
    else:
        lines = [
            f"Public advisory search, {len(page.items)} records on this page.",
            f"API sort {span(page.sort)}. Recognized exact identifiers precede text matches.",
        ]
        if page.published_before:
            lines.append(f"Published strictly before {span(page.published_before)}.")
        if without_pocs:
            lines.append("Filtered to zero EIP-linked PoCs. Every returned row has count 0.")
    lines.append("Advisory publication may be a catalog date.")
    if not page.publication_url and show_titles and sources:
        lines.append(
            "Cite the search for IDs and dates. Source markers on these rows apply only to titles."
        )
    for source in sources:
        if source.source == "eip-title-analysis":
            lines.append(f"Titles attributed to [{source.key}] are generated by a model.")
    if not show_titles:
        lines.append("Attributed titles are in the structured result.")
    for row in page.items:
        published = span(row.published) if row.published else "publication date unavailable"
        identity = span(row.identifier)
        if isinstance(row, _Assignment):
            identity = f"{span(row.cve_id)} [{row.refs[0]}] | preferred {identity}"
        line = f"- {identity} | {published}"
        if show_titles and row.title:
            line += f" | {span(row.title.value)} [{row.title.refs[0]}]"
        lines.append(line)
    if page.page.next_cursor:
        repeat = (
            "original publication_url and limit"
            if page.publication_url
            else "same filters, query, sort and limit"
        )
        lines.append(
            f"For the next page, repeat the {repeat} with cursor {span(page.page.next_cursor)}"
        )
    return lines


async def search_advisories(api: EipApiClient, request: SearchRequest) -> Iterable[Answer]:
    params = request.applied()
    upstream: _ApiPage | _Assignments
    if request.publication_url is not None:
        upstream = _Assignments.model_validate(await api.get("/api/v1/research/advisories", params))
        upstream.check(request)
    else:
        if request.query is not None:
            params["q"] = params.pop("query")
        params.update(params.pop("filters"))
        upstream = _ApiPage.model_validate(await api.get("/api/v1/vulnerabilities", params))
        upstream.check_window(request.filters)
        if request.filters.without_pocs and any(
            type(row.poc_count) is not int or row.poc_count != 0 for row in upstream.items
        ):
            raise ValueError("Search row does not confirm zero linked PoCs.")
    n = len(upstream.items)
    cursor = upstream.next_cursor
    if upstream.limit != request.limit or n > request.limit:
        raise ValueError("Unexpected advisory page size.")
    if cursor and (n != request.limit or cursor == request.cursor):
        raise ValueError("Invalid advisory continuation.")

    # A shared title attribution may occur many times on a page. Deduplicate only
    # the attribution, never the rows, even when an identifier occurs twice.
    title_sources: dict[tuple[str, str | None], Source] = {}
    items: list[_Assignment | SearchItem] = []
    publication = None
    citations: list[Source] = []
    lookup = upstream if isinstance(upstream, _Assignments) else None
    if lookup and lookup.publication:
        pub = lookup.publication
        citations.append(Source(key="s1", url=pub.url, **pub.provenance.model_dump()))
        publication = _Publication(refs=["s1"], **pub.model_dump(exclude={"provenance"}))
    for row in upstream.items:
        title = None
        if row.title is not None:
            if not row.title.strip() or not row.title_source or not row.title_source.strip():
                raise ValueError("Incomplete title attribution.")
            key = (row.title_source, row.title_provider)
            if key not in title_sources:
                title_sources[key] = Source(
                    key=f"s{len(citations) + 1}",
                    source=row.title_source,
                    provider=row.title_provider,
                )
                citations.append(title_sources[key])
            title = Fact(value=row.title, state="reported", refs=[title_sources[key].key])
        if isinstance(row, _DirectRow):
            if publication is None:
                raise ValueError("Missing publication.")
            items.append(
                _Assignment(
                    identifier=row.identifier,
                    published=row.published_at,
                    title=title,
                    cve_id=row.cve_id,
                    refs=publication.refs,
                )
            )
        else:
            items.append(
                SearchItem(
                    identifier=row.identifier,
                    published=row.published_at,
                    title=title,
                    poc_count=row.poc_count if request.filters.without_pocs else None,
                )
            )

    page = SearchPage(
        sort=lookup.sort if lookup else request.sort,
        published_before=upstream.published_before if isinstance(upstream, _ApiPage) else None,
        publication=publication,
        publication_url=lookup.publication_url if lookup else None,
        items=items,
        page=Page(
            mode="cursor",
            start=lookup.start if lookup else None,
            received=n,
            represented=n,
            total=lookup.total if lookup else None,
            has_more=cursor is not None,
            next_cursor=cursor,
        ),
    )
    heading = [f"Revision {span(lookup.revision)}."] if lookup else []
    return (
        Answer(
            data=page,
            lines=heading
            + _render(
                page,
                citations,
                show_titles=show,
                without_pocs=request.filters.without_pocs is True,
            ),
            sources=citations,
            revision=lookup.revision if lookup else None,
            empty=not items,
        )
        for show in ((True, False) if title_sources else (True,))
    )
