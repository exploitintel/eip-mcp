"""Project recorded detail fixtures into the two advisory API responses."""

REVISION = "sha256:" + "0123456789abcdef" * 4
TOKEN = "``[link](https://example.invalid/)+/=._-"
IDENTITY = ("identifier", "identifiers", "rejected", "withdrawn", "search_excluded")


FIELDS = {
    "summary": ("title", "description", "published", "tracked_since"),
    "assessments": ("cvss", "epss"),
    "signals": ("exploitation",),
    "lifecycle": ("lifecycle",),
    "inventory": ("exploitation",),
}


def brief(detail, include=tuple(FIELDS)):
    return {
        **{key: detail[key] for key in IDENTITY},
        **{key: detail[key] for group in include for key in FIELDS[group]},
        "available": {
            key: value["total"]
            for key, value in detail.items()
            if isinstance(value, dict) and "items" in value
        },
    }


def evidence_page(detail, family="references", *, limit=5, offset=0):
    field = "research_resources" if family == "research" else family
    if field not in detail:
        return {key: detail[key] for key in IDENTITY}
    items = detail[field]["items"]
    total = detail[field].get("total", len(items))
    return {
        **{key: detail[key] for key in IDENTITY},
        "family": family,
        "limit": limit,
        "revision": REVISION,
        "total": total,
        "start": offset + 1 if items else 0,
        "items": items[offset : offset + limit],
        "next_cursor": TOKEN if total > offset + limit else None,
    }
