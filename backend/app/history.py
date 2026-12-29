"""Helpers for historical queries (FR27-FR29): date ranges and paging."""
from datetime import datetime, timezone

from fastapi import HTTPException, Response

MAX_PAGE = 1000


def to_utc_naive(value: datetime | None) -> datetime | None:
    """The database stores UTC without a timezone. A time from the browser
    (e.g. 2026-12-08T09:00:00Z or +08:00) is converted to that form; a time
    without a timezone is taken to be UTC already."""
    if value is None or value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def time_range(start: datetime | None, end: datetime | None):
    start, end = to_utc_naive(start), to_utc_naive(end)
    if start and end and start >= end:
        raise HTTPException(status_code=422, detail="'start' must be before 'end'")
    return start, end


def set_total(response: Response, total: int) -> None:
    """The number of matching rows, for paging (the page itself is the body)."""
    response.headers["X-Total-Count"] = str(total)
