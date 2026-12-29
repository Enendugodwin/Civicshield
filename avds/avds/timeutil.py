"""UTC time helpers.

All AVDS timestamps are ISO-8601 UTC strings ending in ``Z``. Using one
format everywhere keeps signed payloads byte-stable and keeps log correlation
between controller and agents unambiguous.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected an ISO-8601 timestamp string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("not a valid ISO-8601 timestamp: {!r}".format(value)) from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def age_seconds(then: datetime, now: Optional[datetime] = None) -> float:
    reference = now or utcnow()
    return (reference - then).total_seconds()
