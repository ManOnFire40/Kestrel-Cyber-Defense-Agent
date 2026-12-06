from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable

TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def parse_time(v: Any) -> datetime | None:
    """Accepts epoch seconds (int/str) or ISO-8601 strings."""
    if v in (None, "", 0, "0"):
        return None
    try:
        if isinstance(v, (int, float)) or (isinstance(v, str) and v.isdigit()):
            return datetime.fromtimestamp(int(v), tz=timezone.utc)
        s = str(v).replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, OSError, OverflowError):
        return None


def uniq(items: Iterable[str]) -> list[str]:
    out: dict[str, None] = {}
    for i in items:
        if i:
            out.setdefault(i.strip(), None)
    return list(out)


def find_techniques(obj: Any) -> list[str]:
    """Collect ATT&CK technique ids anywhere in a nested structure."""
    found: list[str] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str):
            found.extend(TECHNIQUE.findall(o))

    walk(obj)
    return uniq(found)


def first(d: dict[str, Any], *keys: str) -> Any:
    """First non-empty value among keys (vendor field names vary)."""
    for k in keys:
        v = d.get(k)
        if v not in (None, "", [], {}):
            return v
    return None


def as_list(v: Any) -> list[str]:
    if v in (None, ""):
        return []
    if isinstance(v, list):
        return [str(x) for x in v if x not in (None, "")]
    return [str(v)]


def poll(fn, *, timeout_s: float, interval_s: float = 1.0, max_interval_s: float = 5.0, sleep=None):
    """Call fn() until it returns a non-None value or timeout. Backs off."""
    import time
    sleep = sleep or time.sleep
    deadline = time.monotonic() + timeout_s
    wait = interval_s
    while True:
        out = fn()
        if out is not None:
            return out
        if time.monotonic() + wait > deadline:
            return None
        sleep(wait)
        wait = min(wait * 1.5, max_interval_s)
