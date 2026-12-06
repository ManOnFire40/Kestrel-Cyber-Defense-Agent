"""Append-only, hash-chained audit log.

Each row's hash covers the previous row's hash, so editing or deleting a
row breaks the chain and ``kestrel audit verify`` reports where.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select

from kestrel.storage import Storage, audit_log

GENESIS = "0" * 64


def _digest(prev_hash: str, ts: str, actor: str, action: str, target: str | None, details: str) -> str:
    payload = "\x1f".join([prev_hash, ts, actor, action, target or "", details])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


class AuditLog:
    def __init__(self, storage: Storage):
        self.storage = storage

    def append(self, actor: str, action: str, target: str | None = None,
               details: dict[str, Any] | None = None) -> str:
        details_s = json.dumps(details or {}, sort_keys=True, separators=(",", ":"), default=str)
        now = datetime.now(timezone.utc)
        with self.storage.engine.begin() as c:
            last = c.execute(select(audit_log.c.hash).order_by(audit_log.c.id.desc()).limit(1)).scalar()
            prev = last or GENESIS
            h = _digest(prev, _ts(now), actor, action, target, details_s)
            c.execute(audit_log.insert().values(
                ts=now, actor=actor, action=action, target=target,
                details=details_s, prev_hash=prev, hash=h,
            ))
        return h

    def verify(self) -> tuple[bool, int, str]:
        """Returns (ok, rows_checked, message)."""
        prev = GENESIS
        n = 0
        with self.storage.engine.connect() as c:
            for row in c.execute(select(audit_log).order_by(audit_log.c.id)):
                n += 1
                if row.prev_hash != prev:
                    return False, n, f"row {row.id}: chain broken (a row before it was changed or removed)"
                expect = _digest(prev, _ts(row.ts), row.actor, row.action, row.target, row.details)
                if expect != row.hash:
                    return False, n, f"row {row.id}: contents were changed"
                prev = row.hash
        return True, n, "audit log intact"
