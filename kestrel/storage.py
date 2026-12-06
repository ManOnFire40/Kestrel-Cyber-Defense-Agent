"""Storage layer.

Uses SQLAlchemy Core so the database is a config setting: SQLite by default,
PostgreSQL (or another server DB) later by changing ``storage.url``.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import (
    JSON, Column, DateTime, ForeignKey, Integer, MetaData, String, Table, Text, UniqueConstraint,
    create_engine, delete, event, select,
)
from sqlalchemy.engine import Engine

metadata = MetaData()

intel_cache = Table(
    "intel_cache", metadata,
    Column("id", Integer, primary_key=True),
    Column("instance", String(100), nullable=False),
    Column("obs_type", String(20), nullable=False),
    Column("obs_value", Text, nullable=False),
    Column("fetched_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
    Column("hits", JSON, nullable=False),
    UniqueConstraint("instance", "obs_type", "obs_value", name="uq_cache_key"),
)

ioc_scores = Table(
    "ioc_scores", metadata,
    Column("id", Integer, primary_key=True),
    Column("obs_type", String(20), nullable=False),
    Column("obs_value", Text, nullable=False),
    Column("score", Integer, nullable=False),
    Column("verdict", String(20), nullable=False),
    Column("result", JSON, nullable=False),
    Column("computed_at", DateTime(timezone=True), nullable=False, index=True),
)

audit_log = Table(
    "audit_log", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", DateTime(timezone=True), nullable=False),
    Column("actor", String(100), nullable=False),
    Column("action", String(100), nullable=False),
    Column("target", Text, nullable=True),
    Column("details", Text, nullable=False),  # canonical JSON string (hashed)
    Column("prev_hash", String(64), nullable=False),
    Column("hash", String(64), nullable=False, unique=True),
)


cases = Table(
    "cases", metadata,
    Column("id", String(20), primary_key=True),  # KES-2026-0001
    Column("title", Text, nullable=False),
    Column("status", String(20), nullable=False),  # open|investigating|contained|closed
    Column("severity", String(20), nullable=False),
    Column("owner", String(100), nullable=True),
    Column("tlp", String(20), nullable=True),
    Column("summary", Text, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    Column("closed_at", DateTime(timezone=True), nullable=True),
)

case_links = Table(  # alerts and observables linked to a case
    "case_links", metadata,
    Column("id", Integer, primary_key=True),
    Column("case_id", String(20), ForeignKey("cases.id"), nullable=False, index=True),
    Column("kind", String(20), nullable=False),  # alert|observable|asset
    Column("ref", Text, nullable=False),
    Column("label", Text, nullable=True),
    Column("added_by", String(100), nullable=False),
    Column("added_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("case_id", "kind", "ref", name="uq_case_link"),
)

timeline = Table(
    "timeline", metadata,
    Column("id", Integer, primary_key=True),
    Column("case_id", String(20), ForeignKey("cases.id"), nullable=False, index=True),
    Column("ts", DateTime(timezone=True), nullable=False),  # when it happened
    Column("description", Text, nullable=False),
    Column("source_ref", Text, nullable=True),
    Column("added_by", String(100), nullable=False),  # analyst | kestrel
    Column("added_at", DateTime(timezone=True), nullable=False),
)

evidence = Table(
    "evidence", metadata,
    Column("id", Integer, primary_key=True),
    Column("case_id", String(20), ForeignKey("cases.id"), nullable=False, index=True),
    Column("kind", String(20), nullable=False),  # query|result|file|note
    Column("title", Text, nullable=False),
    Column("content", Text, nullable=True),
    Column("path", Text, nullable=True),
    Column("sha256", String(64), nullable=True),
    Column("added_by", String(100), nullable=False),
    Column("added_at", DateTime(timezone=True), nullable=False),
)

actions = Table(
    "actions", metadata,
    Column("id", Integer, primary_key=True),
    Column("case_id", String(20), ForeignKey("cases.id"), nullable=True, index=True),
    Column("capability", String(50), nullable=False),
    Column("instance", String(100), nullable=False),
    Column("target", Text, nullable=False),
    Column("params", JSON, nullable=False),
    Column("reason", Text, nullable=False),
    Column("proposed_by", String(100), nullable=False),
    Column("proposed_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("status", String(20), nullable=False, index=True),  # proposed|approved|rejected|done|failed|expired
    Column("decided_by", String(100), nullable=True),
    Column("decided_at", DateTime(timezone=True), nullable=True),
    Column("result", Text, nullable=True),
)


def _utc(dt: datetime) -> datetime:
    # SQLite drops tzinfo; treat naive values as UTC.
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class Storage:
    def __init__(self, url: str):
        self.engine: Engine = create_engine(url, future=True)
        if url.startswith("sqlite"):
            @event.listens_for(self.engine, "connect")
            def _pragmas(dbapi_conn, _rec):  # pragma: no cover - trivial
                cur = dbapi_conn.cursor()
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA foreign_keys=ON")
                cur.close()
        metadata.create_all(self.engine)

    # --- intel cache -------------------------------------------------------
    def cache_get(self, instance: str, obs_type: str, obs_value: str) -> list[dict[str, Any]] | None:
        now = datetime.now(timezone.utc)
        with self.engine.connect() as c:
            row = c.execute(
                select(intel_cache.c.hits, intel_cache.c.expires_at).where(
                    intel_cache.c.instance == instance,
                    intel_cache.c.obs_type == obs_type,
                    intel_cache.c.obs_value == obs_value,
                )
            ).first()
        if row is None or _utc(row.expires_at) <= now:
            return None
        return row.hits

    def cache_put(self, instance: str, obs_type: str, obs_value: str,
                  hits: list[dict[str, Any]], ttl: timedelta) -> None:
        now = datetime.now(timezone.utc)
        with self.engine.begin() as c:
            c.execute(delete(intel_cache).where(
                intel_cache.c.instance == instance,
                intel_cache.c.obs_type == obs_type,
                intel_cache.c.obs_value == obs_value,
            ))
            c.execute(intel_cache.insert().values(
                instance=instance, obs_type=obs_type, obs_value=obs_value,
                fetched_at=now, expires_at=now + ttl, hits=hits,
            ))

    def cache_purge_expired(self) -> int:
        with self.engine.begin() as c:
            return c.execute(delete(intel_cache).where(
                intel_cache.c.expires_at <= datetime.now(timezone.utc))).rowcount

    # --- scores ------------------------------------------------------------
    def save_score(self, obs_type: str, obs_value: str, score: int, verdict: str,
                   result_json: str, computed_at: datetime) -> None:
        with self.engine.begin() as c:
            c.execute(ioc_scores.insert().values(
                obs_type=obs_type, obs_value=obs_value, score=score, verdict=verdict,
                result=json.loads(result_json), computed_at=computed_at,
            ))
