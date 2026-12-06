"""IOC enrichment: fan out to every tip.lookup connector, cache, score."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from kestrel.audit import AuditLog
from kestrel.config import KestrelConfig
from kestrel.connectors.base import TIP_LOOKUP, Connector, ConnectorError, TipLookup
from kestrel.connectors.registry import Registry
from kestrel.ioc import is_internal
from kestrel.models import IntelHit, IocScore, Observable
from kestrel.net import EgressDenied
from kestrel.scoring import score
from kestrel.storage import Storage

log = logging.getLogger(__name__)


class Enricher:
    def __init__(self, cfg: KestrelConfig, registry: Registry, storage: Storage, audit: AuditLog,
                 max_workers: int = 8):
        self.cfg = cfg
        self.registry = registry
        self.storage = storage
        self.audit = audit
        self.max_workers = max_workers

    def _lookup(self, conn: Connector, obs: Observable, use_cache: bool) -> list[IntelHit]:
        if use_cache:
            cached = self.storage.cache_get(conn.id, obs.type.value, obs.value)
            if cached is not None:
                return [IntelHit.model_validate(h) for h in cached]
        assert isinstance(conn, TipLookup)
        hits = conn.lookup(obs)
        self.storage.cache_put(
            conn.id, obs.type.value, obs.value,
            [h.model_dump(mode="json") for h in hits],
            timedelta(hours=self.cfg.scoring.cache_ttl_hours),
        )
        return hits

    def enrich(self, observables: list[Observable], *, use_cache: bool = True,
               only: list[str] | None = None, actor: str = "analyst") -> list[IocScore]:
        connectors = self.registry.with_capability(TIP_LOOKUP, only)
        results: dict[Observable, IocScore] = {}
        jobs = {}
        skipped: dict[Observable, dict[str, str]] = {o: {} for o in observables}

        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            for obs in observables:
                for conn in connectors:
                    if obs.type not in getattr(conn, "supported_types", ()):
                        skipped[obs][conn.id] = f"{obs.type.value} not supported"
                        continue
                    if conn.external and is_internal(obs, self.cfg.network.internal_domains):
                        skipped[obs][conn.id] = "internal indicator, not sent to external service"
                        continue
                    jobs[(obs, conn.id)] = pool.submit(self._lookup, conn, obs, use_cache)

            hits: dict[Observable, list[IntelHit]] = {o: [] for o in observables}
            errors: dict[Observable, dict[str, str]] = {o: {} for o in observables}
            for (obs, cid), fut in jobs.items():
                try:
                    hits[obs].extend(fut.result())
                except (ConnectorError, EgressDenied) as e:
                    errors[obs][cid] = str(e)
                except Exception as e:  # keep other sources' results
                    log.exception("lookup failed on %s", cid)
                    errors[obs][cid] = f"unexpected error: {type(e).__name__}"

        for obs in observables:
            r = score(obs, hits[obs], self.cfg.scoring)
            r.skipped = skipped[obs]
            r.errors = errors[obs]
            results[obs] = r
            self.storage.save_score(obs.type.value, obs.value, r.score, r.verdict.value,
                                    r.model_dump_json(exclude={"hits": {"__all__": {"raw"}}}),
                                    r.computed_at)

        self.audit.append(actor, "ioc.enrich", target=None, details={
            "count": len(observables),
            "indicators": [str(o) for o in observables[:200]],
            "sources": [c.id for c in connectors],
            "cache": use_cache,
        })
        return [results[o] for o in observables]
