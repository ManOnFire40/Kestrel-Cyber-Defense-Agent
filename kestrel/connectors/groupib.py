"""Group-IB Threat Intelligence connector (tip.lookup), read-only.

Default API base: https://tap.group-ib.com/api/v2/ with HTTP basic auth
(username = your portal login email, password = personal API token).

Flow: GET search?q=<value> tells which collections hold the indicator,
then GET <collection>?q=<value> fetches the matching items.

[TO VERIFY] Exact response shapes are taken from public integration docs,
not from a live account. Run `kestrel connectors test` and an enrichment
against your account, then adjust _parse_search / _to_hit if needed.

This is an EXTERNAL service: Kestrel never sends private IPs or your
internal domains to it (see network.internal_domains).
"""
from __future__ import annotations

from typing import Any

import httpx
from pydantic import BaseModel, Field

from kestrel.connectors._util import find_techniques, parse_time, uniq
from kestrel.connectors.base import (
    TIP_LOOKUP, Connector, ConnectorUnavailable, HealthResult, TipLookup, raise_for_status,
)
from kestrel.models import IntelHit, Observable, ObsType, Verdict

# Collection prefix -> (verdict, default confidence). [GUESS] tune with you.
_COLLECTION_VERDICT: list[tuple[str, Verdict, int]] = [
    ("apt/", Verdict.MALICIOUS, 85),
    ("hi/", Verdict.MALICIOUS, 80),
    ("malware/", Verdict.MALICIOUS, 80),
    ("attacks/phishing", Verdict.MALICIOUS, 75),
    ("attacks/", Verdict.SUSPICIOUS, 60),
    ("ioc/", Verdict.MALICIOUS, 75),
    ("suspicious_ip/", Verdict.SUSPICIOUS, 55),
    ("compromised/", Verdict.SUSPICIOUS, 50),
    ("osi/", Verdict.UNKNOWN, 30),
]
_SEVERITY = {"red": Verdict.MALICIOUS, "orange": Verdict.SUSPICIOUS, "green": Verdict.SUSPICIOUS}


def _collection_verdict(collection: str) -> tuple[Verdict, int]:
    for prefix, verdict, conf in _COLLECTION_VERDICT:
        if collection.startswith(prefix):
            return verdict, conf
    return Verdict.UNKNOWN, 40


class GroupIBConnector(Connector, TipLookup):
    type = "groupib"
    kind = "tip"
    capabilities = frozenset({TIP_LOOKUP})
    secret_roles = ("api_key",)
    default_external = True
    supported_types = frozenset(ObsType)

    class Settings(BaseModel):
        base_url: str = "https://tap.group-ib.com/api/v2/"
        username: str
        verify_tls: bool = True
        timeout_s: float = 30.0
        limit: int = Field(default=10, ge=1, le=100)
        # Only query these collections (empty = every collection that matches).
        collections: list[str] = Field(default_factory=list)
        exclude_collections: list[str] = Field(default_factory=lambda: ["compromised/"])

    def _client(self) -> httpx.Client:
        s = self.settings
        return self.ctx.http.client(
            s.base_url.rstrip("/") + "/", verify_tls=s.verify_tls, timeout_s=s.timeout_s,
            headers={"Accept": "application/json"},
            auth=httpx.BasicAuth(s.username, self.secret("api_key")),
        )

    def _get(self, c: httpx.Client, path: str, params: dict[str, Any] | None = None) -> Any:
        try:
            r = c.get(path, params=params)
        except httpx.TimeoutException as e:
            raise ConnectorUnavailable("groupib: timed out") from e
        raise_for_status(r, "groupib")
        return r.json()

    def health_check(self) -> HealthResult:
        with self._client() as c:
            data = self._get(c, "user/granted_collections")
        names = []
        if isinstance(data, list):
            for it in data:
                names.append(it if isinstance(it, str) else it.get("name") or it.get("apiPath") or "?")
        return HealthResult(True, f"Group-IB TI: {len(names)} collections granted", {"collections": names})

    @staticmethod
    def _parse_search(data: Any) -> list[tuple[str, int]]:
        items = data if isinstance(data, list) else (data.get("data") or data.get("results") or [])
        out = []
        for it in items:
            if not isinstance(it, dict):
                continue
            path = it.get("apiPath") or it.get("collection")
            count = int(it.get("count") or 0)
            if path and count > 0:
                out.append((path.strip("/"), count))
        return out

    def _wanted(self, collection: str) -> bool:
        s = self.settings
        if s.collections and not any(collection.startswith(c) for c in s.collections):
            return False
        return not any(collection.startswith(x) for x in s.exclude_collections)

    def lookup(self, obs: Observable) -> list[IntelHit]:
        hits: list[IntelHit] = []
        with self._client() as c:
            for collection, _count in self._parse_search(self._get(c, "search", {"q": obs.value})):
                if not self._wanted(collection):
                    continue
                data = self._get(c, collection, {"q": obs.value, "limit": self.settings.limit})
                items = data.get("items", []) if isinstance(data, dict) else []
                hits.extend(self._to_hit(collection, it) for it in items if isinstance(it, dict))
        return hits

    def _to_hit(self, collection: str, it: dict[str, Any]) -> IntelHit:
        verdict, conf = _collection_verdict(collection)
        ev = it.get("evaluation") or {}
        if isinstance(ev.get("credibility"), (int, float)):
            conf = max(0, min(100, int(ev["credibility"])))
        sev = str(ev.get("severity") or "").lower()
        if sev in _SEVERITY and verdict is not Verdict.UNKNOWN:
            verdict = _SEVERITY[sev]

        actors = []
        ta = it.get("threatActor")
        if isinstance(ta, dict) and ta.get("name"):
            actors.append(ta["name"])
        elif collection.endswith("threat_actor") and it.get("name"):
            actors.append(it["name"])
        malware = [m.get("name", "") for m in (it.get("malwareList") or []) if isinstance(m, dict)]
        if isinstance(it.get("malware"), dict):
            malware.append(it["malware"].get("name", ""))

        return IntelHit(
            source=self.type, instance=self.id,
            source_ref=f"{collection}/{it.get('id')}" if it.get("id") else collection,
            verdict=verdict, confidence=conf,
            title=it.get("title") or it.get("name") or collection,
            tags=uniq([collection] + [str(t) for t in (it.get("tags") or [])]),
            actors=uniq(actors), malware=uniq(malware),
            attack_techniques=find_techniques(it.get("mitreMatrix") or it.get("techniques") or []),
            tlp=str(ev.get("tlp")).lower() if ev.get("tlp") else None,
            first_seen=parse_time(it.get("dateFirstSeen") or it.get("dateFirstSeenAt")),
            last_seen=parse_time(it.get("dateLastSeen") or it.get("dateLastSeenAt") or it.get("dateFirstSeen")),
            raw=it,
        )
