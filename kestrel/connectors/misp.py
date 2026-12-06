"""MISP connector (tip.lookup), read-only.

API: POST /attributes/restSearch with the attribute value; auth header
``Authorization: <api key>``. Health check: GET /servers/getVersion.
Use a normal user's API key (not admin) for read-only lookups.
"""
from __future__ import annotations

import re
from typing import Any

import httpx
from pydantic import BaseModel, Field

from kestrel.connectors._util import TECHNIQUE, parse_time, uniq
from kestrel.connectors.base import (
    TIP_ADD_SIGHTING, TIP_LOOKUP, Connector, ConnectorError, ConnectorUnavailable, HealthResult,
    TipLookup, TipSighting, raise_for_status,
)
from kestrel.models import IntelHit, Observable, ObsType, Verdict

# MISP threat_level_id: 1 high, 2 medium, 3 low, 4 undefined  [GUESS: confidence values]
_THREAT_CONF = {"1": 90, "2": 75, "3": 55, "4": 50}
_GALAXY = re.compile(r'^misp-galaxy:([\w-]+)="(.+)"$')
_ACTOR_GALAXIES = {"threat-actor", "microsoft-activity-group", "mitre-intrusion-set"}
_MALWARE_GALAXIES = {"malpedia", "tool", "mitre-malware", "mitre-tool", "ransomware", "rat", "botnet"}


class MispConnector(Connector, TipLookup, TipSighting):
    type = "misp"
    kind = "tip"
    capabilities = frozenset({TIP_LOOKUP})
    secret_roles = ("api_key",)
    default_external = False
    supported_types = frozenset(ObsType)

    class Settings(BaseModel):
        base_url: str
        verify_tls: bool = True
        timeout_s: float = 30.0
        limit: int = Field(default=50, ge=1, le=1000)
        include_warninglists: bool = True  # known-benign lists (e.g. top domains, cloud ranges)
        only_to_ids: bool = False
        allow_sightings: bool = False  # tip.add_sighting (write) stays off until enabled

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        caps = {TIP_LOOKUP}
        if self.settings.allow_sightings:
            caps.add(TIP_ADD_SIGHTING)
        self.capabilities = frozenset(caps)

    def _client(self) -> httpx.Client:
        s = self.settings
        return self.ctx.http.client(
            s.base_url.rstrip("/") + "/", verify_tls=s.verify_tls, timeout_s=s.timeout_s,
            headers={"Authorization": self.secret("api_key"),
                     "Accept": "application/json", "Content-Type": "application/json"},
        )

    def health_check(self) -> HealthResult:
        with self._client() as c:
            try:
                r = c.get("servers/getVersion")
            except httpx.TimeoutException as e:
                raise ConnectorUnavailable("misp: timed out") from e
            raise_for_status(r, "misp")
            v = r.json().get("version", "?")
        return HealthResult(True, f"MISP {v}", {"version": v})

    def lookup(self, obs: Observable) -> list[IntelHit]:
        s = self.settings
        body: dict[str, Any] = {
            "returnFormat": "json",
            "value": obs.value,
            "includeEventTags": True,
            "includeWarninglistHits": s.include_warninglists,
            "limit": s.limit,
            "page": 1,
        }
        if s.only_to_ids:
            body["to_ids"] = True
        with self._client() as c:
            try:
                r = c.post("attributes/restSearch", json=body)
            except httpx.TimeoutException as e:
                raise ConnectorUnavailable("misp: timed out") from e
            raise_for_status(r, "misp")
            data = r.json()
        attrs = (data.get("response") or {}).get("Attribute") or []
        return [self._to_hit(a) for a in attrs]

    def _to_hit(self, a: dict[str, Any]) -> IntelHit:
        ev = a.get("Event") or {}
        tags = [t.get("name", "") for t in (a.get("Tag") or []) + (ev.get("Tag") or [])]
        actors, malware, techniques, plain = [], [], [], []
        tlp = None
        for t in tags:
            m = _GALAXY.match(t)
            if m:
                galaxy, val = m.groups()
                if galaxy in _ACTOR_GALAXIES:
                    actors.append(val)
                elif galaxy in _MALWARE_GALAXIES:
                    malware.append(val.split(" - ")[0])
                techniques.extend(TECHNIQUE.findall(val))
            elif t.lower().startswith("tlp:"):
                tlp = t.lower()
            else:
                plain.append(t)

        to_ids = bool(a.get("to_ids"))
        warnings = a.get("warnings") or []
        if warnings:
            verdict, conf = Verdict.BENIGN, 70
            plain.append("warninglist:" + ",".join(
                str(w.get("warninglist_name", w)) if isinstance(w, dict) else str(w) for w in warnings))
        else:
            verdict = Verdict.MALICIOUS if to_ids else Verdict.SUSPICIOUS
            conf = _THREAT_CONF.get(str(ev.get("threat_level_id", "4")), 50)
            if not to_ids:
                conf = max(conf - 15, 10)

        base = self.settings.base_url.rstrip("/")
        ev_id = a.get("event_id") or ev.get("id")
        return IntelHit(
            source=self.type, instance=self.id,
            source_ref=f"{base}/events/view/{ev_id}" if ev_id else None,
            verdict=verdict, confidence=conf,
            title=ev.get("info") or a.get("comment") or None,
            tags=uniq(plain), actors=uniq(actors), malware=uniq(malware),
            attack_techniques=uniq(techniques), tlp=tlp,
            first_seen=parse_time(a.get("first_seen")),
            last_seen=parse_time(a.get("last_seen")) or parse_time(a.get("timestamp")),
            raw=a,
        )

    def add_sighting(self, obs: Observable, source: str) -> str:
        if not self.settings.allow_sightings:
            raise ConnectorError("misp: sightings are disabled (settings.allow_sightings)")
        with self._client() as c:
            r = c.post("sightings/add", json={"value": obs.value, "source": source[:255], "type": "0"})
            raise_for_status(r, "misp")
        return f"sighting added for {obs}"
