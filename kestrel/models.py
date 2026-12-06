"""Core data model (see docs/ARCHITECTURE.md section 7).

Only the CTI part is implemented in Phase 1. Alerts, events, assets and
cases arrive in later phases.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ObsType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class Verdict(str, Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class Observable(BaseModel):
    type: ObsType
    value: str  # normalised and refanged

    model_config = {"frozen": True}

    def __str__(self) -> str:
        return f"{self.type.value}:{self.value}"


class IntelHit(BaseModel):
    """One piece of intelligence about an observable from one source."""

    source: str  # connector type, e.g. "misp"
    instance: str  # connector instance id, e.g. "misp-main"
    source_ref: str | None = None  # link or id in the source
    verdict: Verdict = Verdict.UNKNOWN
    confidence: int = Field(default=50, ge=0, le=100)
    title: str | None = None
    tags: list[str] = Field(default_factory=list)
    actors: list[str] = Field(default_factory=list)
    malware: list[str] = Field(default_factory=list)
    attack_techniques: list[str] = Field(default_factory=list)
    tlp: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    # Vendor payload, kept for the analyst. Never sent to the LLM by default.
    raw: dict[str, Any] = Field(default_factory=dict, repr=False)


class IocScore(BaseModel):
    observable: Observable
    score: int = Field(ge=0, le=100)
    verdict: Verdict
    explanation: list[str] = Field(default_factory=list)
    hits: list[IntelHit] = Field(default_factory=list)
    skipped: dict[str, str] = Field(default_factory=dict)  # instance -> reason
    errors: dict[str, str] = Field(default_factory=dict)  # instance -> error
    computed_at: datetime = Field(default_factory=utcnow)

    @property
    def actors(self) -> list[str]:
        return sorted({a for h in self.hits for a in h.actors})

    @property
    def malware(self) -> list[str]:
        return sorted({m for h in self.hits for m in h.malware})

    @property
    def attack_techniques(self) -> list[str]:
        return sorted({t for h in self.hits for t in h.attack_techniques})


# --- detection / IR model (Phase 2-4) ---------------------------------------
class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def parse(cls, v: Any) -> "Severity":
        if isinstance(v, (int, float)):
            n = float(v)
            # 0-10 scales (QRadar magnitude/severity) and 0-100 scales
            if n > 10:
                n = n / 10
            return (cls.CRITICAL if n >= 9 else cls.HIGH if n >= 7 else
                    cls.MEDIUM if n >= 4 else cls.LOW if n >= 1 else cls.INFO)
        s = str(v or "").strip().lower()
        aliases = {"informational": "info", "information": "info", "urgent": "critical",
                   "crit": "critical", "med": "medium", "unknown": "info", "": "info"}
        s = aliases.get(s, s)
        try:
            return cls(s)
        except ValueError:
            return cls.INFO


class Entities(BaseModel):
    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    hashes: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)


class Alert(BaseModel):
    """Normalised alert from any SIEM/EDR (OCSF-inspired, trimmed)."""

    source: str
    instance: str
    source_id: str
    title: str
    severity: Severity = Severity.INFO
    status: str = "new"
    created_at: datetime | None = None
    rule_name: str | None = None
    description: str | None = None
    attack_techniques: list[str] = Field(default_factory=list)
    entities: Entities = Field(default_factory=Entities)
    raw: dict[str, Any] = Field(default_factory=dict, repr=False)

    @property
    def ref(self) -> str:
        return f"{self.instance}:{self.source_id}"


class Event(BaseModel):
    time: datetime | None = None
    source: str = ""
    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    process: str | None = None
    cmdline: str | None = None
    hash: str | None = None
    url: str | None = None
    action: str | None = None
    fields: dict[str, Any] = Field(default_factory=dict)


class SearchResult(BaseModel):
    instance: str
    language: str
    query: str
    events: list[Event] = Field(default_factory=list)
    total: int | None = None
    truncated: bool = False
    job_id: str | None = None


class Asset(BaseModel):
    instance: str
    asset_id: str  # e.g. KATA sensor id
    hostname: str | None = None
    ips: list[str] = Field(default_factory=list)
    os: str | None = None
    agent_version: str | None = None
    last_seen: datetime | None = None
    isolated: bool | None = None
    capabilities: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict, repr=False)
