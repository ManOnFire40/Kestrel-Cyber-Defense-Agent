"""Wires config, storage, secrets, network and connectors together."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from pathlib import Path

import httpx

from kestrel.audit import AuditLog
from kestrel.config import KestrelConfig
from kestrel.connectors.base import ConnectorContext
from kestrel.connectors.registry import Registry
from kestrel.enrich import Enricher
from kestrel.net import EgressPolicy, HttpFactory
from kestrel.secrets import SecretStore
from kestrel.storage import Storage

if TYPE_CHECKING:
    from kestrel.actions import ActionGate
    from kestrel.cases import CaseManager
    from kestrel.llm import LocalLLM


@dataclass
class App:
    cfg: KestrelConfig
    storage: Storage
    audit: AuditLog
    secrets: SecretStore
    policy: EgressPolicy
    http: HttpFactory
    registry: Registry

    @classmethod
    def build(cls, cfg: KestrelConfig, *, secrets: SecretStore | None = None,
              transport: httpx.BaseTransport | None = None) -> "App":
        for d in (cfg.data_dir, cfg.cases_dir, cfg.logs_dir):
            d.mkdir(parents=True, exist_ok=True)
        storage = Storage(cfg.db_url)
        secrets = secrets or SecretStore()
        policy = EgressPolicy(cfg.network.egress_allowlist)
        ca = str(cfg.path(Path(cfg.network.ca_bundle))) if cfg.network.ca_bundle else None
        http = HttpFactory(policy, ca, transport)
        registry = Registry.build(cfg, ConnectorContext(secrets=secrets, http=http))
        return cls(cfg, storage, AuditLog(storage), secrets, policy, http, registry)

    def enricher(self) -> Enricher:
        return Enricher(self.cfg, self.registry, self.storage, self.audit)

    def cases(self) -> "CaseManager":
        from kestrel.cases import CaseManager
        return CaseManager(self.storage, self.audit, self.cfg.cases_dir)

    def actions(self) -> "ActionGate":
        from kestrel.actions import ActionGate
        return ActionGate(self.storage, self.audit, self.registry, self.cfg.agent.action_ttl_hours)

    def llm(self) -> "LocalLLM":
        from kestrel.llm import LocalLLM
        return LocalLLM(self.cfg.llm, self.http, self.policy, self.secrets)
