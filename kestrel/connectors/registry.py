"""Connector registry: finds connector classes and builds configured instances."""
from __future__ import annotations

import logging
from importlib.metadata import entry_points

from kestrel.config import KestrelConfig
from kestrel.connectors.base import Connector, ConnectorContext, ConnectorError
from kestrel.connectors.groupib import GroupIBConnector
from kestrel.connectors.kata import KataConnector
from kestrel.connectors.misp import MispConnector
from kestrel.connectors.qradar import QRadarConnector
from kestrel.connectors.splunk import SplunkConnector

log = logging.getLogger(__name__)

BUILTIN: dict[str, type[Connector]] = {
    MispConnector.type: MispConnector,
    GroupIBConnector.type: GroupIBConnector,
    SplunkConnector.type: SplunkConnector,
    QRadarConnector.type: QRadarConnector,
    KataConnector.type: KataConnector,
}


def available_types() -> dict[str, type[Connector]]:
    types = dict(BUILTIN)
    for ep in entry_points(group="kestrel.connectors"):
        try:
            cls = ep.load()
        except Exception as e:  # a broken plugin must not break Kestrel
            log.error("could not load connector plugin %s: %s", ep.name, e)
            continue
        if not (isinstance(cls, type) and issubclass(cls, Connector)):
            log.error("plugin %s is not a Connector subclass", ep.name)
            continue
        types.setdefault(cls.type, cls)
    return types


class Registry:
    def __init__(self, instances: dict[str, Connector], errors: dict[str, str]):
        self.instances = instances
        self.errors = errors  # instance id -> config error

    @classmethod
    def build(cls, cfg: KestrelConfig, ctx: ConnectorContext) -> "Registry":
        types = available_types()
        instances: dict[str, Connector] = {}
        errors: dict[str, str] = {}
        for inst in cfg.connectors:
            if not inst.enabled:
                continue
            klass = types.get(inst.type)
            if klass is None:
                errors[inst.id] = f"unknown connector type '{inst.type}' (known: {sorted(types)})"
                continue
            try:
                instances[inst.id] = klass(inst.id, inst.settings, inst.secrets, ctx)
            except ConnectorError as e:
                errors[inst.id] = str(e)
        return cls(instances, errors)

    def get(self, instance_id: str) -> Connector:
        if instance_id not in self.instances:
            raise ConnectorError(f"no enabled connector '{instance_id}' (have: {sorted(self.instances)})")
        return self.instances[instance_id]

    def with_capability(self, capability: str, only: list[str] | None = None) -> list[Connector]:
        return [c for i, c in self.instances.items()
                if c.has(capability) and (not only or i in only)]
