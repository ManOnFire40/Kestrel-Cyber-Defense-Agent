"""Connector SDK (see docs/ARCHITECTURE.md section 5).

A connector implements one or more *capabilities*. The core and the AI
agents only ever call capabilities, never a vendor directly.

To add a vendor:
  1. Subclass ``Connector`` and the capability mixins you support.
  2. Declare ``type``, ``kind``, ``capabilities``, ``Settings`` and ``secret_roles``.
  3. Register it: add to ``registry.BUILTIN`` or expose it through the
     ``kestrel.connectors`` entry point from your own package.
  4. Pass the contract tests in tests/test_connector_contract.py.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel, ValidationError

from kestrel.models import Alert, Asset, IntelHit, Observable, ObsType, SearchResult
from kestrel.net import EgressDenied, HttpFactory
from kestrel.secrets import SecretStore

# Capability names. Defined up front for every planned kind so connectors
# for SIEM/EDR/SOAR/etc. slot in without core changes.
TIP_LOOKUP = "tip.lookup"
TIP_CONTEXT = "tip.context"
TIP_ADD_INDICATOR = "tip.add_indicator"  # write
TIP_ADD_SIGHTING = "tip.add_sighting"  # write
SIEM_SEARCH = "siem.search"
SIEM_ALERTS = "siem.alerts"
SIEM_UPDATE_ALERT = "siem.update_alert"  # write
EDR_HOST = "edr.host"
EDR_DETECTIONS = "edr.detections"
EDR_TELEMETRY = "edr.telemetry"
EDR_ISOLATE = "edr.isolate"  # write
EDR_PREVENT = "edr.prevent"  # write
EDR_TASK = "edr.task"  # write
EDR_RELEASE = "edr.release"  # write

WRITE_CAPABILITIES = {TIP_ADD_INDICATOR, TIP_ADD_SIGHTING, SIEM_UPDATE_ALERT,
                      EDR_ISOLATE, EDR_RELEASE, EDR_PREVENT, EDR_TASK}


# --- errors ---------------------------------------------------------------
class ConnectorError(Exception):
    """Base class. Message must be safe to show (no secrets)."""


class ConnectorConfigError(ConnectorError):
    pass


class ConnectorAuthError(ConnectorError):
    pass


class ConnectorRateLimited(ConnectorError):
    def __init__(self, msg: str, retry_after: float | None = None):
        super().__init__(msg)
        self.retry_after = retry_after


class ConnectorUnavailable(ConnectorError):
    """Timeouts, connection errors, 5xx."""


def raise_for_status(resp: httpx.Response, vendor: str) -> None:
    if resp.status_code < 400:
        return
    code = resp.status_code
    if code in (401, 403):
        raise ConnectorAuthError(f"{vendor}: authentication/permission failed (HTTP {code})")
    if code == 429:
        ra = resp.headers.get("Retry-After")
        raise ConnectorRateLimited(f"{vendor}: rate limited (HTTP 429)",
                                   float(ra) if ra and ra.isdigit() else None)
    if code >= 500:
        raise ConnectorUnavailable(f"{vendor}: server error (HTTP {code})")
    raise ConnectorError(f"{vendor}: request failed (HTTP {code})")


@dataclass
class HealthResult:
    ok: bool
    message: str
    details: dict[str, Any] | None = None


@dataclass
class ConnectorContext:
    """What the core gives each connector instance."""
    secrets: SecretStore
    http: HttpFactory


class Connector(ABC):
    type: ClassVar[str]
    kind: ClassVar[str]  # tip | siem | edr | soar | sandbox | ...
    capabilities: ClassVar[frozenset[str]]
    secret_roles: ClassVar[tuple[str, ...]] = ()
    # True if the service is outside your network (cloud TIP). Internal IPs
    # and internal domains are never sent to external connectors.
    default_external: ClassVar[bool] = False

    class Settings(BaseModel):
        pass

    def __init__(self, instance_id: str, settings: dict[str, Any], secret_names: dict[str, str],
                 ctx: ConnectorContext):
        self.id = instance_id
        self.ctx = ctx
        self.secret_names = secret_names
        missing = [r for r in self.secret_roles if r not in secret_names]
        if missing:
            raise ConnectorConfigError(f"{instance_id}: missing secrets entries for {missing}")
        raw = dict(settings)
        self.external: bool = bool(raw.pop("external", self.default_external))
        try:
            self.settings = self.Settings(**raw)
        except ValidationError as e:
            raise ConnectorConfigError(f"{instance_id}: invalid settings: {e}") from e

    def secret(self, role: str) -> str:
        return self.ctx.secrets.get(self.secret_names[role])

    def has(self, capability: str) -> bool:
        return capability in self.capabilities

    @abstractmethod
    def health_check(self) -> HealthResult: ...

    def safe_health_check(self) -> HealthResult:
        try:
            return self.health_check()
        except (ConnectorError, EgressDenied) as e:
            return HealthResult(False, str(e))
        except httpx.TimeoutException:
            return HealthResult(False, "timed out")
        except httpx.HTTPError as e:
            return HealthResult(False, f"connection failed: {type(e).__name__}")
        except Exception as e:  # secrets missing etc.
            return HealthResult(False, str(e))


class TipLookup(ABC):
    """Capability tip.lookup: what does this source know about an observable?"""
    supported_types: ClassVar[frozenset[ObsType]]

    @abstractmethod
    def lookup(self, obs: Observable) -> list[IntelHit]: ...


class SiemSearch(ABC):
    """Capability siem.search. ``language`` tells the translator which
    backend to use (spl, aql, kql, ...)."""
    language: ClassVar[str]

    @abstractmethod
    def search(self, query: str, earliest: str, latest: str, limit: int) -> SearchResult: ...


class SiemAlerts(ABC):
    """Capability siem.alerts (also used by EDRs for edr.detections)."""

    @abstractmethod
    def list_alerts(self, since: datetime, limit: int, status: str | None = None) -> list[Alert]: ...

    @abstractmethod
    def get_alert(self, source_id: str) -> Alert: ...


class SiemUpdateAlert(ABC):
    """Capability siem.update_alert (write: only via the approval gate)."""
    # Normalised statuses the core uses; each connector maps them.
    STATUSES: ClassVar[tuple[str, ...]] = ("new", "in_progress", "pending", "resolved", "closed")

    @abstractmethod
    def update_alert(self, source_id: str, status: str | None, comment: str | None) -> str: ...


class EdrHosts(ABC):
    """Capability edr.host."""

    @abstractmethod
    def find_hosts(self, hostname: str | None = None, ip: str | None = None,
                   asset_id: str | None = None) -> list[Asset]: ...


class EdrResponse(ABC):
    """Capabilities edr.isolate / edr.release / edr.prevent (write)."""

    @abstractmethod
    def isolate(self, asset_id: str, duration_s: int) -> str: ...

    @abstractmethod
    def release(self, asset_id: str) -> str: ...

    @abstractmethod
    def prevent(self, hashes: list[str], asset_id: str | None) -> str: ...


class TipSighting(ABC):
    """Capability tip.add_sighting (write)."""

    @abstractmethod
    def add_sighting(self, obs: Observable, source: str) -> str: ...
