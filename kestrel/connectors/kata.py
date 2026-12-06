"""Kaspersky Anti Targeted Attack (KATA / KEDR) connector.

One instance per KATA Central Node. Run one per deployment (7.0, 7.1/7.5, 8.0).

- edr.detections: Detects API  GET /kata/scanner/v1/sensors/<external_system_id>/detects
- edr.host:       GET /kata/response_api/v1/<id>/sensors?host=&ip=&sensor_id=
- edr.isolate / edr.release (write): POST/DELETE /kata/response_api/v1/<id>/settings
                  ?sensor_id=..&settings_type=network_isolation
- edr.prevent (write): POST .../settings?sensor_id=<id|all>&settings_type=prevention

Auth: the external system is registered on the Central Node with a TLS client
certificate; <external_system_id> is its UUID. Keep the certificate and key in
a folder only your Windows account can read, and the key password (if any) in
the credential store.

IMPORTANT: Kaspersky's documentation states the EDR functional block was removed
from KATA 8.0. On instances with version >= 8 this connector offers detections
only (sandbox, IDS, URL reputation, YARA, AM); host lookup and response actions
are disabled. [TO VERIFY] with your 8.0 deployment and where its EDR moved.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
from pydantic import BaseModel, Field, field_validator

from kestrel.connectors._util import as_list, first, parse_time
from kestrel.connectors.base import (
    EDR_DETECTIONS, EDR_HOST, EDR_ISOLATE, EDR_PREVENT, EDR_RELEASE, Connector, ConnectorError,
    ConnectorUnavailable, EdrHosts, EdrResponse, HealthResult, SiemAlerts, raise_for_status,
)
from kestrel.models import Alert, Asset, Entities, Severity

_HEX = set("0123456789abcdef")


class KataConnector(Connector, SiemAlerts, EdrHosts, EdrResponse):
    type = "kata"
    kind = "edr"
    capabilities = frozenset({EDR_DETECTIONS, EDR_HOST, EDR_ISOLATE, EDR_RELEASE, EDR_PREVENT})
    secret_roles = ()

    class Settings(BaseModel):
        base_url: str  # https://kata-central-node:443
        version: str  # "7.0", "7.1", "7.5", "8.0" - required, decides features
        external_system_id: str
        client_cert: str  # path to PEM certificate
        client_key: str  # path to PEM private key
        key_password_secret: str | None = None
        verify_tls: bool = True
        ca_bundle: str | None = None
        timeout_s: float = 60.0
        detect_types: list[str] = Field(default_factory=list)  # empty = all technologies
        allow_response: bool = False  # isolation / prevention stay off until you enable them
        max_isolation_s: int = 86400

        @field_validator("version")
        @classmethod
        def _v(cls, v: str) -> str:
            try:
                float(str(v).split(".")[0])
            except ValueError as e:
                raise ValueError("version must look like 7.0, 7.1, 7.5 or 8.0") from e
            return str(v)

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        caps = {EDR_DETECTIONS}
        if self.has_edr:
            caps.add(EDR_HOST)
            if self.settings.allow_response:
                caps |= {EDR_ISOLATE, EDR_RELEASE, EDR_PREVENT}
        self.capabilities = frozenset(caps)

    @property
    def major(self) -> int:
        return int(str(self.settings.version).split(".")[0])

    @property
    def has_edr(self) -> bool:
        return self.major < 8

    def _client(self) -> httpx.Client:
        s = self.settings
        cert: tuple[str, str] | tuple[str, str, str] = (s.client_cert, s.client_key)
        if s.key_password_secret:
            cert = (s.client_cert, s.client_key, self.ctx.secrets.get(s.key_password_secret))
        return self.ctx.http.client(s.base_url.rstrip("/") + "/", verify_tls=s.verify_tls,
                                    timeout_s=s.timeout_s, ca_bundle=s.ca_bundle, cert=cert,
                                    headers={"Accept": "application/json"})

    def _call(self, method: str, path: str, **kw) -> Any:
        with self._client() as c:
            try:
                r = c.request(method, path, **kw)
            except httpx.TimeoutException as e:
                raise ConnectorUnavailable("kata: timed out") from e
        raise_for_status(r, "kata")
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            return {"text": r.text[:500]}

    @property
    def _ext(self) -> str:
        return self.settings.external_system_id

    def _require_edr(self) -> None:
        if not self.has_edr:
            raise ConnectorError(f"kata {self.settings.version}: no EDR functions in KATA 8.0+")

    def _require_response(self) -> None:
        self._require_edr()
        if not self.settings.allow_response:
            raise ConnectorError("kata: response actions are disabled (settings.allow_response)")

    # --- health ---------------------------------------------------------------
    def health_check(self) -> HealthResult:
        data = self._call("GET", f"kata/scanner/v1/sensors/{self._ext}/detects", params={"limit": 1})
        features = "detections + EDR" if self.has_edr else "detections only (no EDR in 8.0+)"
        resp = ", response actions ON" if self.has_edr and self.settings.allow_response else ""
        return HealthResult(True, f"KATA {self.settings.version}: {features}{resp}",
                            {"sample": bool(data)})

    # --- detections -----------------------------------------------------------
    def _alert(self, d: dict[str, Any]) -> Alert:
        obj = d.get("object") if isinstance(d.get("object"), dict) else {}
        det = d.get("detection") if isinstance(d.get("detection"), dict) else {}
        details = d.get("details") if isinstance(d.get("details"), dict) else {}
        hashes = [h for h in (as_list(first(obj, "sha256", "md5")) + as_list(first(details, "sha256", "md5")))
                  if set(h.lower()) <= _HEX]
        ent = Entities(
            hosts=as_list(first(obj, "hostName", "host", "hostname") or first(details, "hostName", "host")),
            ips=as_list(first(obj, "ip", "hostIp") or first(details, "ip", "srcIp", "dstIp")),
            hashes=hashes, urls=as_list(first(obj, "url") or first(details, "url")),
            users=as_list(first(d, "mailFrom")) + as_list(first(d, "rcptTo")),
        )
        tech = str(d.get("technology") or "")
        name = first(det, "name", "detectName", "verdict") or first(d, "detection") or tech
        return Alert(
            source=self.type, instance=self.id, source_id=str(d.get("alertID") or d.get("alertId") or ""),
            title=f"[{tech}] {name}" if tech else str(name),
            severity=Severity.parse(d.get("importance")),
            created_at=parse_time(d.get("eventTimeStamp") or d.get("detectTimestamp")),
            rule_name=tech or None,
            description=f"{d.get('objectType', '?')} from {d.get('objectSource', '?')}",
            entities=ent, raw=d,
        )

    def list_alerts(self, since: datetime, limit: int, status: str | None = None) -> list[Alert]:
        params: list[tuple[str, Any]] = [("limit", max(1, min(int(limit), 10000)))]
        params += [("detect_type", t) for t in self.settings.detect_types]
        data = self._call("GET", f"kata/scanner/v1/sensors/{self._ext}/detects", params=params)
        rows = data if isinstance(data, list) else (
            data.get("alerts") or data.get("detects") or data.get("items") or [])
        alerts = [self._alert(r) for r in rows if isinstance(r, dict)]
        # The API returns the last 3 hours by default; filter to `since` locally.
        return [a for a in alerts if a.created_at is None or a.created_at >= since]

    def get_alert(self, source_id: str) -> Alert:
        for a in self.list_alerts(datetime(1970, 1, 1, tzinfo=timezone.utc), 10000):
            if a.source_id == source_id:
                return a
        raise ConnectorError(f"kata: alert {source_id} not in recent detections (last 3h window)")

    # --- hosts ------------------------------------------------------------------
    def find_hosts(self, hostname: str | None = None, ip: str | None = None,
                   asset_id: str | None = None) -> list[Asset]:
        self._require_edr()
        params = {k: v for k, v in {"host": hostname, "ip": ip, "sensor_id": asset_id}.items() if v}
        data = self._call("GET", f"kata/response_api/v1/{self._ext}/sensors", params=params)
        rows = data if isinstance(data, list) else (data.get("sensors") or data.get("Sensors") or [])
        out = []
        for s in rows:
            if not isinstance(s, dict):
                continue
            out.append(Asset(
                instance=self.id, asset_id=str(s.get("sensorId")), hostname=s.get("hostName") or s.get("host"),
                ips=as_list(s.get("hostIp")), os=s.get("osName"), agent_version=s.get("version"),
                last_seen=parse_time(s.get("lastAccessTimestamp")),
                capabilities=as_list(s.get("capabilities")), raw=s,
            ))
        return out

    # --- response (write; only called by the approval gate) -------------------------
    def isolate(self, asset_id: str, duration_s: int) -> str:
        self._require_response()
        duration_s = max(60, min(int(duration_s), self.settings.max_isolation_s))
        self._call("POST", f"kata/response_api/v1/{self._ext}/settings",
                   params={"sensor_id": asset_id, "settings_type": "network_isolation"},
                   json={"settings": {"autoTurnoffTimeoutInSec": duration_s}})
        return f"isolation enabled on sensor {asset_id} for {duration_s}s"

    def release(self, asset_id: str) -> str:
        self._require_response()
        self._call("DELETE", f"kata/response_api/v1/{self._ext}/settings",
                   params={"sensor_id": asset_id, "settings_type": "network_isolation"})
        return f"isolation disabled on sensor {asset_id}"

    def prevent(self, hashes: list[str], asset_id: str | None) -> str:
        self._require_response()
        objs = []
        for h in hashes:
            h = h.lower()
            if set(h) - _HEX or len(h) not in (32, 64):
                raise ConnectorError(f"kata: prevention needs MD5 or SHA256, got {h!r}")
            objs.append({"file": {"sha256" if len(h) == 64 else "md5": h}})
        self._call("POST", f"kata/response_api/v1/{self._ext}/settings",
                   params={"sensor_id": asset_id or "all", "settings_type": "prevention"},
                   json={"settings": {"objects": objs}})
        return f"prevention rule for {len(objs)} hash(es) on {asset_id or 'all hosts'}"
