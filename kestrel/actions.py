"""Approval gate for anything that changes the world.

The agent can only PROPOSE an action. A human approves it from the CLI
(`kestrel actions approve <id>`), and only then is it executed, once. Every
step is audit-logged. Proposals expire (default 24h) so stale ones can't be
approved by mistake later.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, update

from kestrel.audit import AuditLog
from kestrel.connectors.base import (
    EDR_ISOLATE, EDR_PREVENT, EDR_RELEASE, SIEM_UPDATE_ALERT, TIP_ADD_SIGHTING, WRITE_CAPABILITIES,
    ConnectorError, EdrResponse, SiemUpdateAlert, TipSighting,
)
from kestrel.connectors.registry import Registry
from kestrel.ioc import IocError, parse
from kestrel.net import EgressDenied
from kestrel.storage import Storage, actions

SUPPORTED = {EDR_ISOLATE, EDR_RELEASE, EDR_PREVENT, SIEM_UPDATE_ALERT, TIP_ADD_SIGHTING}


class ActionError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class ActionGate:
    def __init__(self, storage: Storage, audit: AuditLog, registry: Registry, ttl_hours: float = 24):
        self.s = storage
        self.audit = audit
        self.registry = registry
        self.ttl = timedelta(hours=ttl_hours)

    def _validate(self, capability: str, instance: str, target: str, params: dict[str, Any]) -> None:
        if capability not in WRITE_CAPABILITIES or capability not in SUPPORTED:
            raise ActionError(f"'{capability}' is not a supported response action ({sorted(SUPPORTED)})")
        conn = self.registry.get(instance)
        if not conn.has(capability):
            raise ActionError(f"{instance} cannot do {capability} (disabled in its settings or not supported)")
        if not target:
            raise ActionError("target is required")
        if capability == EDR_PREVENT and not params.get("hashes"):
            raise ActionError("edr.prevent needs params.hashes")
        if capability == SIEM_UPDATE_ALERT and not (params.get("status") or params.get("comment")):
            raise ActionError("siem.update_alert needs params.status or params.comment")
        if capability == TIP_ADD_SIGHTING:
            try:
                parse(target)
            except IocError as e:
                raise ActionError(str(e)) from e

    def propose(self, capability: str, instance: str, target: str, params: dict[str, Any] | None,
                reason: str, case_id: str | None = None, actor: str = "kestrel") -> int:
        params = params or {}
        self._validate(capability, instance, target, params)
        now = _now()
        with self.s.engine.begin() as c:
            aid = c.execute(actions.insert().values(
                case_id=case_id, capability=capability, instance=instance, target=target, params=params,
                reason=reason[:2000], proposed_by=actor, proposed_at=now, expires_at=now + self.ttl,
                status="proposed")).inserted_primary_key[0]
        self.audit.append(actor, "action.propose", f"{capability}:{instance}:{target}",
                          {"id": aid, "params": params, "reason": reason[:500], "case": case_id})
        return int(aid)

    def get(self, aid: int) -> dict[str, Any]:
        with self.s.engine.connect() as c:
            row = c.execute(select(actions).where(actions.c.id == aid)).mappings().first()
        if not row:
            raise ActionError(f"no action {aid}")
        return dict(row)

    def pending(self) -> list[dict[str, Any]]:
        self._expire()
        with self.s.engine.connect() as c:
            return [dict(r) for r in c.execute(
                select(actions).where(actions.c.status == "proposed").order_by(actions.c.id)).mappings()]

    def _expire(self) -> None:
        with self.s.engine.begin() as c:
            for r in c.execute(select(actions.c.id, actions.c.expires_at).where(actions.c.status == "proposed")):
                if _utc(r.expires_at) <= _now():
                    c.execute(update(actions).where(actions.c.id == r.id).values(status="expired"))

    def _transition(self, aid: int, frm: str, to: str, **values) -> None:
        with self.s.engine.begin() as c:
            res = c.execute(update(actions).where(actions.c.id == aid, actions.c.status == frm)
                            .values(status=to, **values))
            if res.rowcount != 1:
                raise ActionError(f"action {aid} is not '{frm}' any more")

    def reject(self, aid: int, analyst: str, note: str = "") -> None:
        self._expire()
        self._transition(aid, "proposed", "rejected", decided_by=analyst, decided_at=_now(), result=note or None)
        self.audit.append(analyst, "action.reject", str(aid), {"note": note})

    def approve_and_execute(self, aid: int, analyst: str) -> str:
        """Human-only entry point. Never exposed as an agent tool."""
        if not analyst or analyst.lower() == "kestrel":
            raise ActionError("approval must name a human analyst")
        self._expire()
        a = self.get(aid)
        self._transition(aid, "proposed", "approved", decided_by=analyst, decided_at=_now())
        self.audit.append(analyst, "action.approve", str(aid),
                          {"capability": a["capability"], "instance": a["instance"], "target": a["target"]})
        try:
            result = self._execute(a)
            status = "done"
        except (ConnectorError, EgressDenied, ActionError) as e:
            result, status = f"failed: {e}", "failed"
        self._transition(aid, "approved", status, result=result[:2000])
        self.audit.append(analyst, f"action.{status}", str(aid), {"result": result[:500]})
        return result

    def _execute(self, a: dict[str, Any]) -> str:
        conn = self.registry.get(a["instance"])
        cap, target, p = a["capability"], a["target"], a["params"] or {}
        if not conn.has(cap):
            raise ActionError(f"{a['instance']} can no longer do {cap}")
        if cap == EDR_ISOLATE:
            assert isinstance(conn, EdrResponse)
            return conn.isolate(target, int(p.get("duration_s", 3600)))
        if cap == EDR_RELEASE:
            assert isinstance(conn, EdrResponse)
            return conn.release(target)
        if cap == EDR_PREVENT:
            assert isinstance(conn, EdrResponse)
            return conn.prevent(list(p["hashes"]), None if target == "all" else target)
        if cap == SIEM_UPDATE_ALERT:
            assert isinstance(conn, SiemUpdateAlert)
            return conn.update_alert(target, p.get("status"), p.get("comment"))
        if cap == TIP_ADD_SIGHTING:
            assert isinstance(conn, TipSighting)
            return conn.add_sighting(parse(target), str(p.get("source") or "kestrel"))
        raise ActionError(f"no executor for {cap}")
