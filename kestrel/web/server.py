"""Kestrel web UI: a local web app served by Kestrel itself.

Security model (it's a security tool, so the UI is locked down too):
- Listens on 127.0.0.1 by default. A random access token is generated at
  start and printed in the URL; every API call must send it.
- Host header is checked (blocks DNS-rebinding from malicious web pages).
- No CORS, strict Content-Security-Policy, no third-party assets: the page
  loads nothing from the internet.
- The browser renders all tool/alert data as text, never as HTML.
- Approving an action needs the analyst's name and the target typed again.
"""
from __future__ import annotations

import hmac
import json
import queue
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from kestrel.actions import ActionError
from kestrel.agent.core import Agent, route
from kestrel.agent.shaping import alert_brief, ioc_brief, search_brief
from kestrel.cases import CaseError
from kestrel.connectors._util import parse_time
from kestrel.connectors.base import (
    EDR_DETECTIONS, SIEM_ALERTS, SIEM_SEARCH, ConnectorError, SiemAlerts, SiemSearch,
)
from kestrel.hunt import HuntError, HuntLibrary, translate
from kestrel.ioc import IocError, extract
from kestrel.llm import LLMError
from kestrel.net import EgressDenied

STATIC = Path(__file__).parent / "static"
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


# --- request bodies -------------------------------------------------------------------
class EnrichBody(BaseModel):
    text: str = Field(max_length=200_000)
    no_cache: bool = False


class TranslateBody(BaseModel):
    rule_yaml: str = Field(max_length=100_000)
    languages: list[str] | None = None


class SearchBody(BaseModel):
    instance: str
    query: str = Field(max_length=50_000)
    earliest: str = "-24h"
    latest: str = "now"
    limit: int = Field(default=200, ge=1, le=5000)
    case_id: str | None = None


class CaseBody(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    severity: str = "medium"


class StatusBody(BaseModel):
    status: str


class TimelineBody(BaseModel):
    description: str = Field(min_length=1, max_length=4000)
    time: str | None = None
    source_ref: str | None = None


class NoteBody(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    text: str = Field(max_length=100_000)


class LinkBody(BaseModel):
    kind: str
    ref: str = Field(min_length=1, max_length=2000)
    label: str | None = None


class ApproveBody(BaseModel):
    analyst: str = Field(min_length=2, max_length=100)
    confirm_target: str


class RejectBody(BaseModel):
    analyst: str = Field(min_length=2, max_length=100)
    note: str = ""


class SessionBody(BaseModel):
    mode: str | None = None
    case_id: str | None = None


class MessageBody(BaseModel):
    text: str = Field(min_length=1, max_length=50_000)


class ConfirmBody(BaseModel):
    call_id: str
    allow: bool


# --- agent sessions (in memory, one analyst at a time per session) ----------------------
class AgentSession:
    def __init__(self, app, mode: str | None, case_id: str | None):
        self.id = uuid.uuid4().hex
        self.app = app
        self.mode = mode
        self.case_id = case_id
        self.agent: Agent | None = None
        self.lock = threading.Lock()
        self.events: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self.pending: dict[str, tuple[threading.Event, list[bool]]] = {}
        self.history: list[dict[str, Any]] = []
        self.created = datetime.now(timezone.utc)

    def _confirm(self, tool: str, args: dict[str, Any]) -> bool:
        cid = uuid.uuid4().hex[:12]
        ev, answer = threading.Event(), [False]
        self.pending[cid] = (ev, answer)
        self.events.put({"type": "confirm", "call_id": cid, "tool": tool, "args": args})
        ev.wait(timeout=600)  # 10 minutes to decide; no answer = declined
        self.pending.pop(cid, None)
        return answer[0]

    def answer(self, call_id: str, allow: bool) -> None:
        if call_id not in self.pending:
            raise HTTPException(404, "that confirmation is no longer waiting")
        ev, answer = self.pending[call_id]
        answer[0] = allow
        ev.set()

    def run(self, text: str) -> None:
        try:
            if self.agent is None:
                llm = self.app.llm()
                mode = self.mode or route(llm, text, self.app.cfg.llm.fast_model)
                self.agent = Agent(self.app, llm, mode, case_id=self.case_id, confirm=self._confirm,
                                   on_event=self.events.put)
                self.events.put({"type": "mode", "mode": mode, "model": self.agent.model})
            res = self.agent.ask(text)
            self.case_id = res.case_id
            self.history.append({"role": "user", "text": text})
            self.history.append({"role": "kestrel", "text": res.answer, "steps": len(res.steps)})
            self.events.put({"type": "answer", "text": res.answer, "case_id": res.case_id,
                             "stopped": res.stopped_reason,
                             "proposed": sum(1 for s in res.steps if s.tool == "propose_action" and s.ok)})
        except (LLMError, ConnectorError, EgressDenied) as e:
            self.events.put({"type": "error", "text": str(e)})
        except Exception as e:  # keep the stream alive with a readable message
            self.events.put({"type": "error", "text": f"{type(e).__name__}: {e}"})
        finally:
            self.events.put(None)


def create_app(kapp, token: str | None = None, allowed_hosts: list[str] | None = None) -> FastAPI:
    token = token or secrets.token_urlsafe(24)
    hosts = set(allowed_hosts or ["127.0.0.1", "localhost"])
    sessions: dict[str, AgentSession] = {}
    api = FastAPI(title="Kestrel", docs_url=None, redoc_url=None, openapi_url=None)
    api.state.token = token

    @api.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in hosts:
            return PlainTextResponse("Host not allowed", status_code=403)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def auth(request: Request) -> None:
        sent = request.headers.get("authorization", "")
        if not hmac.compare_digest(sent, f"Bearer {token}"):
            raise HTTPException(401, "Missing or wrong access token. Open the link Kestrel printed at start.")

    def who() -> str:
        return "analyst-ui"

    @api.exception_handler(ConnectorError)
    @api.exception_handler(CaseError)
    @api.exception_handler(ActionError)
    @api.exception_handler(HuntError)
    @api.exception_handler(EgressDenied)
    @api.exception_handler(IocError)
    async def known_errors(request: Request, exc: Exception):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    A = [Depends(auth)]

    # --- static --------------------------------------------------------------------
    @api.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    api.mount("/static", StaticFiles(directory=STATIC), name="static")

    # --- status ---------------------------------------------------------------------
    @api.get("/api/status", dependencies=A)
    def status():
        reg = kapp.registry
        return {
            "connectors": [{"id": c.id, "type": c.type, "kind": c.kind, "external": c.external,
                            "capabilities": sorted(c.capabilities),
                            "language": getattr(c, "language", None)} for c in reg.instances.values()],
            "connector_errors": reg.errors,
            "llm": {"enabled": kapp.cfg.llm.enabled, "base_url": kapp.cfg.llm.base_url,
                    "reasoning_model": kapp.cfg.llm.reasoning_model, "fast_model": kapp.cfg.llm.fast_model},
            "pending_actions": len(kapp.actions().pending()),
            "open_cases": len([c for c in kapp.cases().list() if c["status"] != "closed"]),
            "confirm_searches": kapp.cfg.agent.confirm_searches,
        }

    @api.post("/api/connectors/test", dependencies=A)
    def test_connectors():
        out = {}
        for cid, c in kapp.registry.instances.items():
            r = c.safe_health_check()
            out[cid] = {"ok": r.ok, "message": r.message}
        kapp.audit.append(who(), "connector.health_check", None, {k: v["ok"] for k, v in out.items()})
        return out

    @api.get("/api/llm", dependencies=A)
    def llm_status():
        if not kapp.cfg.llm.enabled:
            return {"ok": False, "message": "AI model is off (llm.enabled: false)"}
        try:
            return {"ok": True, "models": kapp.llm().models()}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    # --- alerts -----------------------------------------------------------------------
    @api.get("/api/alerts", dependencies=A)
    def alerts(hours: int = 24, limit: int = 50):
        since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(hours, 24 * 30)))
        out, errors = [], {}
        conns = kapp.registry.with_capability(SIEM_ALERTS) + kapp.registry.with_capability(EDR_DETECTIONS)
        for c in {c.id: c for c in conns}.values():
            try:
                assert isinstance(c, SiemAlerts)
                out += [alert_brief(a) for a in c.list_alerts(since, max(1, min(limit, 500)))]
            except (ConnectorError, EgressDenied) as e:
                errors[c.id] = str(e)
        out.sort(key=lambda a: a.get("created_at") or "", reverse=True)
        return {"alerts": out, "errors": errors}

    @api.get("/api/alerts/{instance}/{alert_id}", dependencies=A)
    def alert(instance: str, alert_id: str):
        c = kapp.registry.get(instance)
        if not isinstance(c, SiemAlerts):
            raise HTTPException(400, f"{instance} has no alerts")
        a = c.get_alert(alert_id)
        return alert_brief(a) | {"raw": a.raw}

    # --- intel ------------------------------------------------------------------------
    @api.post("/api/enrich", dependencies=A)
    def enrich(body: EnrichBody):
        obs = list(dict.fromkeys(extract(body.text)))[:200]
        if not obs:
            return {"results": [], "message": "No indicators found in that text."}
        res = kapp.enricher().enrich(obs, use_cache=not body.no_cache, actor=who())
        return {"results": [ioc_brief(r) | {"hits": [h.model_dump(mode="json", exclude={"raw"}) for h in r.hits]}
                            for r in res]}

    # --- hunting ----------------------------------------------------------------------
    lib = HuntLibrary(kapp.cfg.path(Path("rules/sigma")))

    @api.get("/api/hunts", dependencies=A)
    def hunts():
        return [{"id": h.id, "title": h.title, "level": h.level, "tags": h.tags,
                 "description": h.description} for h in lib.list()]

    @api.get("/api/hunts/{rule_id}", dependencies=A)
    def hunt(rule_id: str):
        return {"rule_yaml": lib.get(rule_id)}

    @api.post("/api/translate", dependencies=A)
    def do_translate(body: TranslateBody):
        targets = {c.id: getattr(c, "language", None) for c in kapp.registry.with_capability(SIEM_SEARCH)}
        langs = body.languages or sorted({v for v in targets.values() if v}) or ["spl", "aql"]
        out = {}
        for lang in langs:
            mapping = None
            for cid, l in targets.items():
                p = kapp.cfg.path(Path("config/field_mappings")) / f"{cid}.yml"
                if l == lang and p.exists():
                    mapping = p
            try:
                out[lang] = {"queries": translate(body.rule_yaml, lang, mapping)}
            except HuntError as e:
                out[lang] = {"error": str(e)}
        return {"results": out, "instances": targets}

    @api.post("/api/search", dependencies=A)
    def search(body: SearchBody):
        c = kapp.registry.get(body.instance)
        if not isinstance(c, SiemSearch):
            raise HTTPException(400, f"{body.instance} cannot search")
        res = c.search(body.query, body.earliest, body.latest, body.limit)
        kapp.audit.append(who(), "siem.search", body.instance, {"query": res.query[:1000]})
        if body.case_id:
            kapp.cases().add_evidence(body.case_id, "query", f"{body.instance} search",
                                      content=res.query, actor=who())
        brief = search_brief(res, sample=0)
        brief["events"] = [e.model_dump(mode="json") for e in res.events]
        return brief

    # --- cases ------------------------------------------------------------------------
    @api.get("/api/cases", dependencies=A)
    def cases_list(status: str | None = None):
        return kapp.cases().list(status)

    @api.post("/api/cases", dependencies=A)
    def case_new(body: CaseBody):
        return {"id": kapp.cases().create(body.title, body.severity, actor=who())}

    @api.get("/api/cases/{cid}", dependencies=A)
    def case_get(cid: str):
        return kapp.cases().get(cid)

    @api.post("/api/cases/{cid}/status", dependencies=A)
    def case_status(cid: str, body: StatusBody):
        kapp.cases().set_status(cid, body.status, actor=who())
        return {"ok": True}

    @api.post("/api/cases/{cid}/timeline", dependencies=A)
    def case_timeline(cid: str, body: TimelineBody):
        kapp.cases().add_timeline(cid, parse_time(body.time) if body.time else None, body.description,
                                  body.source_ref, actor=who())
        return {"ok": True}

    @api.post("/api/cases/{cid}/notes", dependencies=A)
    def case_note(cid: str, body: NoteBody):
        return {"id": kapp.cases().add_evidence(cid, "note", body.title, content=body.text, actor=who())}

    @api.post("/api/cases/{cid}/links", dependencies=A)
    def case_link(cid: str, body: LinkBody):
        return {"linked": kapp.cases().link(cid, body.kind, body.ref, body.label, actor=who())}

    @api.get("/api/cases/{cid}/report", dependencies=A)
    def case_report(cid: str):
        path = kapp.cases().write_report(cid)
        return PlainTextResponse(path.read_text(encoding="utf-8"), media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="{cid}-report.md"'})

    # --- approvals --------------------------------------------------------------------
    @api.get("/api/actions", dependencies=A)
    def actions_list():
        return kapp.actions().pending()

    @api.post("/api/actions/{aid}/approve", dependencies=A)
    def action_approve(aid: int, body: ApproveBody):
        gate = kapp.actions()
        a = gate.get(aid)
        if body.confirm_target.strip() != a["target"]:
            raise HTTPException(400, "The target you typed doesn't match. Nothing was run.")
        result = gate.approve_and_execute(aid, body.analyst.strip())
        return {"result": result, "action": gate.get(aid)}

    @api.post("/api/actions/{aid}/reject", dependencies=A)
    def action_reject(aid: int, body: RejectBody):
        kapp.actions().reject(aid, body.analyst.strip(), body.note)
        return {"ok": True}

    # --- agent ------------------------------------------------------------------------
    @api.post("/api/agent/sessions", dependencies=A)
    def session_new(body: SessionBody):
        if not kapp.cfg.llm.enabled:
            raise HTTPException(409, "The AI model is off. Set llm.enabled and llm.base_url in config/kestrel.yaml.")
        if body.mode and body.mode not in ("triage", "ir", "hunt", "cti"):
            raise HTTPException(400, "mode must be triage, ir, hunt or cti")
        s = AgentSession(kapp, body.mode, body.case_id)
        sessions[s.id] = s
        return {"id": s.id}

    def _session(sid: str) -> AgentSession:
        if sid not in sessions:
            raise HTTPException(404, "Chat session not found. Start a new one.")
        return sessions[sid]

    @api.post("/api/agent/sessions/{sid}/messages", dependencies=A)
    def session_message(sid: str, body: MessageBody):
        s = _session(sid)
        if not s.lock.acquire(blocking=False):
            raise HTTPException(409, "Kestrel is still working on the last message.")
        threading.Thread(target=s.run, args=(body.text,), daemon=True).start()

        def stream():
            try:
                while True:
                    ev = s.events.get()
                    if ev is None:
                        break
                    yield json.dumps(ev, default=str) + "\n"
            finally:
                s.lock.release()
        return StreamingResponse(stream(), media_type="application/x-ndjson")

    @api.post("/api/agent/sessions/{sid}/confirm", dependencies=A)
    def session_confirm(sid: str, body: ConfirmBody):
        _session(sid).answer(body.call_id, body.allow)
        kapp.audit.append(who(), "agent.confirm", body.call_id, {"allow": body.allow})
        return {"ok": True}

    @api.get("/api/audit/verify", dependencies=A)
    def audit_verify():
        ok, n, msg = kapp.audit.verify()
        return {"ok": ok, "rows": n, "message": msg}

    return api
