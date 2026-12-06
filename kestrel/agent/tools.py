"""Vendor-neutral tools the agent can call.

Each tool: JSON schema (validated before running), which modes see it, and
whether it needs the analyst to confirm before running (searches, by default).
No tool can execute a change: propose_action only records a proposal.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from kestrel.agent.shaping import alert_brief, ioc_brief, search_brief
from kestrel.connectors.base import (
    EDR_DETECTIONS, EDR_HOST, SIEM_ALERTS, SIEM_SEARCH, ConnectorError, EdrHosts, SiemAlerts, SiemSearch,
)
from kestrel.hunt import HuntError, HuntLibrary, translate
from kestrel.ioc import IocError, extract, parse
from kestrel.net import EgressDenied

if TYPE_CHECKING:
    from kestrel.app import App

ALL_MODES = frozenset({"triage", "ir", "hunt", "cti"})


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., Any]
    modes: frozenset[str] = ALL_MODES
    confirm: bool = False  # ask the analyst before running

    def schema(self) -> dict[str, Any]:
        return {"type": "function", "function": {
            "name": self.name, "description": self.description, "parameters": self.parameters}}


def _obj(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


S = {"type": "string"}
I = {"type": "integer"}
SL = {"type": "array", "items": {"type": "string"}}


@dataclass
class ToolContext:
    app: "App"
    case_id: str | None = None
    notes: list[str] = field(default_factory=list)


def build_tools(ctx: ToolContext) -> list[Tool]:
    app = ctx.app
    reg = app.registry
    cfg = app.cfg
    lib = HuntLibrary(cfg.path(Path("rules/sigma")))

    def _fan(capability: str, instances: list[str] | None, fn: Callable[[Any], Any]) -> dict[str, Any]:
        conns = reg.with_capability(capability, instances)
        if not conns:
            return {"error": f"no connector with {capability}" + (f" among {instances}" if instances else "")}
        out: dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=min(8, len(conns))) as pool:
            futs = {c.id: pool.submit(fn, c) for c in conns}
            for cid, f in futs.items():
                try:
                    out[cid] = f.result()
                except (ConnectorError, EgressDenied) as e:
                    out[cid] = {"error": str(e)}
        return out

    # --- generic ------------------------------------------------------------
    def list_connectors() -> Any:
        return [{"id": c.id, "type": c.type, "kind": c.kind, "capabilities": sorted(c.capabilities),
                 "query_language": getattr(c, "language", None)} for c in reg.instances.values()]

    def extract_iocs(text: str) -> Any:
        return [str(o) for o in extract(text)][:200]

    def lookup_iocs(indicators: list[str], sources: list[str] | None = None) -> Any:
        obs, bad = [], []
        for v in indicators[:50]:
            try:
                obs.append(parse(v))
            except IocError:
                bad.append(v)
        res = app.enricher().enrich(obs, only=sources, actor="kestrel") if obs else []
        return {"results": [ioc_brief(r) for r in res], "unrecognised": bad}

    # --- SIEM -----------------------------------------------------------------
    def search_events(query: str, instance: str, earliest: str = "-24h", latest: str = "now",
                      limit: int = 200) -> Any:
        conn = reg.get(instance)
        if not isinstance(conn, SiemSearch) or not conn.has(SIEM_SEARCH):
            return {"error": f"{instance} cannot search"}
        limit = max(1, min(int(limit), cfg.agent.max_search_results))
        res = conn.search(query, earliest, latest, limit)
        if ctx.case_id:
            app.cases().add_evidence(ctx.case_id, "query", f"{instance} search",
                                     content=f"{res.query}\n\n{earliest}..{latest}: {len(res.events)} rows",
                                     actor="kestrel")
        return search_brief(res)

    def translate_sigma(rule_yaml: str, languages: list[str] | None = None) -> Any:
        langs = languages or sorted({getattr(c, "language", None) for c in reg.with_capability(SIEM_SEARCH)} - {None})
        out: dict[str, Any] = {}
        for lang in langs:
            mapping = None
            for c in reg.with_capability(SIEM_SEARCH):
                if getattr(c, "language", None) == lang:
                    p = cfg.path(Path("config/field_mappings")) / f"{c.id}.yml"
                    if p.exists():
                        mapping = p
            try:
                out[lang] = translate(rule_yaml, lang, mapping)
            except HuntError as e:
                out[lang] = {"error": str(e)}
        targets = {c.id: getattr(c, "language", None) for c in reg.with_capability(SIEM_SEARCH)}
        return {"queries": out, "search_instances": targets}

    def list_hunts() -> Any:
        return [{"id": h.id, "title": h.title, "level": h.level, "tags": h.tags} for h in lib.list()]

    def get_hunt(rule_id: str) -> Any:
        return {"rule_yaml": lib.get(rule_id)}

    def list_alerts(since_hours: int = 24, instances: list[str] | None = None, limit: int = 20,
                    status: str | None = None) -> Any:
        since = datetime.now(timezone.utc) - timedelta(hours=max(1, min(int(since_hours), 24 * 30)))
        limit = max(1, min(int(limit), 100))

        def one(c):
            assert isinstance(c, SiemAlerts)
            return [alert_brief(a) for a in c.list_alerts(since, limit, status)]
        out = _fan(SIEM_ALERTS, instances, one)
        edr = _fan(EDR_DETECTIONS, instances, one)
        if "error" not in edr:
            out.update(edr)
        return out

    def get_alert(instance: str, alert_id: str) -> Any:
        conn = reg.get(instance)
        if not isinstance(conn, SiemAlerts):
            return {"error": f"{instance} has no alerts"}
        return alert_brief(conn.get_alert(alert_id))

    def find_host(hostname: str | None = None, ip: str | None = None) -> Any:
        if not hostname and not ip:
            return {"error": "give hostname or ip"}

        def one(c):
            assert isinstance(c, EdrHosts)
            return [a.model_dump(mode="json", exclude={"raw"}) for a in c.find_hosts(hostname=hostname, ip=ip)]
        return _fan(EDR_HOST, None, one)

    # --- cases ------------------------------------------------------------------
    def _case(case_id: str | None) -> str:
        cid = case_id or ctx.case_id
        if not cid:
            raise ConnectorError("no case id: create a case first or pass case_id")
        return cid

    def case_create(title: str, severity: str = "medium") -> Any:
        cid = app.cases().create(title, severity, actor="kestrel")
        ctx.case_id = cid
        return {"case_id": cid}

    def case_get(case_id: str | None = None) -> Any:
        k = app.cases().get(_case(case_id))
        return {"id": k["id"], "title": k["title"], "status": k["status"], "severity": k["severity"],
                "summary": k.get("summary"), "links": [(l["kind"], l["ref"]) for l in k["links"]],
                "timeline": [(str(t["ts"]), t["description"]) for t in k["timeline"]][-30:],
                "actions": [(a["id"], a["capability"], a["target"], a["status"]) for a in k["actions"]]}

    def case_link(kind: str, ref: str, label: str | None = None, case_id: str | None = None) -> Any:
        added = app.cases().link(_case(case_id), kind, ref, label, actor="kestrel")
        return {"linked": added}

    def case_add_timeline(description: str, time: str | None = None, source_ref: str | None = None,
                          case_id: str | None = None) -> Any:
        from kestrel.connectors._util import parse_time
        app.cases().add_timeline(_case(case_id), parse_time(time) if time else None, description,
                                 source_ref, actor="kestrel")
        return {"ok": True}

    def case_add_note(title: str, text: str, case_id: str | None = None) -> Any:
        eid = app.cases().add_evidence(_case(case_id), "note", title, content=text, actor="kestrel")
        return {"evidence_id": eid}

    def case_set_summary(summary: str, case_id: str | None = None) -> Any:
        app.cases().set_summary(_case(case_id), summary, actor="kestrel")
        return {"ok": True}

    def propose_action(capability: str, instance: str, target: str, reason: str,
                       params: dict[str, Any] | None = None, case_id: str | None = None) -> Any:
        aid = app.actions().propose(capability, instance, target, params or {}, reason,
                                    case_id=case_id or ctx.case_id, actor="kestrel")
        return {"proposed_action_id": aid, "status": "waiting for analyst approval",
                "note": "Not executed. The analyst must run: kestrel actions approve " + str(aid)}

    case_modes = frozenset({"ir", "triage"})
    return [
        Tool("list_connectors", "List connected security tools, their capabilities and query languages.",
             _obj({}), list_connectors),
        Tool("extract_iocs", "Extract indicators (IPs, domains, URLs, hashes, emails) from text. Handles defanged values.",
             _obj({"text": S}, ["text"]), extract_iocs),
        Tool("lookup_iocs", "Look up indicators in all threat-intel sources; returns merged verdict, score, actors, techniques.",
             _obj({"indicators": SL, "sources": SL}, ["indicators"]), lookup_iocs),
        Tool("search_events",
             "Run a query on one SIEM instance. Query must be in that instance's language (spl for Splunk, aql for QRadar). "
             "Time: earliest like -24h, -7d or ISO time; latest 'now' or ISO time.",
             _obj({"query": S, "instance": S, "earliest": S, "latest": S, "limit": I}, ["query", "instance"]),
             search_events, frozenset({"triage", "ir", "hunt"}), confirm=cfg.agent.confirm_searches),
        Tool("translate_sigma", "Validate a Sigma rule and translate it to the query languages of the connected SIEMs.",
             _obj({"rule_yaml": S, "languages": SL}, ["rule_yaml"]), translate_sigma, frozenset({"hunt"})),
        Tool("list_hunts", "List hunt rules in the analyst's Sigma library.", _obj({}), list_hunts, frozenset({"hunt"})),
        Tool("get_hunt", "Get a Sigma rule from the library by id.", _obj({"rule_id": S}, ["rule_id"]),
             get_hunt, frozenset({"hunt"})),
        Tool("list_alerts", "List recent alerts/offenses/detections from SIEMs and EDRs.",
             _obj({"since_hours": I, "instances": SL, "limit": I, "status": S}), list_alerts, case_modes),
        Tool("get_alert", "Get one alert by connector instance and alert id.",
             _obj({"instance": S, "alert_id": S}, ["instance", "alert_id"]), get_alert, case_modes),
        Tool("find_host", "Find a host in the EDRs by hostname or IP (agent status, OS, ids for response actions).",
             _obj({"hostname": S, "ip": S}), find_host, case_modes),
        Tool("case_create", "Open a new incident case.",
             _obj({"title": S, "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]}}, ["title"]),
             case_create, case_modes),
        Tool("case_get", "Read the current case.", _obj({"case_id": S}), case_get, frozenset({"ir"})),
        Tool("case_link", "Link an alert (instance:id), indicator (type:value) or asset to the case.",
             _obj({"kind": {"type": "string", "enum": ["alert", "observable", "asset"]}, "ref": S, "label": S,
                   "case_id": S}, ["kind", "ref"]), case_link, frozenset({"ir", "triage", "cti"})),
        Tool("case_add_timeline", "Add a timeline entry. time = when it happened (ISO), from the data.",
             _obj({"description": S, "time": S, "source_ref": S, "case_id": S}, ["description"]),
             case_add_timeline, frozenset({"ir"})),
        Tool("case_add_note", "Add a finding or note to the case.",
             _obj({"title": S, "text": S, "case_id": S}, ["title", "text"]), case_add_note,
             frozenset({"ir", "hunt", "cti"})),
        Tool("case_set_summary", "Set the case summary used in the report.",
             _obj({"summary": S, "case_id": S}, ["summary"]), case_set_summary, frozenset({"ir"})),
        Tool("propose_action",
             "Propose a response action for the analyst to approve. It is NOT executed. capability: "
             "edr.isolate (target=sensor id, params.duration_s), edr.release (target=sensor id), "
             "edr.prevent (target=sensor id or 'all', params.hashes), siem.update_alert (target=alert id, "
             "params.status/comment), tip.add_sighting (target=indicator).",
             _obj({"capability": {"type": "string", "enum": ["edr.isolate", "edr.release", "edr.prevent",
                                                              "siem.update_alert", "tip.add_sighting"]},
                   "instance": S, "target": S, "reason": S, "params": {"type": "object"}, "case_id": S},
                  ["capability", "instance", "target", "reason"]),
             propose_action, frozenset({"ir", "triage"})),
    ]
