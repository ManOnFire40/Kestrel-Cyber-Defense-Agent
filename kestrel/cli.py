"""Kestrel command line.

Setup:     init | secrets set/check | connectors list/test | llm test | eval
UI:        ui                                            (local web app)
Agent:     chat | ask | triage | hunt
Direct:    enrich | alerts | search | translate          (no AI needed)
Cases:     case new/list/show/status/report
Approval:  actions list/approve/reject                   (humans only)
Audit:     audit verify
"""
from __future__ import annotations

import argparse
import getpass
import textwrap
from datetime import datetime, timedelta, timezone
import json
import shutil
import sys
from pathlib import Path

from kestrel import __version__
from kestrel.config import ConfigError, load_config, resolve_home
from kestrel.ioc import IocError, extract, parse
from kestrel.logs import setup_logging
from kestrel.models import IocScore, Verdict

_EXAMPLES = Path(__file__).resolve().parent.parent / "config"
_COLOR = {Verdict.MALICIOUS: "\033[91m", Verdict.SUSPICIOUS: "\033[93m",
          Verdict.BENIGN: "\033[92m", Verdict.UNKNOWN: "\033[90m"}


def _c(verdict: Verdict, text: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"{_COLOR[verdict]}{text}\033[0m"


def _app(args):
    from kestrel.app import App
    cfg = load_config(resolve_home(args.home))
    setup_logging(cfg.logs_dir, args.verbose)
    return App.build(cfg)


def cmd_init(args) -> int:
    home = resolve_home(args.home)
    (home / "config").mkdir(parents=True, exist_ok=True)
    for name in ("kestrel.yaml", "connectors.yaml"):
        dst = home / "config" / name
        src = _EXAMPLES / name.replace(".yaml", ".example.yaml")
        if dst.exists():
            print(f"kept existing {dst}")
        elif src.exists():
            shutil.copyfile(src, dst)
            print(f"created {dst}")
    app = _app(args)
    print(f"database: {app.cfg.db_url}")
    print("Next: edit config/connectors.yaml, then `kestrel secrets check`.")
    return 0


def cmd_connectors(args) -> int:
    app = _app(args)
    reg = app.registry
    if args.action == "list":
        for cid, conn in reg.instances.items():
            ext = "external" if conn.external else "internal"
            print(f"{cid:20} {conn.type:10} {conn.kind:6} {ext:9} {', '.join(sorted(conn.capabilities))}")
        for cid, err in reg.errors.items():
            print(f"{cid:20} CONFIG ERROR: {err}")
        return 1 if reg.errors else 0
    ok = True
    for cid, conn in reg.instances.items():
        if args.id and cid != args.id:
            continue
        res = conn.safe_health_check()
        ok &= res.ok
        print(f"{'OK  ' if res.ok else 'FAIL'} {cid:20} {res.message}")
        app.audit.append("analyst", "connector.health_check", cid, {"ok": res.ok})
    for cid, err in reg.errors.items():
        ok = False
        print(f"FAIL {cid:20} {err}")
    return 0 if ok else 1


def cmd_secrets(args) -> int:
    from kestrel.secrets import SecretStore
    store = SecretStore()
    if args.action == "set":
        if not args.name:
            print("usage: kestrel secrets set NAME")
            return 2
        value = getpass.getpass(f"Value for {args.name} (input hidden): ")
        if not value:
            print("empty value, nothing stored")
            return 1
        store.set(args.name, value)
        print(f"stored {args.name} in the OS credential store")
        return 0
    if args.action == "delete":
        store.delete(args.name)
        print(f"deleted {args.name}")
        return 0
    cfg = load_config(resolve_home(args.home))
    missing = 0
    for inst in cfg.connectors:
        for role, name in inst.secrets.items():
            present = store.has(name)
            missing += not present
            print(f"{'set    ' if present else 'MISSING'} {inst.id:20} {role:12} {name}")
    if cfg.llm.api_key_secret:
        present = store.has(cfg.llm.api_key_secret)
        missing += not present
        print(f"{'set    ' if present else 'MISSING'} {'llm':20} {'api_key':12} {cfg.llm.api_key_secret}")
    return 1 if missing else 0


def _print_result(r: IocScore, show_hits: bool) -> None:
    head = f"{r.observable}  ->  {r.verdict.value.upper()} ({r.score}/100)"
    print(_c(r.verdict, head))
    for line in r.explanation:
        print(f"    {line}")
    if r.actors:
        print(f"    actors: {', '.join(r.actors)}")
    if r.malware:
        print(f"    malware: {', '.join(r.malware)}")
    if r.attack_techniques:
        print(f"    ATT&CK: {', '.join(r.attack_techniques)}")
    for cid, why in r.skipped.items():
        print(f"    skipped {cid}: {why}")
    for cid, err in r.errors.items():
        print(f"    ERROR {cid}: {err}")
    if show_hits:
        for h in r.hits:
            print(f"      - [{h.instance}] {h.source_ref or ''} tags={h.tags[:8]}")
    print()


def cmd_enrich(args) -> int:
    observables = []
    for v in args.values:
        try:
            observables.append(parse(v))
        except IocError as e:
            print(f"skipping: {e}", file=sys.stderr)
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
        observables.extend(extract(text))
    observables = list(dict.fromkeys(observables))
    if not observables:
        print("no indicators to enrich", file=sys.stderr)
        return 2
    app = _app(args)
    if not app.registry.with_capability("tip.lookup", args.source):
        print("no threat-intel connectors configured/enabled (see config/connectors.yaml)", file=sys.stderr)
        return 1
    results = app.enricher().enrich(observables, use_cache=not args.no_cache, only=args.source)
    if args.json:
        print(json.dumps([r.model_dump(mode="json", exclude={"hits": {"__all__": {"raw"}}})
                          | {"actors": r.actors, "malware": r.malware,
                             "attack_techniques": r.attack_techniques} for r in results], indent=2))
    else:
        for r in results:
            _print_result(r, args.hits)
    return 0


def cmd_audit(args) -> int:
    app = _app(args)
    ok, n, msg = app.audit.verify()
    print(f"{'OK' if ok else 'TAMPERED'}: {msg} ({n} rows checked)")
    return 0 if ok else 1


def cmd_llm(args) -> int:
    from kestrel.llm import LLMError, LocalLLM
    app = _app(args)
    try:
        llm = LocalLLM(app.cfg.llm, app.http, app.policy, app.secrets)
        models = llm.models()
    except (LLMError, Exception) as e:
        print(f"FAIL: {e}")
        print("Is the model server running? For Ollama: `ollama serve`, then `ollama list`.")
        return 1
    print(f"OK: {app.cfg.llm.base_url} serves {len(models)} model(s): {', '.join(models) or '-'}")
    for role in ("fast_model", "reasoning_model"):
        m = getattr(app.cfg.llm, role)
        if m and m not in models:
            print(f"warning: {role} '{m}' is not on the server (pull it first)")
    return 0


# --- agent ------------------------------------------------------------------------
def _agent_ready(app) -> bool:
    if not app.cfg.llm.enabled:
        print("The AI model is off. Set llm.enabled: true and llm.base_url in config/kestrel.yaml "
              "(see docs/HARDWARE.md). Direct commands (enrich, alerts, search, translate) work without it.")
        return False
    return True


def _confirm_tool(name: str, args: dict) -> bool:
    print(f"\n  Kestrel wants to run {name} on {args.get('instance', '?')}:")
    print(textwrap.indent(str(args.get("query", args)), "    "))
    print(f"    time: {args.get('earliest', '-24h')} .. {args.get('latest', 'now')}, limit {args.get('limit', 200)}")
    try:
        return input("  Run it? [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _print_agent(res) -> None:
    for st in res.steps:
        print(f"  {'ok ' if st.ok else 'ERR'} {st.tool} ({st.seconds:.1f}s)")
    print()
    print(res.answer)
    if res.case_id:
        print(f"\n[case {res.case_id}]")
    pending = [s for s in res.steps if s.tool == "propose_action" and s.ok]
    if pending:
        print("\nProposed actions need your approval: kestrel actions list")


def _make_agent(app, mode: str | None, case_id: str | None, first_text: str):
    from kestrel.agent.core import Agent, route
    llm = app.llm()
    mode = mode or route(llm, first_text, app.cfg.llm.fast_model)
    return Agent(app, llm, mode, case_id=case_id, confirm=_confirm_tool)


def cmd_ask(args) -> int:
    app = _app(args)
    if not _agent_ready(app):
        return 1
    text = " ".join(args.text)
    agent = _make_agent(app, args.mode, args.case, text)
    print(f"[{agent.mode}] using {agent.model}")
    _print_agent(agent.ask(text))
    return 0


def cmd_triage(args) -> int:
    args.text = [f"Triage alert {args.alert_id} on {args.instance}."]
    args.mode = "triage"
    return cmd_ask(args)


def cmd_hunt(args) -> int:
    args.mode = "hunt"
    return cmd_ask(args)


def cmd_chat(args) -> int:
    app = _app(args)
    if not _agent_ready(app):
        return 1
    print("Kestrel chat. Empty line or Ctrl+C to quit. Proposed actions are never run without "
          "`kestrel actions approve`.")
    agent = None
    while True:
        try:
            text = input("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not text:
            break
        if agent is None:
            agent = _make_agent(app, args.mode, args.case, text)
            print(f"[{agent.mode}] using {agent.model}")
        _print_agent(agent.ask(text))
    return 0


# --- direct (no AI) -----------------------------------------------------------------
def cmd_alerts(args) -> int:
    from kestrel.connectors.base import EDR_DETECTIONS, SIEM_ALERTS
    app = _app(args)
    since = datetime.now(timezone.utc) - timedelta(hours=args.hours)
    conns = app.registry.with_capability(SIEM_ALERTS, args.source) + \
        app.registry.with_capability(EDR_DETECTIONS, args.source)
    for c in conns:
        try:
            alerts = c.list_alerts(since, args.limit)
        except Exception as e:
            print(f"{c.id}: ERROR {e}")
            continue
        for a in alerts:
            when = a.created_at.strftime("%Y-%m-%d %H:%M") if a.created_at else "?"
            print(f"{when}  {a.severity.value:8} {a.ref:30} {a.title[:90]}")
    return 0


def cmd_search(args) -> int:
    from kestrel.connectors.base import SiemSearch
    app = _app(args)
    conn = app.registry.get(args.instance)
    if not isinstance(conn, SiemSearch):
        print(f"{args.instance} cannot search")
        return 1
    res = conn.search(args.query, args.earliest, args.latest, args.limit)
    app.audit.append("analyst", "siem.search", args.instance, {"query": res.query[:1000]})
    if args.json:
        print(res.model_dump_json(indent=2))
    else:
        print(f"{len(res.events)} rows (total {res.total}){' - truncated' if res.truncated else ''}")
        for e in res.events:
            print(f"{e.time}  {e.host or '-':20} {e.user or '-':15} {(e.cmdline or e.action or '')[:100]}")
    return 0


def cmd_translate(args) -> int:
    from kestrel.hunt import HuntError, translate
    text = Path(args.file).read_text(encoding="utf-8")
    home = resolve_home(args.home)
    rc = 0
    for lang in args.lang or ["spl", "aql"]:
        mapping = home / "config" / "field_mappings" / f"{args.mapping}.yml" if args.mapping else None
        try:
            for q in translate(text, lang, mapping):
                print(f"--- {lang}\n{q}\n")
        except HuntError as e:
            print(f"--- {lang}: {e}")
            rc = 1
    return rc


# --- cases ------------------------------------------------------------------------------
def cmd_case(args) -> int:
    app = _app(args)
    cm = app.cases()
    if args.action == "new":
        cid = cm.create(" ".join(args.args) or "Untitled case", args.severity)
        print(cid)
    elif args.action == "list":
        for k in cm.list():
            print(f"{k['id']}  {k['status']:13} {k['severity']:8} {k['title'][:80]}")
    elif args.action == "show":
        print(cm.report_markdown(args.args[0]))
    elif args.action == "status":
        cm.set_status(args.args[0], args.args[1])
        print("ok")
    elif args.action == "report":
        print(cm.write_report(args.args[0]))
    return 0


# --- actions (human approval) -----------------------------------------------------------
def cmd_actions(args) -> int:
    from kestrel.actions import ActionError
    app = _app(args)
    gate = app.actions()
    if args.action == "list":
        rows = gate.pending()
        if not rows:
            print("no actions waiting for approval")
        for a in rows:
            print(f"#{a['id']}  {a['capability']} on {a['instance']} -> {a['target']}  params={a['params']}")
            print(f"     reason: {a['reason'][:300]}")
            print(f"     case: {a.get('case_id') or '-'}  proposed by {a['proposed_by']} at {a['proposed_at']:%Y-%m-%d %H:%M}")
        return 0
    aid = int(args.id)
    analyst = args.analyst or getpass.getuser()
    try:
        if args.action == "reject":
            gate.reject(aid, analyst, args.note or "")
            print(f"#{aid} rejected")
            return 0
        a = gate.get(aid)
        print(f"About to EXECUTE #{aid}: {a['capability']} on {a['instance']} -> {a['target']} params={a['params']}")
        print(f"Reason given: {a['reason']}")
        if input("Type 'yes' to approve and run it now: ").strip().lower() != "yes":
            print("not approved")
            return 1
        print(gate.approve_and_execute(aid, analyst))
    except ActionError as e:
        print(f"error: {e}")
        return 1
    return 0


def cmd_eval(args) -> int:
    from kestrel.evaluate import load_tasks, run_eval
    app = _app(args)
    llm = app.llm()
    tasks = load_tasks(app.cfg.path(Path("evals")))
    if args.only:
        tasks = [t for t in tasks if t["id"] in args.only]
    models = args.model or [m for m in (app.cfg.llm.reasoning_model, app.cfg.llm.fast_model) if m]
    if not models:
        print("name a model: kestrel eval --model <name>")
        return 2
    reports = []
    for m in models:
        print(f"\n== {m} ({len(tasks)} tasks)")

        def show(r):
            print(f"  {'PASS' if r.passed else 'FAIL'} {r.id:28} {r.seconds:6.1f}s  tools={r.tools_called}")
            if not r.passed:
                for k, v in r.checks.items():
                    if not v:
                        print(f"        failed: {k}")
                if r.error:
                    print(f"        error: {r.error}")
        reports.append(run_eval(app, llm, m, tasks, show))
    print("\nSummary")
    for rep in sorted(reports, key=lambda r: -r.score):
        print(f"  {rep.model:40} score {rep.score:5.0%}   avg {rep.avg_seconds:5.1f}s/task")
    return 0


def cmd_ui(args) -> int:
    import secrets as _secrets

    import uvicorn

    from kestrel.web.server import create_app
    app = _app(args)
    token = _secrets.token_urlsafe(24)
    hosts = ["127.0.0.1", "localhost"]
    if args.host not in ("127.0.0.1", "localhost"):
        print("WARNING: listening beyond this PC. Anyone on the network who gets the link can use Kestrel. "
              "Use only on a trusted network, behind TLS.")
        hosts += [args.host] + list(args.allow_host or [])
    web = create_app(app, token=token, allowed_hosts=hosts)
    shown = "127.0.0.1" if args.host in ("0.0.0.0", "127.0.0.1") else args.host
    url = f"http://{shown}:{args.port}/#token={token}"
    print(f"Kestrel UI: {url}\nKeep this link private. Ctrl+C to stop.")
    app.audit.append(getpass.getuser(), "ui.start", f"{args.host}:{args.port}", {})
    if not args.no_browser:
        import webbrowser
        webbrowser.open(url)
    uvicorn.run(web, host=args.host, port=args.port, log_level="warning")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kestrel", description="Kestrel cyber defense assistant")
    p.add_argument("--version", action="version", version=f"kestrel {__version__}")
    p.add_argument("--home", help="Kestrel folder (default: $KESTREL_HOME or current folder)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create config and folders").set_defaults(fn=cmd_init)

    c = sub.add_parser("connectors", help="list or test connectors")
    c.add_argument("action", choices=["list", "test"])
    c.add_argument("id", nargs="?")
    c.set_defaults(fn=cmd_connectors)

    s = sub.add_parser("secrets", help="manage credentials in the OS credential store")
    s.add_argument("action", choices=["set", "check", "delete"])
    s.add_argument("name", nargs="?")
    s.set_defaults(fn=cmd_secrets)

    e = sub.add_parser("enrich", help="enrich and score indicators")
    e.add_argument("values", nargs="*", help="indicators (IP, domain, URL, hash, email); defanged is fine")
    e.add_argument("-f", "--file", help="extract indicators from a text file (report, email, log)")
    e.add_argument("--source", action="append", help="only use this connector id (repeatable)")
    e.add_argument("--no-cache", action="store_true")
    e.add_argument("--json", action="store_true")
    e.add_argument("--hits", action="store_true", help="show each source hit")
    e.set_defaults(fn=cmd_enrich)

    a = sub.add_parser("audit", help="audit log tools")
    a.add_argument("action", choices=["verify"])
    a.set_defaults(fn=cmd_audit)

    l = sub.add_parser("llm", help="local model tools")
    l.add_argument("action", choices=["test"])
    l.set_defaults(fn=cmd_llm)

    def agent_opts(sp):
        sp.add_argument("--mode", choices=["triage", "ir", "hunt", "cti"])
        sp.add_argument("--case", help="work inside this case (e.g. KES-2026-0001)")

    ch = sub.add_parser("chat", help="interactive session with the agent")
    agent_opts(ch)
    ch.set_defaults(fn=cmd_chat)

    ak = sub.add_parser("ask", help="one question to the agent")
    ak.add_argument("text", nargs="+")
    agent_opts(ak)
    ak.set_defaults(fn=cmd_ask)

    tr = sub.add_parser("triage", help="AI triage of one alert")
    tr.add_argument("instance")
    tr.add_argument("alert_id")
    tr.add_argument("--case")
    tr.set_defaults(fn=cmd_triage)

    hu = sub.add_parser("hunt", help="AI hunt from a hypothesis")
    hu.add_argument("text", nargs="+")
    hu.add_argument("--case")
    hu.set_defaults(fn=cmd_hunt)

    al = sub.add_parser("alerts", help="list recent alerts from SIEMs/EDRs")
    al.add_argument("--hours", type=int, default=24)
    al.add_argument("--limit", type=int, default=50)
    al.add_argument("--source", action="append")
    al.set_defaults(fn=cmd_alerts)

    se = sub.add_parser("search", help="run a native query on one SIEM")
    se.add_argument("instance")
    se.add_argument("query")
    se.add_argument("--earliest", default="-24h")
    se.add_argument("--latest", default="now")
    se.add_argument("--limit", type=int, default=100)
    se.add_argument("--json", action="store_true")
    se.set_defaults(fn=cmd_search)

    tl = sub.add_parser("translate", help="Sigma rule file -> SPL/AQL")
    tl.add_argument("file")
    tl.add_argument("--lang", action="append", help="spl, aql, kql, lucene (repeatable)")
    tl.add_argument("--mapping", help="connector id whose config/field_mappings/<id>.yml to apply")
    tl.set_defaults(fn=cmd_translate)

    cs = sub.add_parser("case", help="cases")
    cs.add_argument("action", choices=["new", "list", "show", "status", "report"])
    cs.add_argument("args", nargs="*")
    cs.add_argument("--severity", default="medium", choices=["low", "medium", "high", "critical"])
    cs.set_defaults(fn=cmd_case)

    ac = sub.add_parser("actions", help="review proposed response actions")
    ac.add_argument("action", choices=["list", "approve", "reject"])
    ac.add_argument("id", nargs="?")
    ac.add_argument("--analyst", help="your name for the audit log (default: Windows user)")
    ac.add_argument("--note")
    ac.set_defaults(fn=cmd_actions)

    ui = sub.add_parser("ui", help="open the Kestrel web UI")
    ui.add_argument("--host", default="127.0.0.1")
    ui.add_argument("--port", type=int, default=8765)
    ui.add_argument("--allow-host", action="append", help="extra Host names to accept (team setups)")
    ui.add_argument("--no-browser", action="store_true")
    ui.set_defaults(fn=cmd_ui)

    ev = sub.add_parser("eval", help="score local models on evals/*.yaml (mocked tools)")
    ev.add_argument("--model", action="append")
    ev.add_argument("--only", action="append")
    ev.set_defaults(fn=cmd_eval)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # readable errors for the analyst; details in logs/kestrel.log
        from kestrel.actions import ActionError
        from kestrel.cases import CaseError
        from kestrel.connectors.base import ConnectorError
        from kestrel.hunt import HuntError
        from kestrel.llm import LLMError
        from kestrel.net import EgressDenied
        if isinstance(e, (ActionError, CaseError, ConnectorError, HuntError, LLMError, EgressDenied)):
            print(f"error: {e}", file=sys.stderr)
            return 1
        raise
    except KeyboardInterrupt:
        return 130
