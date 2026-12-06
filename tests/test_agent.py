import json

from kestrel.agent.core import Agent, route
from kestrel.agent.tools import Tool
from tests.conftest import KATA7, MISP, SECRETS, ScriptedLLM, fixture, tool_call


def _app(make_app, router, extra=None):
    router.add("POST", "https://misp.test/attributes/restSearch", fixture("misp_restsearch.json"))
    return make_app([MISP, KATA7] + (extra or []), main={"llm": {"enabled": True, "reasoning_model": "m"}},
                    secrets=SECRETS)


def test_tool_call_then_answer(make_app, router):
    app = _app(make_app, router)
    llm = ScriptedLLM([tool_call("lookup_iocs", {"indicators": ["91.92.93[.]94"]}),
                       {"role": "assistant", "content": "91.92.93.94 is malicious (misp-main)."}])
    res = Agent(app, llm, "cti").ask("check 91.92.93[.]94")
    assert res.answer.startswith("91.92.93.94 is malicious")
    assert [s.tool for s in res.steps] == ["lookup_iocs"] and res.steps[0].ok
    tool_msg = llm.requests[1]["messages"][-1]
    assert tool_msg["role"] == "tool" and "untrusted data" in tool_msg["content"]
    assert '"verdict": "malicious"' in tool_msg["content"]
    # cti mode never sees response tools
    names = {t["function"]["name"] for t in llm.requests[0]["tools"]}
    assert "propose_action" not in names and "search_events" not in names
    assert app.audit.verify()[0]


def test_invalid_arguments_returned_to_model(make_app, router):
    app = _app(make_app, router)
    llm = ScriptedLLM([tool_call("lookup_iocs", {"wrong": 1}), {"role": "assistant", "content": "ok"}])
    res = Agent(app, llm, "cti").ask("x")
    assert not res.steps[0].ok
    assert "invalid arguments" in llm.requests[1]["messages"][-1]["content"]


def test_text_tool_call_fallback(make_app, router):
    app = _app(make_app, router)
    text_call = {"role": "assistant", "content":
                 'I will look it up.\n```json\n{"tool": "extract_iocs", "arguments": {"text": "evil[.]com"}}\n```'}
    llm = ScriptedLLM([text_call, {"role": "assistant", "content": "found evil.com"}])
    res = Agent(app, llm, "cti").ask("x")
    assert [s.tool for s in res.steps] == ["extract_iocs"]
    assert "domain:evil.com" in llm.requests[1]["messages"][-1]["content"]


def test_search_needs_confirmation(make_app, router):
    app = _app(make_app, router)
    asked = []

    def deny(name, args):
        asked.append(name)
        return False
    calls = []
    fake = Tool("search_events", "s", {"type": "object", "properties": {"query": {"type": "string"},
                "instance": {"type": "string"}}, "required": ["query", "instance"]},
                lambda **kw: calls.append(kw), frozenset({"hunt"}), confirm=True)
    llm = ScriptedLLM([tool_call("search_events", {"query": "index=*", "instance": "splunk"}),
                       {"role": "assistant", "content": "ok"}])
    Agent(app, llm, "hunt", confirm=deny, tools=[fake]).ask("hunt")
    assert asked == ["search_events"] and calls == []
    assert "declined" in llm.requests[1]["messages"][-1]["content"]


def test_propose_action_does_not_execute(make_app, router):
    app = _app(make_app, router)
    llm = ScriptedLLM([tool_call("propose_action", {"capability": "edr.isolate", "instance": "kata-v7",
                                                    "target": "S-1", "reason": "C2", "params": {"duration_s": 600}}),
                       {"role": "assistant", "content": "Proposed isolation #1 for your approval."}])
    res = Agent(app, llm, "ir").ask("contain S-1")
    assert res.steps[0].ok
    assert not any(c.url.host == "kata7.test" for c in router.calls)
    (pending,) = app.actions().pending()
    assert pending["proposed_by"] == "kestrel" and pending["target"] == "S-1"


def test_max_steps(make_app, router):
    app = _app(make_app, router)
    app.cfg.agent.max_steps = 3
    llm = ScriptedLLM([tool_call("list_connectors", {}, f"c{i}") for i in range(5)])
    res = Agent(app, llm, "cti").ask("loop")
    assert res.stopped_reason == "max_steps" and len(res.steps) == 3


def test_case_tools_track_case(make_app, router):
    app = _app(make_app, router)
    llm = ScriptedLLM([tool_call("case_create", {"title": "Beacon", "severity": "high"}),
                       tool_call("case_link", {"kind": "observable", "ref": "domain:evil.example"}, "c2"),
                       {"role": "assistant", "content": "Case opened."}])
    res = Agent(app, llm, "ir").ask("open a case")
    assert res.case_id and app.cases().get(res.case_id)["links"][0]["ref"] == "domain:evil.example"


def test_router_fallback():
    class Broken:
        def chat(self, *a, **k):
            raise RuntimeError("down")
    assert route(Broken(), "write an AQL query for failed logins") == "hunt"
    assert route(Broken(), "triage offense 12") == "triage"
    assert route(Broken(), "who is APT28") == "cti"

    class Good:
        def chat(self, *a, **k):
            return {"content": json.dumps({"mode": "ir"})}
    assert route(Good(), "anything") == "ir"
