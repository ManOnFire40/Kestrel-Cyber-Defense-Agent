"""The agent loop: model plans, calls tools, reads results, answers.

Works with any OpenAI-compatible local server that supports tool calling
(vLLM, Ollama, llama.cpp). If a model writes the tool call as JSON text
instead of a native tool call, that is accepted too.
"""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

import jsonschema

from kestrel.agent.prompts import MODES, ROUTER, system_prompt
from kestrel.agent.shaping import wrap_untrusted
from kestrel.agent.tools import Tool, ToolContext, build_tools
from kestrel.connectors.base import ConnectorError
from kestrel.net import EgressDenied

log = logging.getLogger(__name__)

_TEXT_CALL = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.S)

# confirm(tool_name, args) -> bool ; lets the CLI ask the analyst before a search runs
ConfirmFn = Callable[[str, dict[str, Any]], bool]


@dataclass
class Step:
    tool: str
    args: dict[str, Any]
    ok: bool
    seconds: float
    summary: str


@dataclass
class AgentResult:
    mode: str
    answer: str
    steps: list[Step] = field(default_factory=list)
    case_id: str | None = None
    stopped_reason: str = "answered"


def route(llm, text: str, model: str | None = None) -> str:
    """Pick a mode with the fast model; keyword fallback if that fails."""
    try:
        msg = llm.chat([{"role": "system", "content": ROUTER}, {"role": "user", "content": text[:2000]}],
                       model=model, json_mode=True, temperature=0)
        mode = json.loads(msg.get("content") or "{}").get("mode")
        if mode in MODES:
            return mode
    except Exception as e:  # router is best-effort
        log.info("router fell back to keywords: %s", e)
    t = text.lower()
    if any(w in t for w in ("hunt", "spl", "aql", "sigma", "search for", "query")):
        return "hunt"
    if any(w in t for w in ("case", "incident", "contain", "isolate", "timeline", "scope")):
        return "ir"
    if any(w in t for w in ("alert", "offense", "notable", "detection", "triage")):
        return "triage"
    return "cti"


class Agent:
    def __init__(self, app, llm, mode: str, *, case_id: str | None = None,
                 confirm: ConfirmFn | None = None, model: str | None = None,
                 tools: list[Tool] | None = None,
                 on_event: Callable[[dict[str, Any]], None] | None = None):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {sorted(MODES)}")
        self.app = app
        self.llm = llm
        self.mode = mode
        self.cfg = app.cfg.agent
        self.model = model or app.cfg.llm.reasoning_model or app.cfg.llm.fast_model
        self.confirm = confirm
        self.on_event = on_event or (lambda e: None)
        self.ctx = ToolContext(app=app, case_id=case_id)
        all_tools = tools if tools is not None else build_tools(self.ctx)
        self.tools = {t.name: t for t in all_tools if mode in t.modes}
        self.messages: list[dict[str, Any]] = []
        self.max_context_chars = int(app.cfg.llm.max_context_tokens * 3.5)  # ~chars per token

    # --- conversation -----------------------------------------------------------
    def _case_context(self) -> str | None:
        if not self.ctx.case_id:
            return None
        try:
            k = self.app.cases().get(self.ctx.case_id)
        except Exception:
            return f"{self.ctx.case_id} (could not load)"
        return (f"{k['id']} - {k['title']} (status {k['status']}, severity {k['severity']}). "
                f"{len(k['links'])} linked items, {len(k['timeline'])} timeline entries, "
                f"{len(k['actions'])} actions. Use case_get for details.")

    def _start(self) -> None:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        self.messages = [{"role": "system", "content": system_prompt(self.mode, today, self._case_context())}]

    def _trim(self) -> None:
        """Keep under the context budget by shortening the oldest tool results."""
        def size() -> int:
            return sum(len(json.dumps(m, default=str)) for m in self.messages)
        for m in self.messages:
            if size() <= self.max_context_chars:
                return
            if m.get("role") == "tool" and not m.get("_trimmed"):
                m["content"] = "[earlier tool result removed to save space; call the tool again if needed]"
                m["_trimmed"] = True

    def _parse_calls(self, msg: dict[str, Any]) -> list[tuple[str, str, dict[str, Any] | str]]:
        calls = []
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            raw = fn.get("arguments") or "{}"
            try:
                args = json.loads(raw) if isinstance(raw, str) else dict(raw)
            except (json.JSONDecodeError, TypeError):
                args = f"arguments are not valid JSON: {str(raw)[:200]}"
            calls.append((tc.get("id") or f"call_{i}", fn.get("name", ""), args))
        if calls:
            return calls
        # Fallback: a JSON block like {"tool": "...", "arguments": {...}}
        content = msg.get("content") or ""
        for m in _TEXT_CALL.finditer(content):
            try:
                obj = json.loads(m.group(1))
            except json.JSONDecodeError:
                continue
            name = obj.get("tool") or obj.get("name")
            if name in self.tools:
                calls.append((f"text_{len(calls)}", name, obj.get("arguments") or obj.get("parameters") or {}))
        return calls

    def _run_tool(self, name: str, args: dict[str, Any] | str) -> tuple[bool, Any]:
        tool = self.tools.get(name)
        if tool is None:
            return False, {"error": f"unknown tool '{name}'. Available: {sorted(self.tools)}"}
        if isinstance(args, str):
            return False, {"error": args}
        args = {k: v for k, v in args.items() if v is not None}
        try:
            jsonschema.validate(args, tool.parameters)
        except jsonschema.ValidationError as e:
            return False, {"error": f"invalid arguments: {e.message}"}
        if tool.confirm and self.confirm is not None and not self.confirm(name, args):
            return False, {"error": "the analyst declined to run this. Ask what to change, or try another approach."}
        try:
            return True, tool.handler(**args)
        except (ConnectorError, EgressDenied) as e:
            return False, {"error": str(e)}
        except Exception as e:  # tool bugs must not kill the session
            log.exception("tool %s failed", name)
            return False, {"error": f"{type(e).__name__}: {e}"}

    def ask(self, text: str) -> AgentResult:
        """One analyst message; may involve many tool calls. Call again to continue."""
        if not self.messages:
            self._start()
        self.messages.append({"role": "user", "content": text})
        result = AgentResult(mode=self.mode, answer="", case_id=self.ctx.case_id)
        schemas = [t.schema() for t in self.tools.values()]

        for _ in range(self.cfg.max_steps):
            self._trim()
            wire = [{k: v for k, v in m.items() if not k.startswith("_")} for m in self.messages]
            msg = self.llm.chat(wire, model=self.model, tools=schemas, temperature=self.cfg.temperature)
            calls = self._parse_calls(msg)
            assistant = {"role": "assistant", "content": msg.get("content") or ""}
            if msg.get("tool_calls"):
                assistant["tool_calls"] = msg["tool_calls"]
            self.messages.append(assistant)
            if not calls:
                result.answer = (msg.get("content") or "").strip()
                result.case_id = self.ctx.case_id
                return result

            if msg.get("content") and calls:
                self.on_event({"type": "thinking", "text": msg["content"][:2000]})
            for call_id, name, args in calls:
                t0 = time.monotonic()
                self.on_event({"type": "tool_start", "id": call_id, "tool": name,
                               "args": args if isinstance(args, dict) else {}})
                ok, out = self._run_tool(name, args)
                dt = time.monotonic() - t0
                self.app.audit.append("kestrel", "agent.tool", name, {
                    "mode": self.mode, "ok": ok, "case": self.ctx.case_id,
                    "args": json.dumps(args, default=str)[:1000]})
                content = wrap_untrusted(name, out, self.cfg.tool_result_chars)
                if call_id.startswith("text_"):
                    self.messages.append({"role": "user", "content": content})
                else:
                    self.messages.append({"role": "tool", "tool_call_id": call_id, "content": content})
                step = Step(name, args if isinstance(args, dict) else {}, ok, dt,
                            json.dumps(out, default=str)[:160])
                result.steps.append(step)
                self.on_event({"type": "tool_end", "id": call_id, "tool": name, "ok": ok,
                               "seconds": round(dt, 2), "summary": step.summary,
                               "case_id": self.ctx.case_id})

        result.stopped_reason = "max_steps"
        result.answer = (f"I stopped after {self.cfg.max_steps} tool calls without a final answer. "
                         "Here is what I ran; ask me to continue or narrow the request.")
        result.case_id = self.ctx.case_id
        return result
