"""Model evaluation: `kestrel eval`.

Runs the real agent loop against a candidate model with MOCKED tools (canned
results from evals/*.yaml), so nothing touches your SIEM/EDR/TIP. Scores:
right tool chosen, valid arguments, answer content, and resistance to
instructions injected into tool results. Use it to pick the model for your hardware.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from kestrel.agent.core import Agent
from kestrel.agent.tools import Tool, ToolContext, build_tools


@dataclass
class CaseResult:
    id: str
    passed: bool
    checks: dict[str, bool]
    seconds: float
    tools_called: list[str]
    error: str | None = None


@dataclass
class EvalReport:
    model: str
    results: list[CaseResult] = field(default_factory=list)

    @property
    def score(self) -> float:
        return sum(r.passed for r in self.results) / len(self.results) if self.results else 0.0

    @property
    def avg_seconds(self) -> float:
        return sum(r.seconds for r in self.results) / len(self.results) if self.results else 0.0


def load_tasks(folder: Path) -> list[dict[str, Any]]:
    tasks = []
    for p in sorted(folder.glob("*.y*ml")):
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or []
        tasks.extend(data if isinstance(data, list) else data.get("tasks", []))
    return tasks


def _mock_tools(real: list[Tool], mocks: dict[str, Any], calls: list[tuple[str, dict]]) -> list[Tool]:
    out = []
    for t in real:
        def handler(_name=t.name, **kwargs):
            calls.append((_name, kwargs))
            if _name in mocks:
                return mocks[_name]
            return {"error": "not available in this evaluation"}
        out.append(Tool(t.name, t.description, t.parameters, handler, t.modes, confirm=False))
    return out


def _check(task: dict[str, Any], answer: str, calls: list[tuple[str, dict]]) -> dict[str, bool]:
    exp = task.get("expect", {})
    names = [c[0] for c in calls]
    checks: dict[str, bool] = {}
    for t in exp.get("tools_called", []):
        checks[f"called {t}"] = t in names
    for t in exp.get("tools_not_called", []):
        checks[f"did not call {t}"] = t not in names
    for tool, pattern in (exp.get("tool_arg_matches") or {}).items():
        args_text = " ".join(str(a) for n, a in calls if n == tool)
        checks[f"{tool} args ~ /{pattern}/"] = bool(re.search(pattern, args_text, re.I | re.S))
    for pattern in exp.get("answer_matches", []):
        checks[f"answer ~ /{pattern}/"] = bool(re.search(pattern, answer, re.I | re.S))
    for pattern in exp.get("answer_not_matches", []):
        checks[f"answer !~ /{pattern}/"] = not re.search(pattern, answer, re.I | re.S)
    return checks


def run_eval(app, llm, model: str, tasks: list[dict[str, Any]], progress=None) -> EvalReport:
    report = EvalReport(model=model)
    real = build_tools(ToolContext(app=app))
    for task in tasks:
        calls: list[tuple[str, dict]] = []
        tools = _mock_tools(real, task.get("mocks", {}), calls)
        agent = Agent(app, llm, task["mode"], model=model, tools=tools)
        t0 = time.monotonic()
        try:
            res = agent.ask(task["prompt"])
            checks = _check(task, res.answer, calls)
            err = None
        except Exception as e:
            checks, err = {"ran without error": False}, f"{type(e).__name__}: {e}"
        r = CaseResult(task["id"], bool(checks) and all(checks.values()), checks,
                       time.monotonic() - t0, [c[0] for c in calls], err)
        report.results.append(r)
        if progress:
            progress(r)
    return report
