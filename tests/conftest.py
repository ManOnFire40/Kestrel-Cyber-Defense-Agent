"""Shared test helpers. Fixtures in tests/fixtures are SYNTHETIC responses
shaped like the vendor APIs (not captured from a live server)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

import httpx
import pytest
import yaml

from kestrel.app import App
from kestrel.config import load_config
from kestrel.secrets import MissingSecret, SecretStore

FIX = Path(__file__).parent / "fixtures"


def fixture(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


class MemorySecrets(SecretStore):
    def __init__(self, values: dict[str, str] | None = None):
        super().__init__(allow_env=False)
        self.values = dict(values or {})

    def get(self, name: str) -> str:
        if name not in self.values:
            raise MissingSecret(name)
        return self.values[name]

    def set(self, name: str, value: str) -> None:
        self.values[name] = value


class Router:
    """Tiny request router for httpx.MockTransport; records calls."""

    def __init__(self):
        self.routes: list[tuple[str, str, Callable[[httpx.Request], httpx.Response]]] = []
        self.calls: list[httpx.Request] = []

    def add(self, method: str, url_prefix: str, handler):
        if not callable(handler):
            payload = handler
            handler = lambda req: httpx.Response(200, json=payload)  # noqa: E731
        self.routes.append((method, url_prefix, handler))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = str(request.url)
        for method, prefix, handler in self.routes:
            if request.method == method and url.startswith(prefix):
                return handler(request)
        return httpx.Response(404, json={"error": "no route", "url": url})


@pytest.fixture
def router() -> Router:
    return Router()


@pytest.fixture
def make_app(tmp_path, router):
    def _make(connectors: list[dict] | None = None, main: dict | None = None,
              secrets: dict[str, str] | None = None) -> App:
        (tmp_path / "config").mkdir(exist_ok=True)
        base_main = {"network": {"egress_allowlist": ["misp.test", "tap.group-ib.com", "splunk.test",
                                                      "qradar.test", "kata7.test", "kata8.test"],
                                 "internal_domains": ["corp.local"]}}
        base_main.update(main or {})
        (tmp_path / "config" / "kestrel.yaml").write_text(yaml.safe_dump(base_main))
        (tmp_path / "config" / "connectors.yaml").write_text(yaml.safe_dump({"connectors": connectors or []}))
        cfg = load_config(tmp_path)
        return App.build(cfg, secrets=MemorySecrets(secrets or {}), transport=httpx.MockTransport(router))
    return _make


MISP = {"id": "misp-main", "type": "misp", "settings": {"base_url": "https://misp.test"},
        "secrets": {"api_key": "misp-main/api_key"}}
GIB = {"id": "groupib", "type": "groupib", "settings": {"username": "analyst@example.com"},
       "secrets": {"api_key": "groupib/api_key"}}
SECRETS = {"misp-main/api_key": "misp-secret-key-123", "groupib/api_key": "gib-secret-key-456"}


SPLUNK = {"id": "splunk-prod", "type": "splunk",
          "settings": {"base_url": "https://splunk.test:8089", "allow_updates": True, "es_version": "7"},
          "secrets": {"token": "splunk/token"}}
QRADAR = {"id": "qradar-main", "type": "qradar",
          "settings": {"base_url": "https://qradar.test", "allow_updates": True, "closing_reason_id": 2},
          "secrets": {"token": "qradar/token"}}
KATA7 = {"id": "kata-v7", "type": "kata",
         "settings": {"base_url": "https://kata7.test", "version": "7.1", "external_system_id": "EXT-1",
                      "client_cert": "c.pem", "client_key": "k.pem", "allow_response": True}}
KATA8 = {"id": "kata-v8", "type": "kata",
         "settings": {"base_url": "https://kata8.test", "version": "8.0", "external_system_id": "EXT-8",
                      "client_cert": "c.pem", "client_key": "k.pem", "allow_response": True}}
SECRETS.update({"splunk/token": "splunk-token-abcdef", "qradar/token": "qradar-token-abcdef"})


class ScriptedLLM:
    """Fake model: returns scripted messages in order and records requests."""

    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    def chat(self, messages, *, model=None, tools=None, json_mode=False, temperature=0.1):
        self.requests.append({"messages": [dict(m) for m in messages], "tools": tools, "model": model})
        if not self.script:
            return {"role": "assistant", "content": "done"}
        step = self.script.pop(0)
        return step(messages) if callable(step) else step


def tool_call(name, args, call_id="c1"):
    return {"role": "assistant", "content": "", "tool_calls": [
        {"id": call_id, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}
