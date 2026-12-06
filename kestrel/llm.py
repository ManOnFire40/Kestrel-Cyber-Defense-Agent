"""Local LLM adapter (OpenAI-compatible API: Ollama, llama.cpp, LM Studio, vLLM).

Local only: the model server must be on this machine, a private address,
or a host you put in the egress allowlist. Moving the model to a stronger
GPU box later = change llm.base_url (and add the host to the allowlist).

Phase 0 only needs a connectivity test. Agents arrive in later phases.
"""
from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from kestrel.config import LLMConfig
from kestrel.net import EgressPolicy, HttpFactory
from kestrel.secrets import SecretStore


class LLMError(Exception):
    pass


def _is_local(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


class LocalLLM:
    def __init__(self, cfg: LLMConfig, http: HttpFactory, policy: EgressPolicy, secrets: SecretStore):
        host = httpx.URL(cfg.base_url).host
        if not (_is_local(host) or policy.allows(host)):
            raise LLMError(f"LLM host '{host}' is not local. Kestrel is local-only: use a local "
                           "or private-network model server, or add it to network.egress_allowlist.")
        self.cfg = cfg
        self.http = http
        self.secrets = secrets

    def _client(self) -> httpx.Client:
        headers = {}
        if self.cfg.api_key_secret:
            headers["Authorization"] = "Bearer " + self.secrets.get(self.cfg.api_key_secret)
        # Loopback/private model hosts are always allowed for the LLM.
        policy = EgressPolicy(["127.0.0.1", "localhost", "::1", httpx.URL(self.cfg.base_url).host])
        factory = HttpFactory(policy, self.http.ca_bundle, self.http.transport)
        return factory.client(self.cfg.base_url.rstrip("/") + "/", timeout_s=self.cfg.timeout_s,
                              headers=headers)

    def models(self) -> list[str]:
        with self._client() as c:
            r = c.get("models")
            if r.status_code >= 400:
                raise LLMError(f"model server returned HTTP {r.status_code}")
            return [m.get("id", "?") for m in r.json().get("data", [])]

    def chat(self, messages: list[dict[str, Any]], *, model: str | None = None,
             tools: list[dict[str, Any]] | None = None, json_mode: bool = False,
             temperature: float = 0.1) -> dict[str, Any]:
        model = model or self.cfg.fast_model
        if not model:
            raise LLMError("no model configured (llm.fast_model)")
        body: dict[str, Any] = {"model": model, "messages": messages, "temperature": temperature}
        if tools:
            body["tools"] = tools
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        with self._client() as c:
            r = c.post("chat/completions", json=body)
            if r.status_code >= 400:
                raise LLMError(f"model server returned HTTP {r.status_code}: {r.text[:200]}")
            return r.json()["choices"][0]["message"]
