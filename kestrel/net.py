"""Outbound network control.

Kestrel may only talk to hosts listed in ``network.egress_allowlist``. Every
HTTP client is created here, and every request (including redirects) is
checked against the allowlist before it is sent.
"""
from __future__ import annotations

import fnmatch
import logging
from typing import Any

import httpx

log = logging.getLogger(__name__)


class EgressDenied(Exception):
    def __init__(self, host: str):
        super().__init__(
            f"Outbound connection to '{host}' is blocked. If this is one of your "
            f"tools, add '{host}' to network.egress_allowlist in config/kestrel.yaml."
        )
        self.host = host


class EgressPolicy:
    def __init__(self, allowlist: list[str]):
        self._rules = [r.strip().lower() for r in allowlist if r.strip()]

    def allows(self, host: str, port: int | None = None) -> bool:
        host = (host or "").lower().strip("[]")
        for rule in self._rules:
            rule_host, _, rule_port = rule.partition(":") if rule.count(":") == 1 else (rule, "", "")
            if rule_port and port is not None and str(port) != rule_port:
                continue
            if fnmatch.fnmatchcase(host, rule_host):
                return True
        return False

    def check_url(self, url: httpx.URL | str) -> None:
        u = httpx.URL(str(url))
        if not self.allows(u.host, u.port):
            raise EgressDenied(u.host)


class HttpFactory:
    """Creates httpx clients with egress control, TLS settings and timeouts.

    ``transport`` exists for tests (httpx.MockTransport).
    """

    def __init__(self, policy: EgressPolicy, ca_bundle: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        self.policy = policy
        self.ca_bundle = ca_bundle
        self.transport = transport

    def client(self, base_url: str, *, verify_tls: bool = True, timeout_s: float = 30.0,
               headers: dict[str, str] | None = None, auth: Any = None,
               cert: tuple[str, str] | tuple[str, str, str] | None = None,
               ca_bundle: str | None = None) -> httpx.Client:
        self.policy.check_url(base_url)
        verify: bool | str = verify_tls
        if verify_tls and (ca_bundle or self.ca_bundle):
            verify = ca_bundle or self.ca_bundle
        if not verify_tls:
            log.warning("TLS verification is OFF for %s. Prefer network.ca_bundle.", base_url)

        def _check(request: httpx.Request) -> None:
            self.policy.check_url(request.url)

        kwargs: dict[str, Any] = dict(
            base_url=base_url,
            verify=verify,
            timeout=httpx.Timeout(timeout_s),
            headers={"User-Agent": "kestrel/0.1", **(headers or {})},
            auth=auth,
            event_hooks={"request": [_check]},
            follow_redirects=False,
        )
        if cert is not None:
            kwargs["cert"] = cert  # client TLS certificate (e.g. KATA external systems)
        if self.transport is not None:
            kwargs["transport"] = self.transport
        return httpx.Client(**kwargs)
