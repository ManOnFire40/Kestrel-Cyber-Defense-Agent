import httpx
import pytest
from sqlalchemy import update

from kestrel.audit import AuditLog
from kestrel.logs import redact, register_secret
from kestrel.net import EgressDenied, EgressPolicy, HttpFactory
from kestrel.storage import Storage, audit_log


def test_egress_policy():
    p = EgressPolicy(["misp.corp.local", "*.group-ib.com", "siem.corp.local:8089"])
    assert p.allows("misp.corp.local")
    assert p.allows("tap.group-ib.com")
    assert p.allows("siem.corp.local", 8089)
    assert not p.allows("siem.corp.local", 443)
    assert not p.allows("evil.com")


def test_http_client_blocks_unlisted_host_and_redirects():
    def handler(req):
        if req.url.host == "ok.test":
            return httpx.Response(302, headers={"Location": "https://evil.test/x"})
        return httpx.Response(200)

    f = HttpFactory(EgressPolicy(["ok.test"]), transport=httpx.MockTransport(handler))
    with pytest.raises(EgressDenied):
        f.client("https://evil.test/")
    with f.client("https://ok.test/") as c:
        r = c.get("a")
        assert r.status_code == 302  # redirects are not followed
        with pytest.raises(EgressDenied):
            c.get("https://evil.test/x")


def test_redaction():
    register_secret("supersecretvalue")
    out = redact("token=abc123 key supersecretvalue Authorization: Basic Zm9vOmJhcg==")
    assert "supersecretvalue" not in out and "abc123" not in out and "Zm9vOmJhcg" not in out


def test_audit_chain_detects_tampering(tmp_path):
    s = Storage("sqlite:///" + (tmp_path / "a.db").as_posix())
    a = AuditLog(s)
    for i in range(3):
        a.append("analyst", "ioc.enrich", f"t{i}", {"n": i})
    assert a.verify()[0]
    with s.engine.begin() as c:
        c.execute(update(audit_log).where(audit_log.c.id == 2).values(target="changed"))
    ok, _, msg = a.verify()
    assert not ok and "row 2" in msg
