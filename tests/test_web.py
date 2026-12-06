import json

import pytest
from fastapi.testclient import TestClient

from kestrel.web.server import create_app
from tests.conftest import KATA7, MISP, SECRETS, ScriptedLLM, fixture, tool_call

T = "test-token"
AUTH = {"Authorization": f"Bearer {T}"}


@pytest.fixture
def client(make_app, router):
    router.add("POST", "https://misp.test/attributes/restSearch", fixture("misp_restsearch.json"))
    router.add("POST", "https://kata7.test/kata/response_api/v1/EXT-1/settings", {})
    app = make_app([MISP, KATA7], main={"llm": {"enabled": True, "reasoning_model": "m"}}, secrets=SECRETS)
    web = create_app(app, token=T)
    c = TestClient(web, base_url="http://127.0.0.1")
    c.kapp = app
    return c


def test_token_required(client):
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status", headers={"Authorization": "Bearer wrong"}).status_code == 401
    r = client.get("/api/status", headers=AUTH)
    assert r.status_code == 200 and {c["id"] for c in r.json()["connectors"]} == {"misp-main", "kata-v7"}


def test_host_header_checked(client):
    r = client.get("/api/status", headers={**AUTH, "Host": "evil.example"})
    assert r.status_code == 403


def test_security_headers_and_index(client):
    r = client.get("/")
    assert r.status_code == 200 and "Kestrel" in r.text
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert client.get("/static/js/app.js").status_code == 200


def test_enrich_from_text(client):
    r = client.post("/api/enrich", headers=AUTH, json={"text": "C2 at 91.92.93[.]94, then 10.0.0.5."})
    res = {x["indicator"]: x for x in r.json()["results"]}
    assert res["ipv4:91.92.93.94"]["verdict"] == "malicious"
    assert "ipv4:10.0.0.5" in res


def test_approval_requires_matching_target(client):
    aid = client.kapp.actions().propose("edr.isolate", "kata-v7", "S-1", {}, "C2")
    r = client.post(f"/api/actions/{aid}/approve", headers=AUTH, json={"analyst": "mohamed", "confirm_target": "S-2"})
    assert r.status_code == 400 and "doesn't match" in r.json()["detail"]
    assert client.kapp.actions().get(aid)["status"] == "proposed"
    r = client.post(f"/api/actions/{aid}/approve", headers=AUTH, json={"analyst": "mohamed", "confirm_target": "S-1"})
    assert r.json()["action"]["status"] == "done"


def test_cases_api(client):
    cid = client.post("/api/cases", headers=AUTH, json={"title": "Test case", "severity": "high"}).json()["id"]
    assert client.post(f"/api/cases/{cid}/timeline", headers=AUTH, json={"description": "x happened"}).status_code == 200
    assert client.post(f"/api/cases/{cid}/status", headers=AUTH, json={"status": "bogus"}).status_code == 400
    rep = client.get(f"/api/cases/{cid}/report", headers=AUTH)
    assert "# " + cid in rep.text and "x happened" in rep.text


def test_agent_stream(client):
    llm = ScriptedLLM([tool_call("lookup_iocs", {"indicators": ["91.92.93.94"]}),
                       {"role": "assistant", "content": "It is malicious."}])
    client.kapp.llm = lambda: llm
    sid = client.post("/api/agent/sessions", headers=AUTH, json={"mode": "cti"}).json()["id"]
    with client.stream("POST", f"/api/agent/sessions/{sid}/messages", headers=AUTH, json={"text": "check it"}) as r:
        events = [json.loads(line) for line in r.iter_lines() if line]
    types = [e["type"] for e in events]
    assert types == ["mode", "tool_start", "tool_end", "answer"]
    assert events[-1]["text"] == "It is malicious."


def test_agent_off_is_explained(make_app):
    app = make_app([])
    c = TestClient(create_app(app, token=T), base_url="http://127.0.0.1")
    r = c.post("/api/agent/sessions", headers=AUTH, json={})
    assert r.status_code == 409 and "llm.enabled" in r.json()["detail"]
