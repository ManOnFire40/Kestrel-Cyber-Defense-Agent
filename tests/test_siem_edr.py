from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import httpx
import pytest

from kestrel.connectors.base import EDR_HOST, EDR_ISOLATE, ConnectorError
from kestrel.connectors.qradar import with_timerange
from kestrel.models import Severity
from tests.conftest import KATA7, KATA8, QRADAR, SECRETS, SPLUNK

SPL = "https://splunk.test:8089/"
QR = "https://qradar.test/api/"


def _since():
    return datetime.now(timezone.utc) - timedelta(days=1)


# --- Splunk ----------------------------------------------------------------------
def _splunk_routes(router, rows, done_after=1):
    state = {"polls": 0}
    router.add("POST", SPL + "services/search/jobs?", {"sid": "SID1"})

    def status(req):
        state["polls"] += 1
        done = state["polls"] > done_after
        return httpx.Response(200, json={"entry": [{"content": {
            "dispatchState": "DONE" if done else "RUNNING", "isDone": done, "resultCount": len(rows)}}]})
    router.add("GET", SPL + "services/search/jobs/SID1?", status)
    router.add("GET", SPL + "services/search/jobs/SID1/results", {"results": rows})
    return state


def test_splunk_search_polls_and_normalises(make_app, router):
    rows = [{"_time": "2026-12-01T10:00:00Z", "dest": "WS-1", "user": "jdoe",
             "process": "certutil -urlcache -f http://x", "process_path": "C:\\\\certutil.exe"}]
    state = _splunk_routes(router, rows, done_after=2)
    app = make_app([SPLUNK], secrets=SECRETS)
    conn = app.registry.get("splunk-prod")
    conn._sleep = lambda s: None
    res = conn.search('index=main sourcetype=sysmon', "-24h", "now", 50)
    post = router.calls[0]
    assert post.headers["Authorization"] == "Bearer splunk-token-abcdef"
    form = parse_qs(post.content.decode())
    assert form["search"] == ["search index=main sourcetype=sysmon"] and form["earliest_time"] == ["-24h"]
    assert state["polls"] == 3
    e = res.events[0]
    assert (e.host, e.user, e.cmdline) == ("WS-1", "jdoe", "certutil -urlcache -f http://x")


def test_splunk_failed_search_reports_message(make_app, router):
    router.add("POST", SPL + "services/search/jobs?", {"sid": "SID1"})
    router.add("GET", SPL + "services/search/jobs/SID1?", {"entry": [{"content": {
        "isFailed": True, "dispatchState": "FAILED", "messages": [{"type": "FATAL", "text": "Unknown search command 'foo'"}]}}]})
    app = make_app([SPLUNK], secrets=SECRETS)
    with pytest.raises(ConnectorError, match="Unknown search command"):
        app.registry.get("splunk-prod").search("| foo", "-1h", "now", 10)


def test_splunk_notables_and_update(make_app, router):
    _splunk_routes(router, [{"event_id": "ABC@@notable@@1", "rule_title": "Brute force on WS-1", "urgency": "high",
                             "status_label": "New", "dest": "WS-1", "src": "91.92.93.94", "user": "admin",
                             "annotations.mitre_attack.mitre_technique_id": ["T1110"]}], done_after=0)
    router.add("POST", SPL + "services/notable_update", {"success": True, "message": "1 event updated"})
    app = make_app([SPLUNK], secrets=SECRETS)
    conn = app.registry.get("splunk-prod")
    (a,) = conn.list_alerts(_since(), 10)
    assert a.severity is Severity.HIGH and a.entities.ips == ["91.92.93.94"] and a.attack_techniques == ["T1110"]
    assert "`notable`" in parse_qs(router.calls[0].content.decode())["search"][0]
    conn.update_alert("ABC@@notable@@1", "closed", "FP: admin test")
    body = parse_qs(router.calls[-1].content.decode())
    assert body["status"] == ["5"] and body["ruleUIDs"] == ["ABC@@notable@@1"]


def test_splunk_updates_off_by_default(make_app, router):
    cfg = dict(SPLUNK, settings={"base_url": "https://splunk.test:8089"})
    app = make_app([cfg], secrets=SECRETS)
    conn = app.registry.get("splunk-prod")
    assert not conn.has("siem.update_alert")
    with pytest.raises(ConnectorError, match="disabled"):
        conn.update_alert("x", "closed", None)


# --- QRadar -----------------------------------------------------------------------
@pytest.mark.parametrize("q,e,expect", [
    ("SELECT * FROM events", "-24h", "SELECT * FROM events LIMIT 100 LAST 24 HOURS"),
    ("SELECT * FROM events LIMIT 5 LAST 2 DAYS", "-24h", "SELECT * FROM events LIMIT 5 LAST 2 DAYS"),
    ("select * from flows", "-30m", "select * from flows LIMIT 100 LAST 30 MINUTES"),
])
def test_aql_timerange(q, e, expect):
    assert with_timerange(q, e, "now", 100) == expect


def test_aql_absolute_range():
    q = with_timerange("SELECT * FROM events", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", 10)
    assert q.endswith("START '2026-12-01 00:00:00' STOP '2026-12-02 00:00:00'")


def test_qradar_search(make_app, router):
    router.add("POST", QR + "ariel/searches", {"search_id": "S1", "status": "WAIT"})
    router.add("GET", QR + "ariel/searches/S1/results", {"events": [
        {"starttime": 1764583200000, "sourceip": "10.0.0.5", "username": "jdoe", "Command": "whoami /all"}]})
    router.add("GET", QR + "ariel/searches/S1", {"status": "COMPLETED", "record_count": 1})
    app = make_app([QRADAR], secrets=SECRETS)
    conn = app.registry.get("qradar-main")
    conn._sleep = lambda s: None
    res = conn.search("SELECT * FROM events WHERE username='jdoe'", "-1h", "now", 10)
    post = router.calls[0]
    assert post.headers["SEC"] == "qradar-token-abcdef" and post.headers["Version"] == "20.0"
    assert "LAST 1 HOURS" in post.url.params["query_expression"]
    res_call = [c for c in router.calls if c.url.path.endswith("/results")][0]
    assert res_call.headers["Range"] == "items=0-9"
    assert res.events[0].cmdline == "whoami /all" and res.events[0].time.year == 2025


def test_qradar_offenses_and_close(make_app, router):
    router.add("GET", QR + "siem/offenses?", [{"id": 42, "description": "Multiple Login Failures\n",
                                              "magnitude": 8, "status": "OPEN", "start_time": 1764583200000,
                                              "offense_source": "91.92.93.94", "categories": ["Auth"]}])
    router.add("POST", QR + "siem/offenses/42/notes", {})
    router.add("POST", QR + "siem/offenses/42?", {"id": 42, "status": "CLOSED"})
    app = make_app([QRADAR], secrets=SECRETS)
    conn = app.registry.get("qradar-main")
    (o,) = conn.list_alerts(_since(), 5)
    assert o.title == "Multiple Login Failures" and o.severity is Severity.HIGH and o.entities.ips == ["91.92.93.94"]
    assert 'status="OPEN"' in router.calls[0].url.params["filter"]
    msg = conn.update_alert("42", "closed", "benign scanner")
    assert "closed" in msg
    close = router.calls[-1]
    assert close.url.params["status"] == "CLOSED" and close.url.params["closing_reason_id"] == "2"


# --- KATA ---------------------------------------------------------------------------
def test_kata_detects_and_hosts(make_app, router):
    now = datetime.now(timezone.utc).isoformat()
    router.add("GET", "https://kata7.test/kata/scanner/v1/sensors/EXT-1/detects", {"alerts": [
        {"alertID": "77", "eventTimeStamp": now, "importance": "high", "objectSource": "endpoint",
         "technology": "sb", "objectType": "file",
         "object": {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "hostName": "FIN-PC-07"},
         "detection": {"name": "Trojan.Win32.Agent"}}]})
    router.add("GET", "https://kata7.test/kata/response_api/v1/EXT-1/sensors", [
        {"sensorId": "S-1", "hostIp": "10.1.1.7", "hostName": "FIN-PC-07", "osName": "Windows 11",
         "lastAccessTimestamp": now}])
    app = make_app([KATA7])
    conn = app.registry.get("kata-v7")
    (a,) = conn.list_alerts(_since(), 100)
    assert a.title == "[sb] Trojan.Win32.Agent" and a.entities.hosts == ["FIN-PC-07"] and a.severity is Severity.HIGH
    (h,) = conn.find_hosts(hostname="FIN-PC-07")
    assert h.asset_id == "S-1" and h.ips == ["10.1.1.7"]
    assert router.calls[-1].url.params["host"] == "FIN-PC-07"


def test_kata_isolation_request_shape(make_app, router):
    router.add("POST", "https://kata7.test/kata/response_api/v1/EXT-1/settings", {})
    router.add("DELETE", "https://kata7.test/kata/response_api/v1/EXT-1/settings", {})
    app = make_app([KATA7])
    conn = app.registry.get("kata-v7")
    conn.isolate("S-1", 7200)
    req = router.calls[-1]
    assert req.url.params["settings_type"] == "network_isolation" and req.url.params["sensor_id"] == "S-1"
    assert req.read() == b'{"settings":{"autoTurnoffTimeoutInSec":7200}}'
    conn.prevent(["d8e577bf078c45954f4531885478d5a9"], None)
    assert router.calls[-1].url.params["sensor_id"] == "all"
    with pytest.raises(ConnectorError, match="MD5 or SHA256"):
        conn.prevent(["not-a-hash"], None)


def test_kata8_has_no_edr(make_app):
    app = make_app([KATA8])
    conn = app.registry.get("kata-v8")
    assert conn.has("edr.detections") and not conn.has(EDR_HOST) and not conn.has(EDR_ISOLATE)
    with pytest.raises(ConnectorError, match="8.0"):
        conn.find_hosts(hostname="x")
