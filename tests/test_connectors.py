import json

import httpx
import pytest

from kestrel.connectors.base import TIP_LOOKUP, Connector, TipLookup
from kestrel.connectors.registry import BUILTIN
from kestrel.ioc import parse
from kestrel.models import Verdict
from tests.conftest import GIB, MISP, SECRETS, fixture


# --- contract tests: every connector type must pass these -----------------
@pytest.mark.parametrize("cls", list(BUILTIN.values()), ids=list(BUILTIN))
def test_connector_contract(cls):
    assert issubclass(cls, Connector)
    assert cls.type and cls.kind and cls.capabilities
    assert all("." in cap for cap in cls.capabilities)
    if TIP_LOOKUP in cls.capabilities:
        assert issubclass(cls, TipLookup) and cls.supported_types


# --- MISP -----------------------------------------------------------------
def test_misp_lookup_maps_hits(make_app, router):
    router.add("POST", "https://misp.test/attributes/restSearch", fixture("misp_restsearch.json"))
    app = make_app([MISP], secrets=SECRETS)
    hits = app.registry.instances["misp-main"].lookup(parse("91.92.93.94"))

    req = router.calls[0]
    assert req.headers["Authorization"] == "misp-secret-key-123"
    assert json.loads(req.content)["value"] == "91.92.93.94"

    h1, h2 = hits
    assert h1.verdict is Verdict.MALICIOUS and h1.confidence == 90
    assert h1.actors == ["Sofacy"] and h1.malware == ["Cobalt Strike"]
    assert h1.attack_techniques == ["T1071"] and h1.tlp == "tlp:amber"
    assert h1.source_ref == "https://misp.test/events/view/42"
    assert h2.verdict is Verdict.SUSPICIOUS and h2.confidence == 40


def test_misp_warninglist_is_benign(make_app, router):
    router.add("POST", "https://misp.test/attributes/restSearch", {"response": {"Attribute": [
        {"event_id": "1", "to_ids": True, "value": "8.8.8.8",
         "warnings": [{"warninglist_name": "List of known public DNS resolvers"}]}]}})
    app = make_app([MISP], secrets=SECRETS)
    (h,) = app.registry.instances["misp-main"].lookup(parse("8.8.8.8"))
    assert h.verdict is Verdict.BENIGN


def test_misp_auth_error_is_readable(make_app, router):
    router.add("GET", "https://misp.test/servers/getVersion", lambda r: httpx.Response(403))
    app = make_app([MISP], secrets=SECRETS)
    res = app.registry.instances["misp-main"].safe_health_check()
    assert not res.ok and "authentication" in res.message
    assert "misp-secret-key-123" not in res.message


def test_missing_secret_reported(make_app, router):
    app = make_app([MISP], secrets={})
    res = app.registry.instances["misp-main"].safe_health_check()
    assert not res.ok and "kestrel secrets set misp-main/api_key" in res.message


# --- Group-IB ---------------------------------------------------------------
def test_groupib_lookup(make_app, router):
    base = "https://tap.group-ib.com/api/v2/"
    router.add("GET", base + "search", fixture("groupib_search.json"))
    router.add("GET", base + "apt/threat", fixture("groupib_apt_threat.json"))
    router.add("GET", base + "suspicious_ip/scanner", fixture("groupib_scanner.json"))
    app = make_app([GIB], secrets=SECRETS)
    hits = app.registry.instances["groupib"].lookup(parse("91.92.93.94"))

    assert router.calls[0].headers["Authorization"].startswith("Basic ")
    paths = [c.url.path for c in router.calls]
    assert "/api/v2/compromised/account_group" not in paths  # excluded by default
    assert "/api/v2/malware/cnc" not in paths  # count 0

    apt, scan = hits
    assert apt.verdict is Verdict.MALICIOUS and apt.confidence == 90
    assert apt.actors == ["APT28"] and apt.malware == ["X-Agent"]
    assert apt.attack_techniques == ["T1566.001"] and apt.tlp == "amber"
    assert scan.verdict is Verdict.SUSPICIOUS and scan.confidence == 60


def test_unknown_connector_type_is_config_error(make_app):
    app = make_app([{"id": "x", "type": "nope"}])
    assert "unknown connector type" in app.registry.errors["x"]
