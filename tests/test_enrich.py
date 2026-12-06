import httpx

from kestrel.ioc import parse
from kestrel.models import Verdict
from tests.conftest import GIB, MISP, SECRETS, fixture

GIB_BASE = "https://tap.group-ib.com/api/v2/"


def _routes(router):
    router.add("POST", "https://misp.test/attributes/restSearch", fixture("misp_restsearch.json"))
    router.add("GET", GIB_BASE + "search", fixture("groupib_search.json"))
    router.add("GET", GIB_BASE + "apt/threat", fixture("groupib_apt_threat.json"))
    router.add("GET", GIB_BASE + "suspicious_ip/scanner", fixture("groupib_scanner.json"))


def test_enrich_merges_sources_and_audits(make_app, router):
    _routes(router)
    app = make_app([MISP, GIB], secrets=SECRETS)
    (r,) = app.enricher().enrich([parse("91.92.93[.]94")])
    assert r.verdict is Verdict.MALICIOUS and r.score >= 70
    assert {h.instance for h in r.hits} == {"misp-main", "groupib"}
    assert set(r.actors) == {"APT28", "Sofacy"}
    assert app.audit.verify() == (True, 1, "audit log intact")


def test_cache_avoids_second_call(make_app, router):
    _routes(router)
    app = make_app([MISP], secrets=SECRETS)
    e = app.enricher()
    e.enrich([parse("91.92.93.94")])
    e.enrich([parse("91.92.93.94")])
    assert len(router.calls) == 1
    e.enrich([parse("91.92.93.94")], use_cache=False)
    assert len(router.calls) == 2


def test_internal_ioc_never_sent_to_external_tip(make_app, router):
    _routes(router)
    app = make_app([MISP, GIB], secrets=SECRETS)
    r1, r2 = app.enricher().enrich([parse("10.20.30.40"), parse("fileserver.corp.local")])
    assert all(c.url.host != "tap.group-ib.com" for c in router.calls)
    assert "internal" in r1.skipped["groupib"] and "internal" in r2.skipped["groupib"]
    assert sum(c.url.host == "misp.test" for c in router.calls) == 2  # internal MISP still used


def test_one_source_failing_keeps_others(make_app, router):
    _routes(router)
    router.routes.insert(0, ("GET", GIB_BASE + "search", lambda r: httpx.Response(503)))
    app = make_app([MISP, GIB], secrets=SECRETS)
    (r,) = app.enricher().enrich([parse("91.92.93.94")])
    assert "server error" in r.errors["groupib"]
    assert r.hits and r.verdict is Verdict.MALICIOUS


def test_blocked_host_reported_not_called(make_app, router):
    _routes(router)
    app = make_app([MISP], main={"network": {"egress_allowlist": []}}, secrets=SECRETS)
    (r,) = app.enricher().enrich([parse("91.92.93.94")])
    assert "egress_allowlist" in r.errors["misp-main"]
    assert router.calls == []
