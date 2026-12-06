from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import update

from kestrel.actions import ActionError
from kestrel.cases import CaseError
from kestrel.storage import actions
from tests.conftest import KATA7, MISP, SECRETS


def test_case_lifecycle_and_report(make_app, tmp_path):
    app = make_app([])
    cm = app.cases()
    cid = cm.create("C2 beacon on FIN-PC-07", "high")
    assert cid.startswith("KES-") and cid.endswith("-0001")
    assert cm.create("second") .endswith("-0002")
    assert cm.link(cid, "observable", "domain:evil.example", "C2 domain")
    assert not cm.link(cid, "observable", "domain:evil.example")  # no duplicates
    cm.add_timeline(cid, datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc), "First beacon | seen", "kata-v7:77")
    f = tmp_path / "pcap.txt"
    f.write_text("data")
    cm.add_evidence(cid, "file", "capture", file=f)
    cm.set_summary(cid, "Host beaconed to C2.", actor="kestrel")
    cm.set_status(cid, "contained")
    md = cm.report_markdown(cid)
    assert "C2 beacon on FIN-PC-07" in md and "First beacon \\| seen" in md and "Host beaconed" in md
    assert (app.cfg.cases_dir / cid / "evidence" / "pcap.txt").exists()
    assert cm.write_report(cid).exists()
    with pytest.raises(CaseError):
        cm.set_status(cid, "bogus")
    assert app.audit.verify()[0]


def _isolation_app(make_app, router):
    router.add("POST", "https://kata7.test/kata/response_api/v1/EXT-1/settings", {})
    return make_app([KATA7])


def test_propose_approve_execute(make_app, router):
    app = _isolation_app(make_app, router)
    gate = app.actions()
    aid = gate.propose("edr.isolate", "kata-v7", "S-1", {"duration_s": 3600}, "C2 beacon confirmed")
    assert router.calls == []  # proposing does nothing
    assert [a["id"] for a in gate.pending()] == [aid]
    out = gate.approve_and_execute(aid, "mohamed")
    assert "isolation enabled" in out and len(router.calls) == 1
    a = gate.get(aid)
    assert a["status"] == "done" and a["decided_by"] == "mohamed"
    with pytest.raises(ActionError):  # cannot run twice
        gate.approve_and_execute(aid, "mohamed")


def test_agent_name_cannot_approve(make_app, router):
    app = _isolation_app(make_app, router)
    gate = app.actions()
    aid = gate.propose("edr.isolate", "kata-v7", "S-1", {}, "x")
    with pytest.raises(ActionError, match="human"):
        gate.approve_and_execute(aid, "kestrel")
    assert router.calls == []


def test_reject_and_expiry(make_app, router):
    app = _isolation_app(make_app, router)
    gate = app.actions()
    a1 = gate.propose("edr.isolate", "kata-v7", "S-1", {}, "x")
    a2 = gate.propose("edr.isolate", "kata-v7", "S-2", {}, "y")
    gate.reject(a1, "mohamed", "not enough evidence")
    with app.storage.engine.begin() as c:
        c.execute(update(actions).where(actions.c.id == a2)
                  .values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
    assert gate.pending() == []
    with pytest.raises(ActionError):
        gate.approve_and_execute(a2, "mohamed")
    assert router.calls == []


def test_invalid_proposals_refused(make_app, router):
    app = make_app([KATA7, MISP], secrets=SECRETS)
    gate = app.actions()
    with pytest.raises(ActionError, match="not a supported"):
        gate.propose("edr.wipe", "kata-v7", "S-1", {}, "x")
    with pytest.raises(ActionError, match="cannot do"):
        gate.propose("tip.add_sighting", "misp-main", "1.2.3.4", {}, "x")  # sightings disabled by default
    with pytest.raises(ActionError, match="hashes"):
        gate.propose("edr.prevent", "kata-v7", "all", {}, "x")


def test_failed_execution_is_recorded(make_app, router):
    import httpx
    router.add("POST", "https://kata7.test/kata/response_api/v1/EXT-1/settings", lambda r: httpx.Response(403))
    app = make_app([KATA7])
    gate = app.actions()
    aid = gate.propose("edr.isolate", "kata-v7", "S-1", {}, "x")
    out = gate.approve_and_execute(aid, "mohamed")
    assert out.startswith("failed") and gate.get(aid)["status"] == "failed"
