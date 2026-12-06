from datetime import datetime, timedelta, timezone

from kestrel.config import ScoringConfig
from kestrel.ioc import parse
from kestrel.models import IntelHit, Verdict
from kestrel.scoring import score

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
OBS = parse("91.92.93.94")


def hit(source, verdict, conf=80, days_ago=1):
    return IntelHit(source=source, instance=source, verdict=verdict, confidence=conf,
                    last_seen=NOW - timedelta(days=days_ago))


def test_no_hits_is_unknown():
    r = score(OBS, [], ScoringConfig(), NOW)
    assert (r.score, r.verdict) == (0, Verdict.UNKNOWN)


def test_single_malicious():
    r = score(OBS, [hit("misp", Verdict.MALICIOUS)], ScoringConfig(), NOW)
    assert r.verdict is Verdict.MALICIOUS and r.score == 100


def test_corroboration_bonus_caps_at_100():
    r = score(OBS, [hit("misp", Verdict.SUSPICIOUS), hit("groupib", Verdict.SUSPICIOUS)], ScoringConfig(), NOW)
    assert r.score == 70 and r.verdict is Verdict.MALICIOUS
    assert any("2 sources agree" in line for line in r.explanation)


def test_old_hit_weighs_less_than_fresh_benign():
    old_bad = hit("misp", Verdict.MALICIOUS, conf=80, days_ago=720)
    fresh_ok = hit("groupib", Verdict.BENIGN, conf=80, days_ago=1)
    r = score(OBS, [old_bad, fresh_ok], ScoringConfig(), NOW)
    assert r.score < 40


def test_unknown_hits_are_informational_only():
    r = score(OBS, [hit("groupib", Verdict.UNKNOWN)], ScoringConfig(), NOW)
    assert r.verdict is Verdict.UNKNOWN and r.score == 0
    assert "informational" in r.explanation[0]


def test_benign_verdict():
    r = score(OBS, [hit("misp", Verdict.BENIGN)], ScoringConfig(), NOW)
    assert r.verdict is Verdict.BENIGN
