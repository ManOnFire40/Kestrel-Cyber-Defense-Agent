"""IOC scoring: merges hits from all sources into one 0-100 score.

[GUESS] The formula is a starting point to tune with real cases:
  - each hit contributes its verdict value (malicious 100, suspicious 60,
    benign 0; unknown is ignored)
  - weighted by source weight x confidence x freshness decay
    (half-life ``half_life_days``, floor ``min_decay``)
  - weighted average, plus a bonus when 2+ different sources agree it is bad
"""
from __future__ import annotations

from datetime import datetime, timezone

from kestrel.config import ScoringConfig
from kestrel.models import IntelHit, IocScore, Observable, Verdict

_VALUE = {Verdict.MALICIOUS: 100, Verdict.SUSPICIOUS: 60, Verdict.BENIGN: 0}


def _decay(hit: IntelHit, cfg: ScoringConfig, now: datetime) -> float:
    seen = hit.last_seen or hit.first_seen
    if seen is None:
        return 1.0
    age_days = max((now - seen).total_seconds() / 86400.0, 0.0)
    return max(0.5 ** (age_days / cfg.half_life_days), cfg.min_decay)


def score(obs: Observable, hits: list[IntelHit], cfg: ScoringConfig,
          now: datetime | None = None) -> IocScore:
    now = now or datetime.now(timezone.utc)
    num = den = 0.0
    lines: list[str] = []
    bad_sources: set[str] = set()
    benign_seen = False
    for h in hits:
        if h.verdict is Verdict.UNKNOWN:
            lines.append(f"{h.instance}: informational ({h.title or 'no title'})")
            continue
        w = cfg.source_weights.get(h.source, 1.0) * (h.confidence / 100.0) * _decay(h, cfg, now)
        num += _VALUE[h.verdict] * w
        den += w
        if h.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            bad_sources.add(h.source)
        else:
            benign_seen = True
        when = (h.last_seen or h.first_seen)
        lines.append(
            f"{h.instance}: {h.verdict.value} (confidence {h.confidence}"
            + (f", last seen {when.date()}" if when else "") + ")"
            + (f" - {h.title}" if h.title else "")
        )

    if den == 0:
        return IocScore(observable=obs, score=0, verdict=Verdict.UNKNOWN,
                        explanation=lines or ["no intelligence found"], hits=hits)

    s = num / den
    if len(bad_sources) >= 2:
        s += cfg.corroboration_bonus
        lines.append(f"+{cfg.corroboration_bonus}: {len(bad_sources)} sources agree")
    s_int = int(round(min(max(s, 0), 100)))

    if s_int >= cfg.malicious_threshold:
        verdict = Verdict.MALICIOUS
    elif s_int >= cfg.suspicious_threshold:
        verdict = Verdict.SUSPICIOUS
    elif benign_seen and s_int < 20:
        verdict = Verdict.BENIGN
    else:
        verdict = Verdict.UNKNOWN
    return IocScore(observable=obs, score=s_int, verdict=verdict, explanation=lines, hits=hits)
