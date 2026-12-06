"""Case management: cases, linked alerts/IOCs, timeline, evidence, report."""
from __future__ import annotations

import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from kestrel.audit import AuditLog
from kestrel.storage import Storage, actions, case_links, cases, evidence, timeline

STATUSES = ("open", "investigating", "contained", "closed")
SEVERITIES = ("low", "medium", "high", "critical")


class CaseError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


class CaseManager:
    def __init__(self, storage: Storage, audit: AuditLog, cases_dir: Path):
        self.s = storage
        self.audit = audit
        self.dir = cases_dir

    def _next_id(self, c) -> str:
        year = _now().year
        prefix = f"KES-{year}-"
        last = c.execute(select(func.max(cases.c.id)).where(cases.c.id.like(prefix + "%"))).scalar()
        n = int(last.rsplit("-", 1)[1]) + 1 if last else 1
        return f"{prefix}{n:04d}"

    def create(self, title: str, severity: str = "medium", actor: str = "analyst",
               tlp: str | None = "amber") -> str:
        if severity not in SEVERITIES:
            raise CaseError(f"severity must be one of {SEVERITIES}")
        now = _now()
        with self.s.engine.begin() as c:
            cid = self._next_id(c)
            c.execute(cases.insert().values(id=cid, title=title.strip()[:500], status="open",
                                            severity=severity, owner=None, tlp=tlp,
                                            created_at=now, updated_at=now))
        (self.dir / cid / "evidence").mkdir(parents=True, exist_ok=True)
        self.audit.append(actor, "case.create", cid, {"title": title, "severity": severity})
        return cid

    def get(self, cid: str) -> dict[str, Any]:
        with self.s.engine.connect() as c:
            row = c.execute(select(cases).where(cases.c.id == cid)).mappings().first()
            if not row:
                raise CaseError(f"no case {cid}")
            out = dict(row)
            out["links"] = [dict(r) for r in c.execute(
                select(case_links).where(case_links.c.case_id == cid).order_by(case_links.c.id)).mappings()]
            out["timeline"] = [dict(r) for r in c.execute(
                select(timeline).where(timeline.c.case_id == cid).order_by(timeline.c.ts, timeline.c.id)).mappings()]
            out["evidence"] = [dict(r) for r in c.execute(
                select(evidence).where(evidence.c.case_id == cid).order_by(evidence.c.id)).mappings()]
            out["actions"] = [dict(r) for r in c.execute(
                select(actions).where(actions.c.case_id == cid).order_by(actions.c.id)).mappings()]
        return out

    def list(self, status: str | None = None) -> list[dict[str, Any]]:
        q = select(cases).order_by(cases.c.created_at.desc())
        if status:
            q = q.where(cases.c.status == status)
        with self.s.engine.connect() as c:
            return [dict(r) for r in c.execute(q).mappings()]

    def _touch(self, c, cid: str, **values) -> None:
        res = c.execute(update(cases).where(cases.c.id == cid).values(updated_at=_now(), **values))
        if res.rowcount == 0:
            raise CaseError(f"no case {cid}")

    def set_status(self, cid: str, status: str, actor: str = "analyst") -> None:
        if status not in STATUSES:
            raise CaseError(f"status must be one of {STATUSES}")
        with self.s.engine.begin() as c:
            self._touch(c, cid, status=status, closed_at=_now() if status == "closed" else None)
        self.audit.append(actor, "case.status", cid, {"status": status})

    def set_summary(self, cid: str, summary: str, actor: str = "analyst") -> None:
        with self.s.engine.begin() as c:
            self._touch(c, cid, summary=summary)
        self.audit.append(actor, "case.summary", cid, {"chars": len(summary)})

    def link(self, cid: str, kind: str, ref: str, label: str | None = None, actor: str = "analyst") -> bool:
        if kind not in ("alert", "observable", "asset"):
            raise CaseError("kind must be alert, observable or asset")
        try:
            with self.s.engine.begin() as c:
                self._touch(c, cid)
                c.execute(case_links.insert().values(case_id=cid, kind=kind, ref=ref, label=label,
                                                     added_by=actor, added_at=_now()))
        except IntegrityError:
            return False  # already linked
        self.audit.append(actor, "case.link", cid, {"kind": kind, "ref": ref})
        return True

    def add_timeline(self, cid: str, when: datetime | None, description: str,
                     source_ref: str | None = None, actor: str = "analyst") -> None:
        with self.s.engine.begin() as c:
            self._touch(c, cid)
            c.execute(timeline.insert().values(case_id=cid, ts=when or _now(), description=description[:4000],
                                               source_ref=source_ref, added_by=actor, added_at=_now()))
        self.audit.append(actor, "case.timeline", cid, {"description": description[:200]})

    def add_evidence(self, cid: str, kind: str, title: str, content: str | None = None,
                     file: Path | None = None, actor: str = "analyst") -> int:
        path = sha = None
        if file is not None:
            dst_dir = self.dir / cid / "evidence"
            dst_dir.mkdir(parents=True, exist_ok=True)
            dst = dst_dir / file.name
            shutil.copy2(file, dst)
            sha = hashlib.sha256(dst.read_bytes()).hexdigest()
            path = str(dst)
        elif content is not None:
            sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with self.s.engine.begin() as c:
            self._touch(c, cid)
            eid = c.execute(evidence.insert().values(
                case_id=cid, kind=kind, title=title[:500], content=content, path=path, sha256=sha,
                added_by=actor, added_at=_now())).inserted_primary_key[0]
        self.audit.append(actor, "case.evidence", cid, {"kind": kind, "title": title[:200], "sha256": sha})
        return int(eid)

    def report_markdown(self, cid: str) -> str:
        """Factual report from case data. The agent can add an executive summary
        with set_summary(); everything else comes straight from the record."""
        k = self.get(cid)
        lines = [f"# {k['id']}: {k['title']}", "",
                 f"- **Status:** {k['status']}  ",
                 f"- **Severity:** {k['severity']}  ",
                 f"- **TLP:** {k.get('tlp') or '-'}  ",
                 f"- **Opened:** {k['created_at']:%Y-%m-%d %H:%M} UTC  ",
                 f"- **Closed:** {k['closed_at']:%Y-%m-%d %H:%M} UTC" if k.get("closed_at") else "- **Closed:** -",
                 "", "## Summary", "", k.get("summary") or "_No summary yet._", ""]
        for kind, title in (("alert", "Alerts"), ("observable", "Indicators"), ("asset", "Assets")):
            items = [l for l in k["links"] if l["kind"] == kind]
            if items:
                lines += [f"## {title}", ""] + [f"- `{l['ref']}`" + (f" — {l['label']}" if l.get("label") else "")
                                                for l in items] + [""]
        lines += ["## Timeline", "", "| Time (UTC) | Event | Source | By |", "|---|---|---|---|"]
        for t in k["timeline"]:
            desc = t["description"].replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {t['ts']:%Y-%m-%d %H:%M:%S} | {desc} | {t.get('source_ref') or ''} | {t['added_by']} |")
        lines += ["", "## Actions", ""]
        if k["actions"]:
            lines += ["| # | Action | Target | Status | Approved by | Result |", "|---|---|---|---|---|---|"]
            for a in k["actions"]:
                lines.append(f"| {a['id']} | {a['capability']} ({a['instance']}) | {a['target']} | {a['status']} "
                             f"| {a.get('decided_by') or ''} | {(a.get('result') or '').replace('|', '/')} |")
        else:
            lines.append("_No response actions._")
        lines += ["", "## Evidence", ""]
        for e in k["evidence"]:
            lines.append(f"- [{e['kind']}] {e['title']} (sha256 `{(e.get('sha256') or '')[:16]}…`, by {e['added_by']})")
        if not k["evidence"]:
            lines.append("_None._")
        lines += ["", "---", "_Entries by `kestrel` were made by the AI assistant; all response actions "
                  "were approved by the named analyst._", ""]
        return "\n".join(lines)

    def write_report(self, cid: str) -> Path:
        out = self.dir / cid / "report.md"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.report_markdown(cid), encoding="utf-8")
        return out
