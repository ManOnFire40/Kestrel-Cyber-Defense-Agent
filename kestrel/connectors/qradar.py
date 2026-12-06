"""IBM QRadar connector.

- siem.search: Ariel searches (AQL) via /api/ariel/searches.
- siem.alerts: offenses via /api/siem/offenses.
- siem.update_alert (write, approval only): close offense / add note.

Auth: an authorized service token in the SEC header. Give it a security
profile and user role limited to what Kestrel needs. Set ``api_version`` to a
version your console supports (Admin > Interactive API docs).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import httpx
from pydantic import BaseModel, Field

from kestrel.connectors._util import first, parse_time, poll
from kestrel.connectors.base import (
    SIEM_ALERTS, SIEM_SEARCH, SIEM_UPDATE_ALERT, Connector, ConnectorError, ConnectorUnavailable,
    HealthResult, SiemAlerts, SiemSearch, SiemUpdateAlert, raise_for_status,
)
from kestrel.models import Alert, Entities, Event, SearchResult, Severity

_REL = re.compile(r"^-(\d+)([mhd])$")
_UNIT = {"m": "MINUTES", "h": "HOURS", "d": "DAYS"}


def with_timerange(aql: str, earliest: str, latest: str, limit: int) -> str:
    """Adds LIMIT and a time clause unless the query already has them.
    earliest: relative like -24h/-7d/-30m, or ISO time. latest: 'now' or ISO."""
    q = aql.strip().rstrip(";")
    has_time = re.search(r"\b(LAST\s+\d+|START\s+'|START\s+\d)", q, re.I)
    if not re.search(r"\bLIMIT\s+\d+", q, re.I):
        q += f" LIMIT {int(limit)}"
    if not has_time:
        m = _REL.match(earliest.strip())
        if m and latest in ("", "now", None):
            q += f" LAST {m.group(1)} {_UNIT[m.group(2)]}"
        else:
            start = parse_time(earliest)
            stop = parse_time(latest) if latest not in ("", "now", None) else datetime.now(timezone.utc)
            if start is None or stop is None:
                raise ConnectorError(f"qradar: cannot use time range {earliest!r}..{latest!r}")
            fmt = "%Y-%m-%d %H:%M:%S"
            q += f" START '{start.strftime(fmt)}' STOP '{stop.strftime(fmt)}'"
    return q


def _ms(v: Any) -> datetime | None:
    if isinstance(v, (int, float)) and v > 10_000_000_000:
        return datetime.fromtimestamp(v / 1000, tz=timezone.utc)
    return parse_time(v)


class QRadarConnector(Connector, SiemSearch, SiemAlerts, SiemUpdateAlert):
    type = "qradar"
    kind = "siem"
    capabilities = frozenset({SIEM_SEARCH, SIEM_ALERTS, SIEM_UPDATE_ALERT})
    secret_roles = ("token",)
    language = "aql"

    class Settings(BaseModel):
        base_url: str  # https://qradar-console
        api_version: str = "20.0"
        verify_tls: bool = True
        ca_bundle: str | None = None
        timeout_s: float = 60.0
        search_timeout_s: float = 300.0
        max_results: int = Field(default=1000, ge=1, le=50000)
        allow_updates: bool = False
        closing_reason_id: int | None = None  # required to close offenses

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        caps = {SIEM_SEARCH, SIEM_ALERTS}
        if self.settings.allow_updates:
            caps.add(SIEM_UPDATE_ALERT)
        self.capabilities = frozenset(caps)
        self._sleep = None

    def _client(self) -> httpx.Client:
        s = self.settings
        return self.ctx.http.client(
            s.base_url.rstrip("/") + "/api/", verify_tls=s.verify_tls, timeout_s=s.timeout_s,
            ca_bundle=s.ca_bundle,
            headers={"SEC": self.secret("token"), "Version": s.api_version, "Accept": "application/json"},
        )

    def _call(self, c: httpx.Client, method: str, path: str, **kw) -> Any:
        try:
            r = c.request(method, path, **kw)
        except httpx.TimeoutException as e:
            raise ConnectorUnavailable("qradar: timed out") from e
        if r.status_code == 422 or r.status_code == 409:
            try:
                msg = r.json().get("message", "")
            except ValueError:
                msg = ""
            raise ConnectorError(f"qradar: request rejected (HTTP {r.status_code}) {msg}".strip())
        raise_for_status(r, "qradar")
        return r.json() if r.content else {}

    def health_check(self) -> HealthResult:
        with self._client() as c:
            about = self._call(c, "GET", "system/about")
        v = about.get("release_name") or about.get("external_version") or "?"
        return HealthResult(True, f"QRadar {v} (API {self.settings.api_version})", about)

    # --- search -----------------------------------------------------------
    def search(self, query: str, earliest: str, latest: str, limit: int) -> SearchResult:
        limit = min(limit, self.settings.max_results)
        aql = with_timerange(query, earliest, latest, limit)
        with self._client() as c:
            job = self._call(c, "POST", "ariel/searches", params={"query_expression": aql})
            sid = job.get("search_id")
            if not sid:
                raise ConnectorError("qradar: no search id returned")

            def done():
                st = self._call(c, "GET", f"ariel/searches/{sid}")
                status = st.get("status")
                if status in ("ERROR", "CANCELED"):
                    errs = "; ".join(e.get("message", "") for e in st.get("error_messages", []) if isinstance(e, dict))
                    raise ConnectorError(f"qradar: search {status.lower()} {errs}".strip())
                return st if status == "COMPLETED" else None

            st = poll(done, timeout_s=self.settings.search_timeout_s, sleep=self._sleep)
            if st is None:
                try:
                    self._call(c, "DELETE", f"ariel/searches/{sid}")
                finally:
                    raise ConnectorUnavailable("qradar: search did not finish in time (cancelled)")
            res = self._call(c, "GET", f"ariel/searches/{sid}/results",
                             headers={"Range": f"items=0-{limit - 1}"})
        rows = res.get("events") or res.get("flows") or []
        total = st.get("record_count")
        return SearchResult(instance=self.id, language="aql", query=aql, job_id=sid,
                            events=[self._event(r) for r in rows], total=total,
                            truncated=bool(total and total > len(rows)))

    @staticmethod
    def _event(r: dict[str, Any]) -> Event:
        return Event(
            time=_ms(first(r, "starttime", "startTime", "devicetime")),
            source=str(first(r, "logsourcename", "LOGSOURCENAME(logsourceid)", "logsourceid") or ""),
            host=first(r, "hostname", "Hostname", "identityhostname"),
            user=first(r, "username", "userName"),
            src_ip=first(r, "sourceip", "sourceIP"), dst_ip=first(r, "destinationip", "destinationIP"),
            process=first(r, "Process Path", "Process Name", "processname"),
            cmdline=first(r, "Command", "Process CommandLine", "commandline"),
            hash=first(r, "SHA256 Hash", "MD5 Hash", "File Hash", "filehash"),
            url=first(r, "URL", "url"), action=first(r, "qidname", "QIDNAME(qid)", "eventname"),
            fields=r,
        )

    # --- offenses -----------------------------------------------------------
    def _alert(self, o: dict[str, Any]) -> Alert:
        src = str(o.get("offense_source") or "")
        is_ip = bool(re.match(r"^[\d.:a-fA-F]+$", src)) and ("." in src or ":" in src)
        ent = Entities(ips=[src] if is_ip else [], hosts=[] if is_ip or not src else [src])
        return Alert(
            source=self.type, instance=self.id, source_id=str(o.get("id")),
            title=" ".join(str(o.get("description") or f"offense {o.get('id')}").split()),
            severity=Severity.parse(o.get("magnitude") or o.get("severity") or 0),
            status=str(o.get("status", "OPEN")).lower(), created_at=_ms(o.get("start_time")),
            rule_name=", ".join(o.get("categories") or [])[:200] or None,
            description=f"{o.get('event_count', '?')} events, {o.get('source_count', '?')} sources, "
                        f"magnitude {o.get('magnitude', '?')}",
            entities=ent, raw=o,
        )

    def list_alerts(self, since: datetime, limit: int, status: str | None = None) -> list[Alert]:
        ms = int(since.timestamp() * 1000)
        st = (status or "OPEN").upper()
        params = {"filter": f'status="{st}" and start_time > {ms}', "sort": "-start_time"}
        with self._client() as c:
            rows = self._call(c, "GET", "siem/offenses", params=params,
                              headers={"Range": f"items=0-{int(limit) - 1}"})
        return [self._alert(o) for o in rows or []]

    def get_alert(self, source_id: str) -> Alert:
        if not str(source_id).isdigit():
            raise ConnectorError("qradar: offense id must be a number")
        with self._client() as c:
            return self._alert(self._call(c, "GET", f"siem/offenses/{source_id}"))

    def update_alert(self, source_id: str, status: str | None, comment: str | None) -> str:
        if not self.settings.allow_updates:
            raise ConnectorError("qradar: offense updates are disabled (settings.allow_updates)")
        if not str(source_id).isdigit():
            raise ConnectorError("qradar: offense id must be a number")
        done = []
        with self._client() as c:
            if comment:
                self._call(c, "POST", f"siem/offenses/{source_id}/notes", params={"note_text": comment})
                done.append("note added")
            if status in ("closed", "resolved"):
                if self.settings.closing_reason_id is None:
                    raise ConnectorError("qradar: set settings.closing_reason_id to close offenses")
                self._call(c, "POST", f"siem/offenses/{source_id}", params={
                    "status": "CLOSED", "closing_reason_id": self.settings.closing_reason_id})
                done.append("closed")
            elif status:
                self._call(c, "POST", f"siem/offenses/{source_id}/notes",
                           params={"note_text": f"Kestrel status: {status}"})
                done.append(f"status '{status}' has no QRadar equivalent, recorded as a note")
        return f"offense {source_id}: " + ", ".join(done or ["nothing to do"])
