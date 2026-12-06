"""Splunk / Splunk Enterprise Security connector.

- siem.search: REST search jobs API (services/search/jobs), any Splunk.
- siem.alerts: ES notables (ES 7.x) / findings (ES 8.x) via the `notable` macro.
- siem.update_alert (write, approval only): services/notable_update.

Auth: Splunk authentication token (Bearer) on the management port (8089).
Use a role limited to the indexes Kestrel needs; it needs ES "edit_notable_events"
only if you enable alert updates.

[TO VERIFY on your servers] ES 8.x keeps the notable index and the
notable_update endpoint for findings, but status values differ per
deployment. Set `status_ids` in settings to match your ES status list.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
from pydantic import BaseModel, Field

from kestrel.connectors._util import as_list, find_techniques, first, parse_time, poll
from kestrel.connectors.base import (
    SIEM_ALERTS, SIEM_SEARCH, SIEM_UPDATE_ALERT, Connector, ConnectorError, ConnectorUnavailable,
    HealthResult, SiemAlerts, SiemSearch, SiemUpdateAlert, raise_for_status,
)
from kestrel.models import Alert, Entities, Event, SearchResult, Severity

_ES_DEFAULT_STATUS_IDS = {"new": 1, "in_progress": 2, "pending": 3, "resolved": 4, "closed": 5}


def _spl_quote(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def splunk_time(dt: datetime) -> str:
    return str(int(dt.timestamp()))


class SplunkConnector(Connector, SiemSearch, SiemAlerts, SiemUpdateAlert):
    type = "splunk"
    kind = "siem"
    capabilities = frozenset({SIEM_SEARCH, SIEM_ALERTS, SIEM_UPDATE_ALERT})
    secret_roles = ("token",)
    language = "spl"

    class Settings(BaseModel):
        base_url: str  # https://splunk-sh:8089
        verify_tls: bool = True
        ca_bundle: str | None = None
        timeout_s: float = 60.0
        search_timeout_s: float = 300.0
        max_results: int = Field(default=1000, ge=1, le=50000)
        enterprise_security: bool = True
        es_version: str = "auto"  # "auto", "7", "8"
        status_ids: dict[str, int] = Field(default_factory=lambda: dict(_ES_DEFAULT_STATUS_IDS))
        allow_updates: bool = False  # siem.update_alert stays off until you enable it

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        caps = {SIEM_SEARCH}
        if self.settings.enterprise_security:
            caps.add(SIEM_ALERTS)
            if self.settings.allow_updates:
                caps.add(SIEM_UPDATE_ALERT)
        self.capabilities = frozenset(caps)
        self._sleep = None  # tests replace this

    def _client(self) -> httpx.Client:
        s = self.settings
        return self.ctx.http.client(
            s.base_url.rstrip("/") + "/", verify_tls=s.verify_tls, timeout_s=s.timeout_s,
            ca_bundle=s.ca_bundle,
            headers={"Authorization": "Bearer " + self.secret("token")},
        )

    def _call(self, c: httpx.Client, method: str, path: str, **kw) -> Any:
        params = dict(kw.pop("params", {}) or {})
        params.setdefault("output_mode", "json")
        try:
            r = c.request(method, path, params=params, **kw)
        except httpx.TimeoutException as e:
            raise ConnectorUnavailable("splunk: timed out") from e
        raise_for_status(r, "splunk")
        return r.json() if r.content else {}

    # --- health / version -------------------------------------------------
    def es_major(self, c: httpx.Client) -> int | None:
        if not self.settings.enterprise_security:
            return None
        if self.settings.es_version != "auto":
            return int(str(self.settings.es_version).split(".")[0])
        try:
            data = self._call(c, "GET", "services/apps/local/SplunkEnterpriseSecuritySuite")
            v = data["entry"][0]["content"].get("version", "0")
            return int(str(v).split(".")[0])
        except (ConnectorError, KeyError, IndexError, ValueError):
            return None

    def health_check(self) -> HealthResult:
        with self._client() as c:
            info = self._call(c, "GET", "services/server/info")
            ver = info["entry"][0]["content"].get("version", "?")
            es = self.es_major(c)
        msg = f"Splunk {ver}" + (f", ES {es}.x" if es else ", ES not detected" if self.settings.enterprise_security else "")
        return HealthResult(True, msg, {"version": ver, "es_major": es})

    # --- search -----------------------------------------------------------
    def search(self, query: str, earliest: str, latest: str, limit: int) -> SearchResult:
        q = query.strip()
        if not (q.startswith("|") or q.lower().startswith("search ")):
            q = "search " + q
        limit = min(limit, self.settings.max_results)
        with self._client() as c:
            job = self._call(c, "POST", "services/search/jobs", data={
                "search": q, "earliest_time": earliest, "latest_time": latest or "now",
                "exec_mode": "normal", "output_mode": "json",
            })
            sid = job.get("sid")
            if not sid:
                raise ConnectorError("splunk: no search id returned")

            def done():
                st = self._call(c, "GET", f"services/search/jobs/{sid}")["entry"][0]["content"]
                if st.get("isFailed") or st.get("dispatchState") == "FAILED":
                    msgs = "; ".join(m.get("text", "") for m in st.get("messages", []) if isinstance(m, dict))
                    raise ConnectorError(f"splunk: search failed {msgs}".strip())
                return st if st.get("isDone") or st.get("dispatchState") == "DONE" else None

            st = poll(done, timeout_s=self.settings.search_timeout_s, sleep=self._sleep)
            if st is None:
                try:
                    self._call(c, "POST", f"services/search/jobs/{sid}/control", data={"action": "cancel"})
                finally:
                    raise ConnectorUnavailable("splunk: search did not finish in time (cancelled)")
            res = self._call(c, "GET", f"services/search/jobs/{sid}/results", params={"count": limit})
        rows = res.get("results", [])
        total = int(st.get("resultCount", len(rows)) or len(rows))
        return SearchResult(instance=self.id, language="spl", query=q, job_id=sid,
                            events=[self._event(r) for r in rows], total=total, truncated=total > len(rows))

    @staticmethod
    def _event(r: dict[str, Any]) -> Event:
        def one(*keys):
            v = first(r, *keys)
            return v[0] if isinstance(v, list) else v
        return Event(
            time=parse_time(r.get("_time")), source=str(r.get("sourcetype") or r.get("source") or ""),
            host=one("dest", "dvc", "host", "ComputerName"), user=one("user", "src_user", "User"),
            src_ip=one("src_ip", "src"), dst_ip=one("dest_ip", "dest"),
            process=one("process_path", "process_name", "Image"),
            cmdline=one("CommandLine", "cmdline", "process"),  # CIM "process" = full command line
            hash=one("file_hash", "sha256", "SHA256", "md5", "hash"), url=one("url"), action=one("action"),
            fields={k: v for k, v in r.items() if not k.startswith("_") or k in ("_raw", "_time")},
        )

    # --- ES alerts --------------------------------------------------------
    _NOTABLE_FIELDS = ("_time event_id rule_id rule_name rule_title search_name urgency severity status "
                       "status_label owner src dest user dvc orig_host file_hash url description "
                       "annotations.mitre_attack.mitre_technique_id")

    def _alert(self, r: dict[str, Any]) -> Alert:
        ent = Entities(
            hosts=as_list(first(r, "dest", "dvc", "orig_host")),
            users=as_list(r.get("user")), ips=[x for x in as_list(r.get("src")) if x[:1].isdigit()],
            hashes=as_list(r.get("file_hash")), urls=as_list(r.get("url")),
        )
        return Alert(
            source=self.type, instance=self.id, source_id=str(r.get("event_id") or r.get("rule_id")),
            title=str(first(r, "rule_title", "rule_name", "search_name") or "notable"),
            severity=Severity.parse(first(r, "urgency", "severity")),
            status=str(first(r, "status_label", "status") or "new").lower(),
            created_at=parse_time(r.get("_time")), rule_name=first(r, "rule_name", "search_name"),
            description=r.get("description"),
            attack_techniques=find_techniques(r.get("annotations.mitre_attack.mitre_technique_id") or []),
            entities=ent, raw=r,
        )

    def list_alerts(self, since: datetime, limit: int, status: str | None = None) -> list[Alert]:
        filt = f" | search status_label={_spl_quote(status)}" if status else ""
        q = f"search `notable`{filt} | head {int(limit)} | fields {self._NOTABLE_FIELDS}"
        res = self.search(q, splunk_time(since), "now", limit)
        return [self._alert(e.fields) for e in res.events]

    def get_alert(self, source_id: str) -> Alert:
        q = f"search `notable` | search event_id={_spl_quote(source_id)} | head 1"
        res = self.search(q, "0", "now", 1)
        if not res.events:
            raise ConnectorError(f"splunk: notable {source_id} not found")
        return self._alert(res.events[0].fields)

    def update_alert(self, source_id: str, status: str | None, comment: str | None) -> str:
        if not self.settings.allow_updates:
            raise ConnectorError("splunk: alert updates are disabled (settings.allow_updates)")
        data: dict[str, Any] = {"ruleUIDs": [source_id]}
        if status:
            if status not in self.settings.status_ids:
                raise ConnectorError(f"splunk: unknown status '{status}' (known: {sorted(self.settings.status_ids)})")
            data["status"] = self.settings.status_ids[status]
        if comment:
            data["comment"] = comment
        with self._client() as c:
            res = self._call(c, "POST", "services/notable_update", data=data)
        if isinstance(res, dict) and res.get("success") is False:
            raise ConnectorError(f"splunk: update failed: {res.get('message', '')}")
        return f"notable {source_id} updated" + (f" to {status}" if status else "")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
