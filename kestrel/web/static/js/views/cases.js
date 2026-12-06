// Cases: list, and one case with timeline, linked items, notes, actions, report.
import { api } from "../api.js";
import { clear, download, empty, h, tail, toast, viewHead, when } from "../dom.js";

const STATUSES = ["open", "investigating", "contained", "closed"];

export async function renderList(view, { go }) {
  const title = h("input", { type: "text", placeholder: "What happened, in a few words", "aria-label": "Case title", style: "flex:1;min-width:16rem" });
  const sev = h("select", { "aria-label": "Severity" }, ["low", "medium", "high", "critical"].map((s) => h("option", { value: s }, s[0].toUpperCase() + s.slice(1))));
  sev.value = "medium";
  const body = h("div");
  clear(view,
    viewHead("Cases", "Incidents you're working, with everything Kestrel and you have added."),
    h("form", { class: "panel row", style: "margin-bottom:1rem", onsubmit: async (e) => {
      e.preventDefault();
      if (!title.value.trim()) { title.focus(); return; }
      try { const c = await api.post("/api/cases", { title: title.value.trim(), severity: sev.value }); go(`#/cases/${c.id}`); }
      catch (err) { toast(err.message, "error"); }
    } }, title, sev, h("button", { class: "btn primary", type: "submit" }, "Open case")),
    body);
  const list = await api.get("/api/cases");
  if (!list.length) { clear(body, empty("No cases yet", "Open one above, or from an alert on the Alerts page.")); return; }
  clear(body, h("div", { class: "panel flush" }, h("table", { class: "grid" },
    h("thead", {}, h("tr", {}, h("th", {}, h("span", { class: "sr-only" }, "Severity")), h("th", {}, "Case"), h("th", {}, "Status"), h("th", {}, "Updated"))),
    h("tbody", {}, list.map((c) => {
      const tr = h("tr", { tabindex: "0" },
        h("td", {}, tail(c.severity, false)),
        h("td", {}, h("span", { class: "data faint small" }, c.id), h("div", {}, c.title)),
        h("td", {}, h("span", { class: "status-pill", "data-s": c.status }, c.status)),
        h("td", { class: "muted nowrap" }, when(c.updated_at)));
      tr.onclick = () => go(`#/cases/${c.id}`);
      tr.onkeydown = (e) => { if (e.key === "Enter") go(`#/cases/${c.id}`); };
      return tr;
    })))));
}

export async function renderCase(view, { id, agent, go }) {
  let k;
  try { k = await api.get(`/api/cases/${encodeURIComponent(id)}`); }
  catch (e) { clear(view, viewHead("Case not found"), h("div", { class: "notice error" }, e.message)); return; }

  agent.setContext({ label: `${k.id}: ${k.title}`, mode: "ir", caseId: k.id,
    prompt: `We are working case ${k.id} ("${k.title}").` });

  const statusSel = h("select", { "aria-label": "Case status" }, STATUSES.map((s) => h("option", { value: s }, s[0].toUpperCase() + s.slice(1))));
  statusSel.value = k.status;
  statusSel.onchange = async () => {
    try { await api.post(`/api/cases/${k.id}/status`, { status: statusSel.value }); toast(`Status set to ${statusSel.value}.`, "ok"); }
    catch (e) { toast(e.message, "error"); statusSel.value = k.status; }
  };
  const report = async () => {
    try { download(`${k.id}-report.md`, await api.get(`/api/cases/${k.id}/report`)); toast("Report downloaded. It's also saved in the case folder.", "ok"); }
    catch (e) { toast(e.message, "error"); }
  };

  // timeline entry form
  const tDesc = h("input", { type: "text", placeholder: "What happened", "aria-label": "Timeline entry", style: "flex:1;min-width:12rem" });
  const tTime = h("input", { type: "datetime-local", "aria-label": "When it happened" });
  const addTimeline = async (e) => {
    e.preventDefault();
    if (!tDesc.value.trim()) return;
    try {
      await api.post(`/api/cases/${k.id}/timeline`, { description: tDesc.value.trim(), time: tTime.value ? new Date(tTime.value).toISOString() : null });
      renderCase(view, { id, agent, go });
    } catch (err) { toast(err.message, "error"); }
  };
  const nTitle = h("input", { type: "text", placeholder: "Title", "aria-label": "Note title" });
  const nText = h("textarea", { rows: 3, placeholder: "Finding, decision or context", "aria-label": "Note text" });
  const addNote = async (e) => {
    e.preventDefault();
    if (!nTitle.value.trim()) { nTitle.focus(); return; }
    try { await api.post(`/api/cases/${k.id}/notes`, { title: nTitle.value.trim(), text: nText.value }); renderCase(view, { id, agent, go }); }
    catch (err) { toast(err.message, "error"); }
  };

  const groups = { alert: "Alerts", observable: "Indicators", asset: "Hosts" };
  const byKind = (kind) => k.links.filter((l) => l.kind === kind);
  const iocs = byKind("observable").map((l) => l.ref.split(":").slice(1).join(":"));

  clear(view,
    viewHead(k.title, null,
      h("button", { class: "btn", type: "button", onclick: report }, "Download report"),
      h("button", { class: "btn primary", type: "button", onclick: () => agent.ask("Review this case. Summarise what we know, the scope, and what to do next.") }, "Review with Kestrel")),
    h("div", { class: "row", style: "margin:-.6rem 0 1rem" },
      h("span", { class: "data faint" }, k.id), tail(k.severity), statusSel,
      h("span", { class: "muted small" }, `Opened ${when(k.created_at)}`)),
    k.summary ? h("section", { class: "panel", style: "margin-bottom:1rem" }, h("h2", {}, "Summary"), h("p", { style: "margin:0;max-width:75ch;white-space:pre-wrap" }, k.summary)) : null,
    h("div", { class: "case-layout" },
      h("div", { class: "stack" },
        h("section", { class: "panel" }, h("h2", {}, "Timeline"),
          k.timeline.length ? h("ol", { class: "timeline" }, k.timeline.map((t) => h("li", { "data-by": t.added_by },
            h("time", { datetime: t.ts }, when(t.ts)), h("div", {}, t.description),
            h("div", { class: "by" }, `${t.added_by === "kestrel" ? "Added by Kestrel" : `Added by ${t.added_by}`}${t.source_ref ? `, from ${t.source_ref}` : ""}`))))
            : h("p", { class: "faint small" }, "No entries yet. Add what happened and when, or ask Kestrel to build the timeline from the data."),
          h("form", { class: "row", style: "margin-top:.6rem", onsubmit: addTimeline }, tDesc, tTime, h("button", { class: "btn", type: "submit" }, "Add"))),
        h("section", { class: "panel" }, h("h2", {}, "Notes and evidence"),
          k.evidence.length ? h("ul", { class: "tally" }, k.evidence.map((e) => h("li", {},
            h("details", { style: "flex:1" }, h("summary", {}, `${e.title} `, h("span", { class: "faint small" }, `${e.kind}, ${e.added_by}`)),
              e.content ? h("pre", { class: "block" }, e.content) : e.path ? h("p", { class: "data small" }, e.path) : null),
            h("span", { class: "faint small" }, when(e.added_at)))))
            : h("p", { class: "faint small" }, "Nothing yet. Searches Kestrel runs for this case are saved here."),
          h("form", { class: "stack", style: "margin-top:.6rem;gap:.5rem", onsubmit: addNote }, nTitle, nText,
            h("div", { class: "row end" }, h("button", { class: "btn", type: "submit" }, "Add note"))))),
      h("div", { class: "stack" },
        Object.entries(groups).map(([kind, label]) => h("section", { class: "panel" }, h("h2", {}, label),
          byKind(kind).length ? h("ul", { class: "tally" }, byKind(kind).map((l) => h("li", {}, h("span", { class: "data small", style: "overflow-wrap:anywhere" }, l.ref), h("span", { class: "faint small" }, l.label || ""))))
            : h("p", { class: "faint small" }, `No ${label.toLowerCase()} linked.`),
          kind === "observable" && iocs.length ? h("button", { class: "btn small", type: "button", style: "margin-top:.5rem", onclick: () => go("#/intel", { text: iocs.join("\n") }) }, "Look these up") : null)),
        h("section", { class: "panel" }, h("h2", {}, "Response actions"),
          k.actions.length ? h("ul", { class: "tally" }, k.actions.map((a) => h("li", {},
            h("span", {}, `${a.capability} on `, h("span", { class: "data" }, a.target)),
            h("span", { class: "status-pill", "data-s": a.status === "done" ? "contained" : a.status }, a.status))))
            : h("p", { class: "faint small" }, "None proposed."),
          k.actions.some((a) => a.status === "proposed") ? h("a", { class: "btn small", href: "#/approvals", style: "margin-top:.5rem" }, "Review waiting actions") : null))));
}
