// Alert queue: every SIEM notable/offense and EDR detection in one list.
import { api } from "../api.js";
import { ago, chips, clear, empty, h, tail, toast, viewHead, when } from "../dom.js";

const RANGES = [[1, "1 h"], [24, "24 h"], [72, "3 days"], [168, "7 days"]];
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const IOC_KINDS = ["ips", "hashes", "urls", "domains"];

function observableRef(kind, v) {
  const t = {
    ips: v.includes(":") ? "ipv6" : "ipv4",
    hashes: v.length === 64 ? "sha256" : v.length === 40 ? "sha1" : "md5",
    urls: "url", domains: "domain",
  }[kind];
  return `${t}:${v}`;
}

export async function render(view, { agent, go }) {
  let hours = 24, sev = "all", source = "all", data = { alerts: [], errors: {} }, selected = null;

  const list = h("div", { class: "panel flush" });
  const detail = h("div", { class: "detail" });
  const rangeSeg = h("div", { class: "seg", role: "group", "aria-label": "Time range" });
  const sevSel = h("select", { "aria-label": "Severity" },
    [["all", "All severities"], ["critical", "Critical"], ["high", "High and above"], ["medium", "Medium and above"]]
      .map(([v, l]) => h("option", { value: v }, l)));
  const srcSel = h("select", { "aria-label": "Source" });
  const errorsBox = h("div");
  sevSel.onchange = () => { sev = sevSel.value; draw(); };
  srcSel.onchange = () => { source = srcSel.value; draw(); };

  clear(view,
    viewHead("Alerts", "Notables, offenses and EDR detections from every connected tool, newest first.",
      h("button", { class: "btn", type: "button", onclick: load }, "Refresh")),
    h("div", { class: "row", style: "margin-bottom:.8rem" }, rangeSeg, sevSel, srcSel),
    errorsBox,
    h("div", { class: "split" }, list, detail));

  function drawRange() {
    clear(rangeSeg, RANGES.map(([v, l]) => h("button", {
      type: "button", "aria-pressed": String(v === hours), onclick: () => { hours = v; drawRange(); load(); },
    }, l)));
  }
  drawRange();

  async function load() {
    clear(list, h("p", { class: "muted", style: "padding:1rem" }, "Loading alerts…"));
    try {
      data = await api.get(`/api/alerts?hours=${hours}&limit=200`);
    } catch (e) {
      clear(list, h("div", { class: "notice error", style: "margin:1rem" }, e.message));
      return;
    }
    const sources = [...new Set(data.alerts.map((a) => a.instance))].sort();
    clear(srcSel, h("option", { value: "all" }, "All sources"), sources.map((s) => h("option", { value: s }, s)));
    srcSel.value = sources.includes(source) ? source : "all";
    clear(errorsBox, Object.entries(data.errors).map(([id, msg]) =>
      h("div", { class: "notice error", style: "margin-bottom:.6rem" }, `${id} didn't answer: ${msg}`)));
    draw();
  }

  function draw() {
    const min = { all: 0, critical: 4, high: 3, medium: 2 }[sev];
    const rows = data.alerts.filter((a) => RANK[a.severity] >= min && (source === "all" || a.instance === source));
    if (!rows.length) {
      clear(list, empty("No alerts here", "Nothing matches this time range and filter. Try a longer range."));
      clear(detail);
      return;
    }
    const body = h("tbody");
    for (const a of rows) {
      const tr = h("tr", { tabindex: "0", "aria-selected": String(selected === a.ref) },
        h("td", { class: "nowrap" }, tail(a.severity, false)),
        h("td", { class: "title-cell" }, a.title, h("div", { class: "faint small" }, a.rule_name || "")),
        h("td", { class: "nowrap" }, a.instance),
        h("td", { class: "nowrap muted", title: when(a.created_at) }, ago(a.created_at)));
      const pick = () => {
        selected = a.ref;
        for (const r of body.children) r.setAttribute("aria-selected", "false");
        tr.setAttribute("aria-selected", "true");
        show(a);
      };
      tr.onclick = pick;
      tr.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } };
      body.append(tr);
    }
    clear(list, h("table", { class: "grid" },
      h("thead", {}, h("tr", {}, h("th", {}, h("span", { class: "sr-only" }, "Severity")), h("th", {}, "Alert"),
        h("th", {}, "Source"), h("th", {}, "When"))),
      body));
    const keep = rows.find((a) => a.ref === selected);
    if (keep) show(keep);
    else clear(detail, empty("Pick an alert", "Its details and what you can do with it appear here."));
  }

  function show(a) {
    const ent = a.entities || {};
    const entRows = Object.entries(ent).filter(([, v]) => v && v.length);
    const iocs = entRows.filter(([k]) => IOC_KINDS.includes(k)).flatMap(([, v]) => v);
    const triage = () => agent.ask(`Triage alert ${a.source_id} on ${a.instance}.`, {
      label: `${a.instance} alert ${a.source_id}`, mode: "triage",
      prompt: `The analyst is looking at alert ${a.source_id} on ${a.instance}: "${a.title}".`,
    });
    const openCase = async () => {
      try {
        const sevMap = { critical: "critical", high: "high", medium: "medium" };
        const c = await api.post("/api/cases", { title: a.title, severity: sevMap[a.severity] || "low" });
        await api.post(`/api/cases/${c.id}/links`, { kind: "alert", ref: a.ref, label: a.title });
        for (const [kind, vals] of entRows) {
          for (const v of vals) {
            if (IOC_KINDS.includes(kind)) await api.post(`/api/cases/${c.id}/links`, { kind: "observable", ref: observableRef(kind, v) });
            else if (kind === "hosts") await api.post(`/api/cases/${c.id}/links`, { kind: "asset", ref: v });
          }
        }
        toast(`Opened ${c.id} with this alert and its entities.`, "ok");
        go(`#/cases/${c.id}`);
      } catch (e) { toast(e.message, "error"); }
    };
    const raw = h("details", { class: "raw", style: "margin-top:1rem" },
      h("summary", {}, "Raw alert from source"), h("pre", { class: "block" }, "Loading…"));
    raw.addEventListener("toggle", async () => {
      if (!raw.open) return;
      const pre = raw.querySelector("pre");
      try {
        const full = await api.get(`/api/alerts/${encodeURIComponent(a.instance)}/${encodeURIComponent(a.source_id)}`);
        pre.textContent = JSON.stringify(full.raw, null, 2);
      } catch (e) { pre.textContent = e.message; }
    }, { once: true });

    clear(detail, h("div", { class: "panel" },
      h("div", { class: "row" }, tail(a.severity), h("span", { class: "faint small" }, a.instance)),
      h("h2", { style: "margin-top:.5rem" }, a.title),
      a.description ? h("p", { class: "muted" }, a.description) : null,
      h("dl", { class: "kv" },
        h("dt", {}, "Alert id"), h("dd", { class: "data" }, a.source_id),
        h("dt", {}, "Created"), h("dd", {}, when(a.created_at)),
        h("dt", {}, "Status"), h("dd", {}, a.status || "–"),
        a.rule_name ? [h("dt", {}, "Rule"), h("dd", {}, a.rule_name)] : null,
        a.attack_techniques?.length ? [h("dt", {}, "ATT&CK"), h("dd", {}, chips(a.attack_techniques, "chip data"))] : null,
        entRows.map(([k, v]) => [h("dt", {}, k[0].toUpperCase() + k.slice(1)), h("dd", {}, chips(v, "chip data"))])),
      h("div", { class: "row" },
        h("button", { class: "btn primary", type: "button", onclick: triage }, "Triage with Kestrel"),
        h("button", { class: "btn", type: "button", onclick: openCase }, "Open a case"),
        iocs.length ? h("button", { class: "btn ghost", type: "button", onclick: () => go("#/intel", { text: iocs.join("\n") }) }, "Look up indicators") : null),
      raw));
  }

  await load();
}
