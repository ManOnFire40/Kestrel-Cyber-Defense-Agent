// Hunt: Sigma library and editor, translation to each SIEM's language,
// and running the query with a time range. Native SPL/AQL works too.
import { api } from "../api.js";
import { clear, empty, h, tail, toast, viewHead, when } from "../dom.js";

const TEMPLATE = `title: My hunt
status: experimental
description: What this looks for and why.
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\example.exe'
  condition: selection
level: medium
`;

export async function render(view, { agent, status }) {
  const searchable = status.connectors.filter((c) => c.capabilities.includes("siem.search"));
  const library = h("div", { class: "panel library" });
  const editor = h("textarea", { class: "code", spellcheck: "false", "aria-label": "Sigma rule (YAML)" });
  editor.value = TEMPLATE;
  editor.addEventListener("keydown", (e) => {
    if (e.key === "Tab") { e.preventDefault(); const s = editor.selectionStart; editor.setRangeText("  ", s, editor.selectionEnd, "end"); }
  });
  const queries = h("div");
  const results = h("div");
  const instSel = h("select", { "aria-label": "Run on" }, searchable.map((c) => h("option", { value: c.id }, `${c.id} (${(c.language || "").toUpperCase()})`)));
  const earliest = h("select", { "aria-label": "From" }, [["-1h", "Last hour"], ["-24h", "Last 24 h"], ["-7d", "Last 7 days"], ["-30d", "Last 30 days"]].map(([v, l]) => h("option", { value: v }, l)));
  earliest.value = "-24h";
  const native = h("textarea", { class: "code", rows: 4, spellcheck: "false", "aria-label": "Query to run" });
  const runBtn = h("button", { class: "btn primary", type: "button", onclick: run }, "Run query");
  let translated = {};

  clear(view,
    viewHead("Hunt", "Write a hunt once in Sigma and run it on every SIEM. Each query is shown before it runs.",
      h("button", { class: "btn", type: "button", onclick: () => agent.prefill("Help me hunt for ", { label: "Hunt builder", mode: "hunt", prompt: "The analyst is on the Hunt page." }) }, "Plan a hunt with Kestrel")),
    h("div", { class: "hunt" },
      library,
      h("div", { class: "stack" },
        h("section", { class: "panel editor stack" },
          h("div", { class: "row" }, h("h2", { style: "margin:0" }, "Sigma rule"), h("div", { style: "flex:1" }),
            h("button", { class: "btn", type: "button", onclick: () => { editor.value = TEMPLATE; } }, "New"),
            h("button", { class: "btn primary", type: "button", onclick: doTranslate }, "Translate")),
          editor, queries),
        h("section", { class: "panel stack" },
          h("h2", { style: "margin:0" }, "Run"),
          searchable.length ? [
            native,
            h("div", { class: "row" }, instSel, earliest, runBtn,
              h("span", { class: "faint small" }, "Picks the translated query for the selected SIEM, or type your own SPL/AQL.")),
          ] : h("p", { class: "muted" }, "No SIEM that can search is connected. Add Splunk or QRadar in config/connectors.yaml."),
          results))));

  instSel.onchange = fillNative;
  function fillNative() {
    const lang = searchable.find((c) => c.id === instSel.value)?.language;
    const q = translated[lang]?.queries?.[0];
    if (q) native.value = q;
  }

  async function loadLibrary() {
    try {
      const rules = await api.get("/api/hunts");
      clear(library, h("h2", {}, "Library"),
        rules.length ? rules.map((r) => h("button", { type: "button", onclick: () => open(r.id) },
          h("span", { class: "row" }, tail(r.level === "critical" ? "critical" : r.level || "info", false), r.title),
          h("small", {}, (r.tags || []).filter((t) => /^attack\.t\d/.test(t)).map((t) => t.slice(7).toUpperCase()).join(" ") || r.description.slice(0, 60))))
          : h("p", { class: "faint small" }, "Put Sigma .yml files in rules/sigma to build your library."));
    } catch (e) { clear(library, h("div", { class: "notice error" }, e.message)); }
  }

  async function open(id) {
    try { editor.value = (await api.get(`/api/hunts/${encodeURIComponent(id)}`)).rule_yaml; doTranslate(); }
    catch (e) { toast(e.message, "error"); }
  }

  async function doTranslate() {
    clear(queries, h("p", { class: "muted small" }, "Translating…"));
    try {
      const res = await api.post("/api/translate", { rule_yaml: editor.value });
      translated = res.results;
      const langs = Object.keys(res.results);
      const tabs = h("div", { class: "tabs", role: "tablist" });
      const pane = h("div");
      const pick = (lang) => {
        for (const b of tabs.children) b.setAttribute("aria-selected", String(b.dataset.lang === lang));
        const r = res.results[lang];
        clear(pane, r.error ? h("div", { class: "notice error" }, r.error)
          : r.queries.map((q) => h("pre", { class: "block" }, q)));
      };
      for (const l of langs) tabs.append(h("button", { type: "button", role: "tab", dataset: { lang: l }, onclick: () => pick(l) }, l.toUpperCase()));
      clear(queries, tabs, pane);
      if (langs.length) pick(langs[0]);
      fillNative();
    } catch (e) { clear(queries, h("div", { class: "notice error" }, e.message)); }
  }

  async function run() {
    const q = native.value.trim();
    if (!q) { toast("Translate a rule or type a query first."); return; }
    runBtn.disabled = true;
    clear(results, h("p", { class: "muted" }, "Running on " + instSel.value + "…"));
    try {
      const r = await api.post("/api/search", { instance: instSel.value, query: q, earliest: earliest.value, limit: 500 });
      drawResults(r);
    } catch (e) { clear(results, h("div", { class: "notice error" }, e.message)); }
    finally { runBtn.disabled = false; }
  }

  function drawResults(r) {
    if (!r.events.length) { clear(results, empty("No matches", `The query ran on ${r.instance} and returned nothing for this time range.`)); return; }
    const cols = ["time", "host", "user", "src_ip", "dst_ip", "process", "cmdline", "action"].filter((c) => r.events.some((e) => e[c]));
    clear(results,
      h("p", { class: "small muted" }, `${r.returned} rows${r.total != null ? ` of ${r.total}` : ""}${r.truncated ? ", more exist: narrow the query or time range" : ""}.`),
      h("div", { class: "stats" }, Object.entries(r.top_values || {}).map(([f, vals]) =>
        h("div", { class: "panel" }, h("h3", { class: "small muted" }, `Top ${f.replace("_", " ")}`),
          h("ul", { class: "tally" }, vals.map(([v, n]) => h("li", {}, h("span", { class: "data" }, v), h("span", { class: "faint" }, n))))))),
      h("div", { class: "panel flush results-wrap" }, h("table", { class: "grid" },
        h("thead", {}, h("tr", {}, cols.map((c) => h("th", {}, c.replace("_", " "))))),
        h("tbody", {}, r.events.map((e) => h("tr", {}, cols.map((c) => h("td", { class: c === "cmdline" ? "data" : "" }, c === "time" ? when(e[c]) : e[c] || ""))))))),
      h("div", { class: "row", style: "margin-top:.6rem" },
        h("button", { class: "btn", type: "button", onclick: () => agent.ask(`I ran this hunt on ${r.instance} and got ${r.returned} rows:\n\n${r.query}\n\nWhat stands out and what should I pivot to?`, { label: "Hunt results", mode: "hunt", prompt: "" }) }, "Ask Kestrel to review")));
  }

  await loadLibrary();
}
