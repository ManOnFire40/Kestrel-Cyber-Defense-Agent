// Intel: paste anything (report, email, log line, list of IOCs), get verdicts
// per indicator plus the CTI picture across them: actors, malware, techniques.
import { api } from "../api.js";
import { chips, clear, empty, h, toast, verdict, viewHead, when } from "../dom.js";

export async function render(view, { agent, params }) {
  const text = h("textarea", { class: "code", "aria-label": "Text with indicators",
    placeholder: "Paste indicators, a threat report, an email or log lines. Defanged values like hxxp://evil[.]com work." });
  if (params?.text) text.value = params.text;
  const fresh = h("input", { type: "checkbox", id: "fresh" });
  const go = h("button", { class: "btn primary", type: "submit" }, "Look up");
  const out = h("div");

  clear(view,
    viewHead("Intel", "Verdicts from MISP, Group-IB and any other threat-intel source you connect. Internal IPs and your own domains are never sent to outside services."),
    h("form", { class: "panel intel-input stack", onsubmit: (e) => { e.preventDefault(); run(); } },
      text,
      h("div", { class: "row" }, go, h("label", { class: "row small muted", for: "fresh" }, fresh, "Skip cached results"))),
    h("div", { style: "margin-top:1.25rem" }, out));

  async function run() {
    if (!text.value.trim()) { text.focus(); return; }
    go.disabled = true;
    clear(out, h("p", { class: "muted" }, "Looking up…"));
    try {
      const res = await api.post("/api/enrich", { text: text.value, no_cache: fresh.checked });
      draw(res);
    } catch (e) {
      clear(out, h("div", { class: "notice error" }, e.message));
    } finally { go.disabled = false; }
  }

  function tally(items) {
    const m = new Map();
    for (const i of items) m.set(i, (m.get(i) || 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }

  function draw(res) {
    const rs = res.results || [];
    if (!rs.length) { clear(out, empty("No indicators found", res.message || "Kestrel couldn't find IPs, domains, URLs, hashes or emails in that text.")); return; }
    const order = { malicious: 0, suspicious: 1, unknown: 2, benign: 3 };
    rs.sort((a, b) => order[a.verdict] - order[b.verdict] || b.score - a.score);
    const actors = tally(rs.flatMap((r) => r.actors || []));
    const malware = tally(rs.flatMap((r) => r.malware || []));
    const techs = tally(rs.flatMap((r) => r.attack_techniques || []));
    const counts = tally(rs.map((r) => r.verdict));
    const box = (title, rows, emptyText) => h("div", { class: "panel" }, h("h3", {}, title),
      rows.length ? h("ul", { class: "tally" }, rows.slice(0, 8).map(([k, n]) => h("li", {}, h("span", {}, k), h("span", { class: "faint" }, n))))
        : h("p", { class: "faint small" }, emptyText));
    const explain = () => agent.ask(
      `Explain the threat picture for these indicators: ${rs.map((r) => r.indicator).slice(0, 30).join(", ")}. Who is likely behind it and what should we hunt for next?`,
      { label: `${rs.length} indicators`, mode: "cti", prompt: "The analyst has just looked these indicators up on the Intel page." });

    clear(out,
      h("div", { class: "row", style: "margin-bottom:.8rem" },
        h("h2", { style: "margin:0" }, `${rs.length} indicator${rs.length === 1 ? "" : "s"}`),
        h("span", { class: "muted small" }, counts.map(([v, n]) => `${n} ${v}`).join(", ")),
        h("div", { class: "spacer", style: "flex:1" }),
        h("button", { class: "btn", type: "button", onclick: explain }, "Ask Kestrel what this means")),
      h("div", { class: "cti-summary" },
        box("Threat actors", actors, "No actor attribution in your sources."),
        box("Malware and tools", malware, "No malware families named."),
        box("ATT&CK techniques", techs, "No techniques tagged.")),
      h("div", { class: "ioc-list" }, rs.map(card)));
  }

  function card(r) {
    const [type, ...rest] = r.indicator.split(":");
    const value = rest.join(":");
    const issues = [...Object.entries(r.skipped || {}).map(([k, v]) => `${k} skipped: ${v}`),
      ...Object.entries(r.errors || {}).map(([k, v]) => `${k} failed: ${v}`)];
    return h("article", { class: "ioc", "data-v": r.verdict },
      h("div", {}, h("div", { class: "value" }, value), h("div", { class: "row" }, h("span", { class: "type" }, type), verdict(r.verdict))),
      h("div", { class: "score", "aria-label": `Score ${r.score} out of 100` }, r.score, h("small", {}, " /100")),
      h("div", { class: "why" },
        chips([...(r.actors || []), ...(r.malware || []), ...(r.attack_techniques || [])]),
        h("ul", {}, (r.explanation || []).map((l) => h("li", {}, l)), issues.map((l) => h("li", { class: "faint" }, l))),
        r.hits?.length ? h("details", {}, h("summary", { class: "small muted" }, `${r.hits.length} source record${r.hits.length === 1 ? "" : "s"}`),
          h("ul", {}, r.hits.map((x) => h("li", {}, `${x.instance}: ${x.title || x.verdict}`,
            x.last_seen ? h("span", { class: "faint" }, `, last seen ${when(x.last_seen)}`) : null,
            x.source_ref ? h("div", { class: "faint data small" }, x.source_ref) : null)))) : null));
  }

  if (params?.text) run();
}
