// Status: connected tools, the local model, and the audit log check.
import { api } from "../api.js";
import { chips, clear, h, toast, viewHead } from "../dom.js";

export async function render(view, { status }) {
  const conns = h("div", { class: "conn-grid" });
  const model = h("div");
  const audit = h("div");
  const testBtn = h("button", { class: "btn", type: "button" }, "Test connections");

  clear(view,
    viewHead("Status", "What Kestrel is connected to. Settings live in config/kestrel.yaml and config/connectors.yaml.", testBtn),
    h("h2", {}, "Connected tools"), conns,
    h("div", { class: "split", style: "margin-top:1.25rem" },
      h("section", { class: "panel" }, h("h2", {}, "AI model"), model),
      h("section", { class: "panel" }, h("h2", {}, "Audit log"), audit)));

  const results = {};
  function drawConns() {
    const items = status.connectors.map((c) => h("article", { class: "panel" },
      h("h3", {}, c.id),
      h("div", { class: "small muted" }, `${c.type}, ${c.kind}${c.external ? ", outside service" : ""}${c.language ? `, queries in ${c.language.toUpperCase()}` : ""}`),
      h("div", { style: "margin:.5rem 0" }, chips(c.capabilities, "chip data")),
      results[c.id] ? h("div", { class: "health", "data-ok": String(results[c.id].ok) }, results[c.id].message) : h("div", { class: "faint small" }, "Not tested yet")));
    const errs = Object.entries(status.connector_errors || {}).map(([id, msg]) => h("article", { class: "panel" },
      h("h3", {}, id), h("div", { class: "health", "data-ok": "false" }, msg)));
    clear(conns, items.length || errs.length ? [items, errs] : h("p", { class: "muted" }, "No connectors configured yet. Add them in config/connectors.yaml and restart."));
  }
  drawConns();

  testBtn.onclick = async () => {
    testBtn.disabled = true;
    try { Object.assign(results, await api.post("/api/connectors/test")); drawConns(); }
    catch (e) { toast(e.message, "error"); }
    finally { testBtn.disabled = false; }
  };

  const llm = status.llm;
  if (!llm.enabled) clear(model, h("p", { class: "muted" }, "Off. Kestrel's direct features work without it; chat and AI triage need it. See docs/HARDWARE.md."));
  else {
    clear(model, h("dl", { class: "kv" },
      h("dt", {}, "Server"), h("dd", { class: "data" }, llm.base_url),
      h("dt", {}, "Reasoning model"), h("dd", {}, llm.reasoning_model || "not set"),
      h("dt", {}, "Fast model"), h("dd", {}, llm.fast_model || "not set")), h("p", { class: "faint small" }, "Checking server…"));
    api.get("/api/llm").then((r) => {
      model.lastChild.replaceWith(h("div", { class: "health", "data-ok": String(r.ok) }, r.ok ? `Reachable. Models on the server: ${r.models.join(", ") || "none"}` : r.message));
    });
  }

  const verify = async () => {
    try {
      const r = await api.get("/api/audit/verify");
      clear(audit, h("div", { class: "health", "data-ok": String(r.ok) }, r.ok ? `Intact: ${r.rows} entries, none altered.` : `Problem: ${r.message}`),
        h("p", { class: "faint small" }, "Every lookup, search, case change, proposal and approval is recorded in a hash-chained log."),
        h("button", { class: "btn small", type: "button", onclick: verify }, "Check again"));
    } catch (e) { clear(audit, h("div", { class: "notice error" }, e.message)); }
  };
  verify();
}
