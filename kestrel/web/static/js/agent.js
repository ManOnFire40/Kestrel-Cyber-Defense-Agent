// The Kestrel panel: chat with the agent, live tool steps, search confirmations.
import { api } from "./api.js";
import { clear, h, mark, markdown, toast } from "./dom.js";

const MODES = [
  ["", "Pick for me"], ["triage", "Triage an alert"], ["ir", "Incident response"],
  ["hunt", "Threat hunt"], ["cti", "Threat intel"],
];

const TOOL_NAMES = {
  lookup_iocs: "Looking up indicators", extract_iocs: "Extracting indicators", search_events: "Searching",
  translate_sigma: "Translating Sigma", list_hunts: "Reading hunt library", get_hunt: "Opening hunt rule",
  list_alerts: "Listing alerts", get_alert: "Reading alert", find_host: "Finding host",
  case_create: "Opening case", case_get: "Reading case", case_link: "Linking to case",
  case_add_timeline: "Adding timeline entry", case_add_note: "Adding note", case_set_summary: "Writing summary",
  propose_action: "Proposing an action", list_connectors: "Checking connected tools",
};

export function createAgentPanel(root, { onCaseChange, onActionsChange, status }) {
  let session = null;
  let busy = false;
  let context = null; // { label, mode, caseId, prompt }

  const stream = h("div", { class: "stream", "aria-live": "polite" });
  const modeSel = h("select", { "aria-label": "Mode" }, MODES.map(([v, l]) => h("option", { value: v }, l)));
  const input = h("textarea", {
    rows: 3, placeholder: "Ask about an alert, an indicator, a hunt idea or a case…", "aria-label": "Message to Kestrel",
  });
  const send = h("button", { class: "btn primary", type: "submit" }, "Send");
  const ctxBox = h("div", { class: "agent-context", hidden: true });
  const meta = h("span", { class: "meta" }, "");

  const head = h("div", { class: "agent-head" },
    mark(),
    h("div", {}, h("h2", {}, "Kestrel"), meta),
    h("div", { class: "spacer" }),
    h("button", { class: "btn ghost small", type: "button", onclick: () => reset() }, "New chat"));

  const form = h("form", { class: "composer", onsubmit: (e) => { e.preventDefault(); submit(); } },
    input, h("div", { class: "row" }, modeSel, send));
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); }
  });

  if (!status.llm.enabled) {
    clear(root, head, h("div", { class: "agent-off" },
      h("p", {}, "The AI model is off, so chat isn't available yet. Everything else in Kestrel works without it."),
      h("p", {}, "To turn it on, set ", h("code", {}, "llm.enabled: true"), " and ", h("code", {}, "llm.base_url"),
        " in config/kestrel.yaml, then restart. docs/HARDWARE.md lists the machine it needs.")));
    return { setContext() {}, ask() {}, prefill() {} };
  }
  clear(root, head, ctxBox, stream, form);
  welcome();

  function welcome() {
    clear(stream, h("div", { class: "msg kestrel" }, markdown(
      "I can triage alerts, look up indicators, write and run hunts, and work incident cases with you.\n\n" +
      "I only **propose** response actions like isolating a host. You approve them on the Approvals page.")));
  }

  function reset() {
    session = null;
    meta.textContent = "";
    welcome();
  }

  function setContext(ctx) {
    context = ctx;
    if (!ctx) { ctxBox.hidden = true; if (!busy) modeSel.value = ""; return; }
    clear(ctxBox, h("span", {}, "Working on"), h("b", {}, ctx.label),
      h("button", { class: "btn ghost small", type: "button", onclick: () => setContext(null) }, "Clear"));
    ctxBox.hidden = false;
    if (ctx.mode) modeSel.value = ctx.mode;
    if (ctx.caseId && session && session.caseId !== ctx.caseId) reset();
  }

  async function ensureSession() {
    if (session) return session;
    const body = { mode: modeSel.value || null, case_id: context?.caseId || null };
    const res = await api.post("/api/agent/sessions", body);
    session = { id: res.id, caseId: body.case_id };
    return session;
  }

  function prefill(text, ctx) {
    if (ctx) setContext(ctx);
    input.value = text;
    input.focus();
    input.setSelectionRange(text.length, text.length);
  }

  function ask(text, ctx) {
    if (ctx) setContext(ctx);
    input.value = text;
    submit();
  }

  async function submit() {
    const text = input.value.trim();
    if (!text || busy) return;
    busy = true;
    send.disabled = true;
    root.classList.add("working");
    input.value = "";
    stream.append(h("div", { class: "msg you" }, text));
    const steps = h("ul", { class: "steps", "aria-label": "What Kestrel is doing" });
    stream.append(steps);
    const rows = new Map();
    scroll();
    try {
      const s = await ensureSession();
      const prefix = context && !s.contextSent ? `${context.prompt}\n\n` : "";
      s.contextSent = true;
      await api.stream(`/api/agent/sessions/${s.id}/messages`, { text: prefix + text }, (ev) => {
        if (ev.type === "mode") meta.textContent = `${labelFor(ev.mode)}, using ${ev.model || "the local model"}`;
        else if (ev.type === "thinking") stream.insertBefore(h("div", { class: "msg kestrel faint small" }, ev.text), steps);
        else if (ev.type === "tool_start") {
          const li = h("li", { "data-state": "run" }, h("span", { class: "t" }, TOOL_NAMES[ev.tool] || ev.tool),
            describeArgs(ev.tool, ev.args), h("span", { class: "s" }));
          rows.set(ev.id, li); steps.append(li);
        } else if (ev.type === "tool_end") {
          const li = rows.get(ev.id);
          if (li) { li.dataset.state = ev.ok ? "ok" : "fail"; li.querySelector(".s").textContent = `${ev.seconds}s`; }
          if (ev.case_id && ev.case_id !== session.caseId) { session.caseId = ev.case_id; onCaseChange?.(ev.case_id); }
        } else if (ev.type === "confirm") stream.append(confirmCard(s.id, ev));
        else if (ev.type === "answer") {
          stream.append(h("div", { class: "msg kestrel" }, markdown(ev.text || "(no answer)")));
          if (ev.proposed) {
            stream.append(h("div", { class: "handoff" },
              `Kestrel proposed ${ev.proposed} action${ev.proposed > 1 ? "s" : ""}. Nothing has run yet. `,
              h("a", { href: "#/approvals" }, "Review on the Approvals page")));
            onActionsChange?.();
          }
          if (ev.stopped === "max_steps") toast("Kestrel hit its step limit. Ask it to continue or narrow the request.");
        } else if (ev.type === "error") stream.append(h("div", { class: "msg error" }, ev.text));
        scroll();
      });
    } catch (e) {
      stream.append(h("div", { class: "msg error" }, e.message));
    } finally {
      busy = false;
      send.disabled = false;
      root.classList.remove("working");
      if (!steps.children.length) steps.remove();
      scroll();
      input.focus();
    }
  }

  function confirmCard(sid, ev) {
    const card = h("div", { class: "confirm-card", role: "group", "aria-label": "Search waiting for your OK" },
      h("strong", {}, `Run this search on ${ev.args.instance || "?"}?`),
      h("pre", { class: "block" }, ev.args.query || JSON.stringify(ev.args, null, 2)),
      h("div", { class: "small muted" }, `Time ${ev.args.earliest || "-24h"} to ${ev.args.latest || "now"}, up to ${ev.args.limit || 200} rows`));
    const decide = async (allow) => {
      for (const b of card.querySelectorAll("button")) b.disabled = true;
      try {
        await api.post(`/api/agent/sessions/${sid}/confirm`, { call_id: ev.call_id, allow });
        card.append(h("div", { class: "small muted" }, allow ? "Running." : "Skipped."));
      } catch (e) { toast(e.message, "error"); }
    };
    card.append(h("div", { class: "row", style: "margin-top:.5rem" },
      h("button", { class: "btn primary small", type: "button", onclick: () => decide(true) }, "Run search"),
      h("button", { class: "btn small", type: "button", onclick: () => decide(false) }, "Don't run")));
    return card;
  }

  function scroll() { stream.scrollTop = stream.scrollHeight; }
  return { setContext, ask, prefill };
}

function labelFor(mode) {
  return (MODES.find(([v]) => v === mode) || [, mode])[1];
}

function describeArgs(tool, a = {}) {
  const pick = a.instance || a.alert_id || a.hostname || a.ip || a.title || a.capability ||
    (a.indicators && `${a.indicators.length} indicator${a.indicators.length === 1 ? "" : "s"}`) || a.kind || "";
  return pick ? h("span", { class: "faint" }, String(pick).slice(0, 40)) : null;
}
