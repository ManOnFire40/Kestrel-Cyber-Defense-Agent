// Kestrel UI entry: shell, routing, shared state.
import { api } from "./api.js";
import { createAgentPanel } from "./agent.js";
import { clear, h, toast } from "./dom.js";
import * as approvals from "./views/approvals.js";
import * as cases from "./views/cases.js";
import * as hunt from "./views/hunt.js";
import * as intel from "./views/intel.js";
import * as queue from "./views/queue.js";
import * as statusView from "./views/status.js";

const view = document.getElementById("view");
const shell = document.getElementById("shell");
const badge = document.getElementById("approvals-badge");
const toggle = document.getElementById("agent-toggle");
let status = null;
let agent = null;
let nextParams = null;

function go(hash, params) {
  nextParams = params || null;
  if (location.hash === hash) route(); else location.hash = hash;
}

function setBadge(n) {
  badge.hidden = !n;
  badge.textContent = n > 9 ? "9+" : String(n);
  badge.setAttribute("aria-label", `${n} waiting`);
}

async function refreshStatus() {
  status = await api.get("/api/status");
  setBadge(status.pending_actions);
  return status;
}

async function route() {
  const hash = location.hash || "#/queue";
  const [, page, id] = hash.split("/");
  for (const a of document.querySelectorAll("[data-nav]")) {
    if (a.dataset.nav === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  const params = nextParams; nextParams = null;
  if (page !== "cases" || !id) agent.setContext(null);
  const ctx = { agent, go, status, params, onChange: setBadge };
  view.scrollTop = 0;
  try {
    if (page === "intel") await intel.render(view, ctx);
    else if (page === "hunt") await hunt.render(view, ctx);
    else if (page === "cases" && id) await cases.renderCase(view, { ...ctx, id: decodeURIComponent(id) });
    else if (page === "cases") await cases.renderList(view, ctx);
    else if (page === "approvals") await approvals.render(view, ctx);
    else if (page === "status") await statusView.render(view, ctx);
    else await queue.render(view, ctx);
  } catch (e) {
    clear(view, h("div", { class: "notice error" }, e.message));
  }
  view.focus({ preventScroll: true });
}

function setAgentOpen(open) {
  shell.classList.toggle("agent-closed", !open);
  toggle.setAttribute("aria-expanded", String(open));
  localStorage.setItem("kestrel.agentOpen", open ? "1" : "0");
}

async function start() {
  if (!api.hasToken()) {
    clear(view, h("div", { class: "empty", style: "margin:3rem auto;max-width:40rem" },
      h("strong", {}, "Open Kestrel from the link it printed"),
      "For safety, this page needs the access link shown in the terminal when you ran ", h("code", {}, "kestrel ui"), "."));
    return;
  }
  try { await refreshStatus(); }
  catch (e) { clear(view, h("div", { class: "notice error", style: "margin:2rem" }, e.message)); return; }

  agent = createAgentPanel(document.getElementById("agent"), {
    status,
    onCaseChange: (cid) => { toast(`Kestrel is working in ${cid}.`); if (location.hash.startsWith("#/cases")) route(); },
    onActionsChange: () => refreshStatus().catch(() => {}),
  });
  const wide = window.matchMedia("(min-width: 981px)").matches;
  setAgentOpen(localStorage.getItem("kestrel.agentOpen") !== "0" && wide);
  toggle.onclick = () => setAgentOpen(shell.classList.contains("agent-closed"));
  window.addEventListener("hashchange", route);
  setInterval(() => refreshStatus().catch(() => {}), 60000);
  route();
}

start();
