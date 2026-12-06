// Approvals: the only place a response action can be run. Each needs the
// analyst's name and the target typed again, then runs once.
import { api } from "../api.js";
import { clear, empty, h, toast, viewHead, when } from "../dom.js";

const LABELS = {
  "edr.isolate": "Isolate host from the network",
  "edr.release": "Release host from isolation",
  "edr.prevent": "Block files by hash",
  "siem.update_alert": "Update alert in the SIEM",
  "tip.add_sighting": "Record a sighting in threat intel",
};
const IMPACT = {
  "edr.isolate": "The host loses network access except to the EDR server until released or the timer ends.",
  "edr.release": "The host gets its normal network access back.",
  "edr.prevent": "Matching files are blocked from running on the target hosts.",
  "siem.update_alert": "The alert's status or comments change in the SIEM for everyone.",
  "tip.add_sighting": "A sighting is added to the threat-intel platform and may be shared.",
};
const NAME_KEY = "kestrel.analyst";

export async function render(view, { onChange }) {
  const body = h("div", { class: "stack" });
  clear(view, viewHead("Approvals", "Actions Kestrel has proposed. Nothing changes in your tools until you approve here. Unapproved proposals expire after 24 hours."), body);

  async function load() {
    let list;
    try { list = await api.get("/api/actions"); }
    catch (e) { clear(body, h("div", { class: "notice error" }, e.message)); return; }
    onChange?.(list.length);
    if (!list.length) { clear(body, empty("Nothing waiting", "When Kestrel proposes a response action, it appears here for you to approve or reject.")); return; }
    clear(body, list.map(card));
  }

  function card(a) {
    const name = h("input", { type: "text", "aria-label": "Your name", placeholder: "Your name", value: localStorage.getItem(NAME_KEY) || "" });
    const confirm = h("input", { type: "text", class: "code", "aria-label": "Type the target to confirm", placeholder: a.target, autocomplete: "off" });
    const approveBtn = h("button", { class: "btn danger", type: "submit", disabled: true }, "Approve and run");
    const rejectBtn = h("button", { class: "btn", type: "button" }, "Reject");
    const check = () => { approveBtn.disabled = !(name.value.trim().length >= 2 && confirm.value.trim() === a.target); };
    name.oninput = check; confirm.oninput = check;

    const el = h("article", { class: "panel approval" },
      h("div", { class: "what" }, LABELS[a.capability] || a.capability),
      h("div", { class: "row small" }, "Target ", h("span", { class: "target" }, a.target), " on ", h("strong", {}, a.instance),
        a.case_id ? [" for case ", h("a", { href: `#/cases/${a.case_id}` }, a.case_id)] : null),
      Object.keys(a.params || {}).length ? h("div", { class: "small muted data" }, JSON.stringify(a.params)) : null,
      h("p", { class: "reason" }, h("span", { class: "muted" }, "Why: "), a.reason),
      h("p", { class: "small notice" }, IMPACT[a.capability] || "This changes something in a connected tool."),
      h("div", { class: "faint small" }, `Proposed by ${a.proposed_by} ${when(a.proposed_at)}, expires ${when(a.expires_at)}`),
      h("form", { onsubmit: async (e) => {
        e.preventDefault();
        approveBtn.disabled = true;
        localStorage.setItem(NAME_KEY, name.value.trim());
        try {
          const res = await api.post(`/api/actions/${a.id}/approve`, { analyst: name.value.trim(), confirm_target: confirm.value.trim() });
          toast(res.action.status === "done" ? `Done: ${res.result}` : res.result, res.action.status === "done" ? "ok" : "error");
          load();
        } catch (err) { toast(err.message, "error"); check(); }
      } },
        h("label", { class: "field" }, h("span", {}, "Your name"), name),
        h("label", { class: "field" }, h("span", {}, "Type the target to confirm"), confirm),
        h("div", { class: "row" }, approveBtn, rejectBtn)));
    rejectBtn.onclick = async () => {
      if (name.value.trim().length < 2) { toast("Enter your name to reject.", "error"); name.focus(); return; }
      try { await api.post(`/api/actions/${a.id}/reject`, { analyst: name.value.trim(), note: "" }); toast("Rejected. Nothing was run.", "ok"); load(); }
      catch (err) { toast(err.message, "error"); }
    };
    return el;
  }

  await load();
}
