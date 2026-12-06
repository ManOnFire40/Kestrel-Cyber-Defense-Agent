// Safe DOM helpers. All untrusted data (alerts, logs, intel, model output)
// goes in as text nodes. Nothing here uses innerHTML with data.

export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "style") el.style.cssText = v; // CSSOM, allowed under the strict CSP
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

// The Kestrel mark from kestrel.svg (SVG elements need the SVG namespace).
export function mark(cls = "mark") {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("class", cls);
  svg.setAttribute("viewBox", "0 0 32 32");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(NS, "use");
  use.setAttribute("href", "/static/kestrel.svg#mark");
  svg.append(use);
  return svg;
}

export function clear(el, ...children) {
  el.replaceChildren();
  append(el, children);
  return el;
}

const SEV = ["info", "low", "medium", "high", "critical"];
export function tail(sev, withLabel = true) {
  const s = SEV.includes(sev) ? sev : "info";
  return h("span", { class: "sev" },
    h("span", { class: "tail", "data-sev": s, role: "img", "aria-label": `Severity ${s}` },
      h("i"), h("i"), h("i"), h("i")),
    withLabel ? h("span", { class: "sev-label" }, s) : null);
}

export function verdict(v) {
  return h("span", { class: "verdict", "data-v": v || "unknown" }, v || "unknown");
}

export function chips(items, cls = "chip") {
  if (!items || !items.length) return null;
  return h("div", { class: "chips" }, items.map((t) => h("span", { class: cls }, t)));
}

export function when(iso) {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d)) return String(iso);
  return d.toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function ago(iso) {
  if (!iso) return "";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (isNaN(s)) return "";
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

export function empty(title, text, action) {
  return h("div", { class: "empty" }, h("strong", {}, title), text, action ? h("div", { style: "margin-top:.8rem" }, action) : null);
}

export function viewHead(title, sub, ...actions) {
  return h("header", { class: "view-head" },
    h("div", {}, h("h1", {}, title), sub ? h("p", {}, sub) : null),
    h("div", { class: "spacer" }),
    actions);
}

export function toast(text, kind = "") {
  const box = document.getElementById("toasts");
  const t = h("div", { class: `toast ${kind}` }, text);
  box.append(t);
  setTimeout(() => t.remove(), kind === "error" ? 9000 : 4500);
}

// Minimal, safe markdown for model answers: paragraphs, lists, headings,
// fenced code, inline code, bold. Builds DOM, never HTML strings.
export function markdown(src) {
  const root = h("div");
  const lines = String(src || "").replace(/\r/g, "").split("\n");
  let i = 0;
  const inline = (text) => {
    const out = [];
    const re = /(`[^`]+`|\*\*[^*]+\*\*)/g;
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) out.push(text.slice(last, m.index));
      const tok = m[0];
      out.push(tok.startsWith("`") ? h("code", {}, tok.slice(1, -1)) : h("strong", {}, tok.slice(2, -2)));
      last = m.index + tok.length;
    }
    if (last < text.length) out.push(text.slice(last));
    return out;
  };
  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line)) {
      const buf = [];
      i++;
      while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
      i++;
      root.append(h("pre", {}, h("code", {}, buf.join("\n"))));
      continue;
    }
    if (/^\s*([-*]|\d+[.)])\s+/.test(line)) {
      const ordered = /^\s*\d/.test(line);
      const list = h(ordered ? "ol" : "ul");
      while (i < lines.length && /^\s*([-*]|\d+[.)])\s+/.test(lines[i])) {
        list.append(h("li", {}, inline(lines[i].replace(/^\s*([-*]|\d+[.)])\s+/, ""))));
        i++;
      }
      root.append(list);
      continue;
    }
    const head = line.match(/^#{1,4}\s+(.*)/);
    if (head) { root.append(h("h3", {}, inline(head[1]))); i++; continue; }
    if (!line.trim()) { i++; continue; }
    const buf = [];
    while (i < lines.length && lines[i].trim() && !/^```|^#{1,4}\s|^\s*([-*]|\d+[.)])\s+/.test(lines[i])) buf.push(lines[i++]);
    root.append(h("p", {}, inline(buf.join(" "))));
  }
  return root;
}

export function download(filename, text, type = "text/markdown") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
