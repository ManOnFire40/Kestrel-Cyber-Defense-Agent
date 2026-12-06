// API client. The access token arrives once in the URL (#token=...), is kept
// in this tab's sessionStorage, and removed from the address bar.

const KEY = "kestrel.token";

function takeToken() {
  const m = location.hash.match(/token=([A-Za-z0-9_\-]+)/);
  if (m) {
    sessionStorage.setItem(KEY, m[1]);
    history.replaceState(null, "", location.pathname + "#/queue");
  }
  return sessionStorage.getItem(KEY);
}
const token = takeToken();

export class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}

function headers(extra = {}) {
  return { Authorization: `Bearer ${token || ""}`, ...extra };
}

async function handle(res) {
  if (res.ok) {
    const type = res.headers.get("content-type") || "";
    return type.includes("json") ? res.json() : res.text();
  }
  let msg = `Request failed (HTTP ${res.status}).`;
  try {
    const body = await res.json();
    if (body.detail) msg = typeof body.detail === "string" ? body.detail : body.detail.map((d) => d.msg).join("; ");
  } catch { /* not json */ }
  if (res.status === 401) msg = "This tab isn't signed in. Open the link Kestrel printed when it started.";
  throw new ApiError(msg, res.status);
}

export const api = {
  hasToken: () => Boolean(token),
  get: (path) => fetch(path, { headers: headers() }).then(handle),
  post: (path, body) => fetch(path, {
    method: "POST", headers: headers({ "Content-Type": "application/json" }),
    body: JSON.stringify(body ?? {}),
  }).then(handle),
  // Streams newline-delimited JSON events; calls onEvent for each.
  async stream(path, body, onEvent) {
    const res = await fetch(path, {
      method: "POST", headers: headers({ "Content-Type": "application/json" }), body: JSON.stringify(body),
    });
    if (!res.ok) return handle(res);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (line) onEvent(JSON.parse(line));
      }
    }
  },
};
