#!/usr/bin/env bash
# Delayed-401 regression: a request sent before login whose 401
# arrives only AFTER another request already logged in must retry
# with the stored session WITHOUT prompting again (dialogs == 1).
# Node unit test of ui/session.js with stubbed
# fetch/sessionStorage/prompt; no network, no browser.
set -u
cd "$(dirname "$0")/.."
if ! command -v node >/dev/null 2>&1; then
  echo "FAIL session-delayed-401 -- node not installed; delayed-401 NOT verified"
  exit 1
fi
node <<'NODE'
"use strict";
const assert = require("node:assert/strict");
const path = require("node:path");

const store = new Map();
let promptCount = 0;
let loginCount = 0;
const calls = []; // {url, auth}
let releaseSlow;
const slowFirstResponse = new Promise((resolve) => {
  releaseSlow = () => resolve({ status: 401, ok: false, json: async () => ({}) });
});
const ok = (body) => ({ status: 200, ok: true, json: async () => body });
const unauthorized = () => ({ status: 401, ok: false, json: async () => ({}) });

global.window = globalThis;
global.sessionStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
};
// Dedicated login dialog stub (no browser prompt anymore).
global.document = {
  getElementById: () => null,
  createElement: () => {
    const input = { value: "", focus() {} };
    const okBtn = {}, cancelBtn = {};
    return { style: {}, open: false,
      set innerHTML(v) { this._h = v; }, get innerHTML() { return this._h; },
      querySelector: (sel) => sel.includes("token") ? input : sel.includes("ok") ? okBtn : cancelBtn,
      showModal() { this.open = true; promptCount += 1; input.value = "panel-token";
        setTimeout(() => okBtn.onclick({ preventDefault() {} }), 0); },
      close() { this.open = false; } };
  },
  body: { append() {} },
};
global.fetch = async (url, init = {}) => {
  const auth = (init.headers && init.headers.Authorization) || "";
  calls.push({ url, auth });
  if (url === "/api/login") {
    loginCount += 1;
    assert.equal(JSON.parse(init.body).token, "panel-token");
    return ok({ session_token: "sess-new" });
  }
  if (auth === "Bearer sess-new") return ok({ url });
  if (url === "/api/slow") return slowFirstResponse; // 401 held back
  return unauthorized();
};

require(path.join(process.cwd(), "ui", "session.js"));
const GGSession = global.window.GGSession;
assert.ok(GGSession, "window.GGSession exported");
assert.equal(GGSession.get(), "");

(async () => {
  // Slow request goes out before login (no session yet); its 401 is
  // delayed until after the fast requests have logged in.
  const slow = GGSession.request("/api/slow", {}, "Panel token:");
  const fast1 = GGSession.request("/api/fast", {}, "Panel token:");
  const fast2 = GGSession.request("/api/fast", {}, "Panel token:");

  const [r1, r2] = await Promise.all([fast1, fast2]);
  assert.equal(r1.status, 200, "fast1 retried after login");
  assert.equal(r2.status, 200, "fast2 retried after login");
  assert.equal(promptCount, 1, "concurrent 401s prompt exactly once");
  assert.equal(loginCount, 1, "concurrent 401s log in exactly once");
  assert.equal(GGSession.get(), "sess-new", "session stored");

  // Now the delayed 401 for the pre-login slow request arrives.
  releaseSlow();
  const rSlow = await slow;
  assert.equal(rSlow.status, 200, "delayed-401 request retried and succeeded");
  assert.equal(promptCount, 1, "delayed 401 must NOT prompt again (dialogs == 1)");
  assert.equal(loginCount, 1, "delayed 401 must NOT log in again");

  const slowCalls = calls.filter((c) => c.url === "/api/slow");
  assert.deepEqual(
    slowCalls.map((c) => c.auth),
    ["", "Bearer sess-new"],
    "slow request retried once with the new session"
  );
  console.log("PASS session-delayed-401 (prompt count == 1, retried with new session)");
})().catch((err) => {
  console.error("FAIL session-delayed-401 --", err.message);
  process.exit(1);
});
NODE
