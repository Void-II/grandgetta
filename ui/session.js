"use strict";

// Shared panel session/login for preview.html (inline) and panel.js.
// Both layers issue requests concurrently on the same page, so the
// login prompt must be single-flight across BOTH: one token dialog,
// never one per request or per layer. A request sent before login
// whose 401 arrives only after another layer already logged in must
// retry with that stored session instead of prompting again (the
// delayed-401 double-dialog bug).
(function (global) {
  const KEY = "gg-session";
  let loginPromise = null;

  // Resolve host APIs at call time so tests can stub
  // fetch/sessionStorage/prompt on the global object.
  const hostFetch = (...args) =>
    global.fetch ? global.fetch(...args) : globalThis.fetch(...args);
  // Dedicated in-page login dialog (no browser prompt()).
  const hostPrompt = (text) => new Promise((resolve) => {
    if (typeof document === "undefined") { resolve(null); return; }
    let dlg = document.getElementById("gg-login");
    if (!dlg) {
      dlg = document.createElement("dialog"); dlg.id = "gg-login";
      dlg.style.cssText = "margin:auto;border:1px solid var(--line,#D8DFCE);border-radius:16px;padding:24px;max-width:min(92vw,380px);font-family:Inter,Vazirmatn,sans-serif;background:var(--surface,#fff);color:var(--ink,#202A27)";
      const fa = (() => { try { return localStorage.getItem("gg-lang") === "fa"; } catch { return false; } })();
      const L = fa ? ["ورود به پنل Grandgetta","توکن پنل را وارد کن.","توکن پنل","ورود","لغو"]
                   : ["Sign in to the Grandgetta panel","Enter the panel token.","Panel token","Sign in","Cancel"];
      dlg.dir = fa ? "rtl" : "ltr";
      dlg.innerHTML = '<form method="dialog"><h2 style="margin:0 0 6px;font-size:19px">' + L[0] + '</h2>' +
        '<p style="margin:0 0 14px;color:var(--muted,#546E5F);font-size:14px;line-height:1.9">' + L[1] + '</p>' +
        '<label style="display:block;font-size:13px;font-weight:600">' + L[2] + '<input id="gg-login-token" type="password" autocomplete="current-password" dir="ltr" style="display:block;width:100%;box-sizing:border-box;margin-top:6px;min-height:44px;border:1px solid var(--line,#D8DFCE);border-radius:10px;padding:9px 12px;font:inherit;background:var(--bg,#F3F5EF);color:var(--ink,#202A27)"></label>' +
        '<div style="display:flex;gap:10px;margin-top:16px"><button id="gg-login-ok" value="ok" style="flex:1;min-height:44px;border:0;border-radius:10px;background:var(--brand-primary,#173F3B);color:var(--brand-signature,#D6E66A);font:inherit;font-weight:700;cursor:pointer">' + L[3] + '</button>' +
        '<button id="gg-login-cancel" value="cancel" formnovalidate style="min-height:44px;border:1px solid var(--line,#D8DFCE);border-radius:10px;background:var(--surface,#fff);color:var(--ink,#202A27);font:inherit;cursor:pointer;padding:0 16px">' + L[4] + '</button></div></form>';
      document.body.append(dlg);
    }
    const input = dlg.querySelector("#gg-login-token");
    input.value = "";
    const done = (v) => { dlg.close(); resolve(v || null); };
    dlg.querySelector("#gg-login-ok").onclick = (e) => { e.preventDefault(); done(input.value.trim()); };
    dlg.querySelector("#gg-login-cancel").onclick = (e) => { e.preventDefault(); done(null); };
    dlg.oncancel = () => resolve(null);
    if (!dlg.open) dlg.showModal();
    input.focus();
  });
  const storage = () => global.sessionStorage || globalThis.sessionStorage;

  function get() {
    try {
      return storage().getItem(KEY) || "";
    } catch {
      return "";
    }
  }

  function set(session) {
    try {
      storage().setItem(KEY, session);
    } catch {
      // Storage unavailable: the returned session still works for
      // the retry; later requests will simply prompt again.
    }
  }

  // Prompt once (single-flight) and exchange the panel token for a
  // session token. Resolves to the session token, "" when the server
  // has auth off (login ok, no session issued), or null when the
  // prompt was cancelled or login failed.
  function loginOnce(promptText) {
    if (loginPromise) return loginPromise;
    let own;
    own = (async () => {
      const entered = await hostPrompt(promptText || "Panel token:");
      if (!entered) return null;
      let login;
      try {
        login = await hostFetch("/api/login", {
          method: "POST",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: entered }),
        });
      } catch {
        return null;
      }
      if (!login.ok) return null;
      const data = await login.json().catch(() => null);
      const session = (data && data.session_token) || "";
      set(session);
      return session;
    })().finally(() => {
      // Clear only our own promise: a newer login started after this
      // one settled must not be wiped by this finally.
      if (loginPromise === own) loginPromise = null;
    });
    loginPromise = own;
    return own;
  }

  // fetch() with panel auth. options are fetch options (plain-object
  // headers) plus optional timeoutMs, applied per attempt so time
  // spent in the login prompt does not eat the retry's budget.
  // On 401: if the stored session changed since this request was
  // sent (another layer logged in meanwhile), retry once with it
  // WITHOUT prompting; otherwise log in via loginOnce() and retry
  // once. Never retries more than once; a still-401 (or cancelled
  // login) response is returned for the caller to handle.
  async function request(url, options, promptText) {
    const opts = options || {};
    const attempt = (session) => {
      const headers = Object.assign({}, opts.headers);
      if (session) headers.Authorization = "Bearer " + session;
      else delete headers.Authorization;
      if (opts.body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-type")) {
        headers["Content-Type"] = "application/json";
      }
      const init = Object.assign({}, opts, { headers });
      delete init.timeoutMs;
      if (opts.timeoutMs && !init.signal && typeof AbortSignal !== "undefined" && AbortSignal.timeout) {
        init.signal = AbortSignal.timeout(opts.timeoutMs);
      }
      return hostFetch(url, init);
    };

    const used = get();
    const response = await attempt(used);
    if (response.status !== 401) return response;

    const stored = get();
    if (stored && stored !== used) {
      // Delayed 401: login already happened while this request was
      // in flight. Reuse that session; do NOT prompt again.
      return attempt(stored);
    }
    const session = await loginOnce(promptText);
    if (session === null) return response;
    return attempt(session);
  }

  global.GGSession = { get, loginOnce, request };
})(typeof window !== "undefined" ? window : globalThis);
