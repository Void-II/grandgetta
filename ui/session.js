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
  const hostPrompt = (text) =>
    global.prompt ? global.prompt(text) : globalThis.prompt(text);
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
      const entered = hostPrompt(promptText || "Panel token:");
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
