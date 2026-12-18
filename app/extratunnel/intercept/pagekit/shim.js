// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// When the tunnel serves ExtraTunnel's page code into a chat site itself, there is no browser add-on
// and so no `chrome.runtime` or `chrome.storage`. This file stands in for the parts the page code uses.
//
//   chrome.runtime.sendMessage(msg)   -> POST /__extratunnel__/rpc on the page's own address. The tunnel
//                                        answers it on this computer and never sends it on to the site.
//   chrome.runtime.connect()          -> a line that reports the tunnel's state and keeps checking in
//   chrome.storage.local              -> memory only. Nothing is kept in the page, and there is no token
//                                        here at all: the tunnel knows who it is working for.
//
// It is a local name inside ExtraTunnel's own code, not the page's `window.chrome`, which is left alone.
(() => {
  const RPC = '/__extratunnel__/rpc';
  const CHECK_MS = 20000;                       // the tunnel wants to hear from the page at least every 90 s
  const send = window.fetch.bind(window);       // taken before the site's own code can wrap it
  const memory = new Map();
  const lines = new Set();
  let state = { ready: false, enabled: true, connected: false, reason: 'starting', local: true, theme: 'dark' };
  let lastCheck = 0, checking = null, sinceNote = 0;

  async function call(msg, timeoutMs) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs || 10000);
    try {
      const res = await send(RPC, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(msg),
        credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer', signal: ctl.signal,
      });
      let data = null;
      try { data = await res.json(); } catch { /* not JSON: the answer did not come from the tunnel */ }
      if (!data || typeof data !== 'object' || data.extratunnel !== true) return { ok: false, kind: 'unreachable' };
      return data;
    } catch {
      return { ok: false, kind: ctl.signal.aborted ? 'timeout' : 'unreachable' };
    } finally {
      clearTimeout(timer);
    }
  }

  function check() {
    if (checking) return checking;
    lastCheck = Date.now();
    checking = call({ type: 'hello', since: sinceNote, shown: document.visibilityState === 'visible' }, 6000).then((r) => {
      const next = r && r.ok
        ? { ready: true, enabled: r.on !== false, connected: r.on !== false, reason: 'ok', local: true, theme: state.theme,
            site: r.site || null, last: r.last || null, notes: r.notes || [], note: r.note || 0 }
        : { ...state, ready: true, connected: false, reason: (r && r.kind) || 'unreachable', notes: [] };
      if (next.note) sinceNote = Math.max(sinceNote, next.note);
      state = next;
      for (const line of lines) line._deliver({ type: 'state', state });
      return state;
    }).finally(() => { checking = null; });
    return checking;
  }
  const checkIfStale = (ms) => { if (Date.now() - lastCheck >= (ms || CHECK_MS - 1000)) check(); };

  setInterval(check, CHECK_MS);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') checkIfStale(3000); });
  addEventListener('pageshow', () => checkIfStale(3000));
  addEventListener('focus', () => checkIfStale(5000));

  const listeners = () => { const set = new Set(); return { set, addListener: (fn) => set.add(fn), removeListener: (fn) => set.delete(fn) }; };

  globalThis.__et_chrome = {
    runtime: {
      id: 'extratunnel-tunnel',
      getURL: (path) => '/__extratunnel__/' + String(path || '').replace(/^\/+/, ''),
      getManifest: () => ({ version: 'tunnel' }),
      sendMessage(msg) {
        if (msg && msg.type === 'state:get') return check().then((s) => ({ ok: true, state: s }));
        return call(msg, msg && msg.type === 'hello' ? 6000 : 15000);
      },
      connect() {
        const onMessage = listeners(), onDisconnect = listeners();
        const line = {
          name: 'et-tab', onMessage, onDisconnect,
          postMessage(msg) { if (msg && msg.type === 'check') check(); else checkIfStale(); },
          disconnect() { lines.delete(line); },
          _deliver(msg) { for (const fn of onMessage.set) { try { fn(msg); } catch { /* one listener must not stop the rest */ } } },
        };
        lines.add(line);
        check();
        return line;
      },
      onMessage: listeners(),
    },
    storage: {
      local: {
        async get(keys) {
          const out = {};
          for (const key of [].concat(keys || [...memory.keys()])) if (memory.has(key)) out[key] = memory.get(key);
          return out;
        },
        async set(values) { for (const [k, v] of Object.entries(values || {})) memory.set(k, v); },
      },
      managed: { async get() { return {}; } },
    },
  };
})();
