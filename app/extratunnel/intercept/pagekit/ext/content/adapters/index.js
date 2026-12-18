// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Chooses the adapter for this page and answers the few questions the rest of the code asks of it.
(() => {
  const ET = (globalThis.__et ||= {});
  const A = ET.adapters;
  const builtin = globalThis.ET_SHARED.BUILTIN_SITES[location.hostname];
  let adapter = A[builtin];
  if (!adapter) {
    // Local test pages (extension/test/mock) are served under /chatgpt/, /claude/ and /gemini/.
    const first = location.pathname.split('/')[1];
    const local = location.hostname === 'localhost' || location.hostname === '127.0.0.1';
    adapter = (local && A[first] && first !== 'generic') ? A[first] : A.generic;
  }
  const E = ET.editor;
  const all = (list, root = document) => {
    const out = [];
    for (const sel of list) {
      try { for (const el of root.querySelectorAll(sel)) if (!out.includes(el)) out.push(el); } catch { /* a selector this browser rejects */ }
    }
    return out;
  };
  const ours = (el) => !!(el && el.closest && el.closest('[data-et-ui]'));

  ET.site = {
    adapter,
    builtin: !!builtin,                                  // one of the managed AI sites: blocked when the switch is off
    degraded: false,                                     // the page no longer looks the way the adapter expects

    /** The main chat box, or null. Falls back to "the text box in use" when the known markup is gone. */
    composer() {
      const known = all(adapter.composer).filter((el) => E.visible(el) && E.closest(el) === el);
      if (known.length) { this.degraded = false; return known[0]; }
      const active = E.closest(document.activeElement);
      const boxes = [...document.querySelectorAll(E.EDITABLE)]
        .filter((el) => E.visible(el) && !ours(el) && E.closest(el) === el);
      if (!boxes.length) return null;
      if (adapter.composer.length) this.degraded = true;
      if (active && boxes.includes(active)) return active;
      return boxes.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom)[0];
    },

    isSend(button) {
      if (adapter.send.some((sel) => { try { return button.matches(sel); } catch { return false; } })) return true;
      return !!adapter.sendText && adapter.sendText.test(button.textContent || button.value || '');
    },

    /** A usable send button for this chat box, if one is on the page. */
    sendFor(editable) {
      const box = this.box(editable);
      const found = [...all(adapter.send, box), ...all(adapter.send)].filter((b) => E.visible(b) && !ours(b));
      return found[0] || null;
    },

    /** The frame around the chat box (used to look for attached files and to place the status bar). */
    box(editable) {
      for (const sel of adapter.box) {
        const el = editable && editable.closest(sel);
        if (el) return el;
      }
      let el = editable;
      for (let i = 0; el && i < 3 && el.parentElement && el.parentElement !== document.body; i++) el = el.parentElement;
      return el || document.body;
    },

    attachments(editable) {
      return all(adapter.attachments, this.box(editable)).filter((el) => E.visible(el) && !ours(el));
    },

    streaming() { return all(adapter.streaming).some(E.visible); },

    root() { return all(adapter.root)[0] || document.body; },

    conversationId() {
      try { return adapter.conversationId(location); } catch { return null; }
    },
    ours,
  };
})();
