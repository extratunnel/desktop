// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The page side of ExtraTunnel when the tunnel serves it into the chat site itself (no browser add-on).
//
// The split is different from the add-on's. The message is sealed by the tunnel on its way out, where it
// cannot be skipped, so this page never has to stop a send or rewrite the message box. What is left for
// the page to do:
//   1. put the real values back into what the page shows (content/restore.js, unchanged),
//   2. check in, so the tunnel knows this page can show them,
//   3. say what happened: the status bar by the message box, and a banner when the tunnel stopped something,
//   4. stop files at the door (they are not sealed) and give real values to the site's Copy buttons.
// `chrome` here is the stand-in from shim.js.
(() => {
  const ET = (globalThis.__et ||= {});
  const H = ET.h, E = ET.editor, UI = ET.ui, site = ET.site;

  let state = { ready: false, enabled: true, connected: false, reason: 'starting', local: true, theme: 'dark' };
  let port = null;
  const shownNotes = new Set();

  ET.send = (msg) => chrome.runtime.sendMessage(msg).catch(() => ({ ok: false, kind: 'unreachable' }));

  // One Codebook per site: the tunnel seals every chat on this site with the same placeholders, so the
  // page never has to work out which chat a placeholder belongs to (also true after a reload).
  ET.conv = { key: () => 'site', ready: () => Promise.resolve() };

  /** True unless we know for certain that sealing is off for this site. Not knowing counts as on. */
  const guarding = () => !(state.ready && !state.enabled);

  function apply(next) {
    const was = state;
    state = next;
    UI.setTheme(matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
    document.documentElement.setAttribute('data-et-guard', guarding() ? 'on' : 'off');
    for (const note of next.notes || []) {
      if (shownNotes.has(note.n)) continue;
      shownNotes.add(note.n);
      UI.banner(note.title || 'Nothing was sent.', note.text || '', { id: 'note-' + note.n, timeout: 30000 });
    }
    if (state.connected && !was.connected) ET.restore.retry();
    updateBar();
  }

  // ------------------------------------------------------------------ the status bar
  function updateBar() {
    if (document.readyState === 'loading') return;      // wait until the page has built itself
    if (state.ready && !state.enabled) { UI.hideBar(); return; }
    const where = 'on this device';
    const flags = ET.restore.flags();
    const last = state.last;
    const items = (last && last.items) || [];
    if (!state.ready) UI.bar('idle', 'ExtraTunnel is starting');
    else if (!state.connected) UI.bar('warn', 'ExtraTunnel is not answering. Nothing can be sent.');
    else if (flags) UI.bar('warn', flags === 1 ? 'Check the reply: 1 placeholder not recognised' : 'Check the reply: ' + flags + ' placeholders not recognised');
    else if (!last) UI.bar('ok', 'On. Private details stay ' + where);
    else if (!items.length) UI.bar('ok', 'No private details in the last message');
    else UI.bar('ok', (items.length === 1 ? 'detail stays ' : 'details stay ') + where, items.length);
    UI.details(state.ready && state.connected && (last || flags)
      ? { items, receipt: last ? last.receipt : null, total: last ? last.total || items.length : 0, flags, where, guide: !!(last && last.guide) } : null);
    placeBar();
  }
  function placeBar() {
    const box = site.composer();
    UI.place(box ? site.box(box).getBoundingClientRect() : null);
  }
  setInterval(placeBar, 400);
  addEventListener('resize', placeBar, { passive: true });
  addEventListener('scroll', placeBar, { passive: true, capture: true });
  ET.restore.onChange = updateBar;

  // ------------------------------------------------------------------ a message is going out
  // The tunnel does the sealing. The page only asks afterwards what happened, so the bar can say how many
  // details stayed here, and so a message the tunnel stopped is explained on the page straight away.
  const targetOf = (e) => (e.composedPath && e.composedPath()[0]) || e.target;
  const asElement = (n) => (n && n.nodeType === 1 ? n : n && n.parentElement);
  const stop = (e) => { e.preventDefault(); e.stopImmediatePropagation(); };
  let askTimers = [];
  function askSoon() {
    for (const t of askTimers) clearTimeout(t);
    askTimers = [900, 2500, 6000].map((ms) => setTimeout(() => { try { port && port.postMessage({ type: 'check' }); } catch { /* next round */ } }, ms));
  }
  window.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.shiftKey || e.isComposing || e.keyCode === 229) return;
    if (E.closest(asElement(targetOf(e))) && !site.ours(e.target)) askSoon();
  }, true);
  window.addEventListener('click', (e) => {
    const t = asElement(targetOf(e));
    if (!t || site.ours(e.target)) return;
    if (t.matches('input[type="file"]')) {                         // a file picker about to open
      if (guarding()) { stop(e); fileBanner(); }
      return;
    }
    if (t.closest('button, [role="button"], input[type="submit"]')) askSoon();
  }, true);
  window.addEventListener('submit', () => askSoon(), true);
  window.addEventListener('input', () => { try { port && port.postMessage({ type: 'ping' }); } catch { /* next round */ } }, true);

  // ------------------------------------------------------------------ files and images
  // Sites upload a file the moment it is attached, before send is pressed. So attaching is stopped at the
  // door: the picker, drag and drop, and pasted files. (The tunnel refuses the upload itself as well.)
  function fileBanner() {
    UI.banner('The file was not attached.', 'Files and images are not protected yet. Paste the text into the message box instead.',
      { id: 'file', timeout: 10000 });
  }
  window.addEventListener('change', (e) => {
    const t = asElement(targetOf(e));
    if (!t || !t.matches || !t.matches('input[type="file"]') || !t.files || !t.files.length || !guarding()) return;
    t.value = '';
    stop(e);
    fileBanner();
  }, true);
  window.addEventListener('drop', (e) => {
    if (!guarding() || !e.dataTransfer || ![...e.dataTransfer.types].includes('Files') || site.ours(e.target)) return;
    stop(e);
    fileBanner();
  }, true);
  window.addEventListener('paste', (e) => {
    const data = e.clipboardData;
    if (!guarding() || !data || ![...data.items].some((i) => i.kind === 'file') || site.ours(e.target)) return;
    stop(e);
    const text = data.getData('text/plain');
    const el = E.closest(asElement(targetOf(e)));
    if (text && el) E.insertAtCaret(el, text);                      // keep the words, leave the picture behind
    else fileBanner();
  }, true);
  document.addEventListener('et:file-blocked', fileBanner);

  // The site's own Copy buttons copy the raw reply. page/hook.js asks here for the real values.
  document.addEventListener('et:copy-request', async (e) => {
    let req;
    try { req = JSON.parse(e.detail); } catch { return; }
    let text = req.text;
    if (guarding()) {
      try { text = await ET.restore.unsealText(String(req.text), !!req.html); } catch { /* leave as it was */ }
    }
    document.dispatchEvent(new CustomEvent('et:copy-reply', { detail: JSON.stringify({ id: req.id, text }) }));
  });

  // ------------------------------------------------------------------ start
  try {                                                             // the marks under restored values
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(ET.PAGE_CSS || '');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  } catch { /* an old browser: values are still restored, just not marked */ }

  document.documentElement.setAttribute('data-et-guard', 'on');
  document.documentElement.setAttribute('data-et-page', 'tunnel');
  port = chrome.runtime.connect({ name: 'et-tab' });
  port.onMessage.addListener((m) => { if (m && m.type === 'state') apply(m.state); });
  ET.restore.start();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => { ET.restore.scan(); updateBar(); });
  else updateBar();
})();
