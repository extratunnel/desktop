// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Runs in the page's own world (the rest of ExtraTunnel runs apart from it). Two small jobs that
// can only be done from here:
//   1. When the site's Copy button puts a reply on the clipboard, swap placeholders for real values.
//   2. Stop file pickers the site opens from code, while ExtraTunnel is on (files are not sealed).
// It holds no data and makes no network calls. It asks the other half through page events.
(() => {
  if (window.__etHook) return;
  Object.defineProperty(window, '__etHook', { value: true });
  const OPEN = '⟦';
  const guarding = () => document.documentElement.getAttribute('data-et-guard') !== 'off';
  let seq = 0;
  const waiting = new Map();

  document.addEventListener('et:copy-reply', (e) => {
    let msg;
    try { msg = JSON.parse(e.detail); } catch { return; }
    const done = waiting.get(msg.id);
    if (done) { waiting.delete(msg.id); done(String(msg.text)); }
  });
  function restore(text, html) {
    if (typeof text !== 'string' || !text.includes(OPEN)) return Promise.resolve(text);
    return new Promise((resolve) => {
      const id = ++seq;
      waiting.set(id, resolve);
      setTimeout(() => { if (waiting.delete(id)) resolve(text); }, 2500);     // no answer: copy what the site gave
      document.dispatchEvent(new CustomEvent('et:copy-request', { detail: JSON.stringify({ id, text, html: !!html }) }));
    });
  }

  const clip = navigator.clipboard;
  if (clip && Clipboard.prototype.writeText) {
    const writeText = Clipboard.prototype.writeText;
    Clipboard.prototype.writeText = function (text) {
      return restore(text, false).then((real) => writeText.call(this, real));
    };
    const write = Clipboard.prototype.write;
    if (write && window.ClipboardItem) {
      Clipboard.prototype.write = async function (items) {
        try {
          const out = [];
          for (const item of items) {
            const parts = {};
            for (const type of item.types) {
              const blob = await item.getType(type);
              if (type === 'text/plain' || type === 'text/html') {
                parts[type] = new Blob([await restore(await blob.text(), type === 'text/html')], { type });
              } else parts[type] = blob;
            }
            out.push(new ClipboardItem(parts));
          }
          return write.call(this, out);
        } catch {
          return write.call(this, items);
        }
      };
    }
  }

  const blocked = () => { document.dispatchEvent(new CustomEvent('et:file-blocked')); };
  for (const name of ['click', 'showPicker']) {
    const original = HTMLInputElement.prototype[name];
    if (!original) continue;
    HTMLInputElement.prototype[name] = function (...args) {
      if (this.type === 'file' && guarding()) { blocked(); return undefined; }
      return original.apply(this, args);
    };
  }
  if (window.showOpenFilePicker) {
    const original = window.showOpenFilePicker;
    window.showOpenFilePicker = function (...args) {
      if (guarding()) { blocked(); return Promise.reject(new DOMException('Files are not protected yet.', 'AbortError')); }
      return original.apply(this, args);
    };
  }
})();
