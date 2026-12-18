// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Reading and replacing the text of a chat box. The big AI sites use rich editors (ProseMirror on
// ChatGPT and Claude, Quill on Gemini), so text is put in the way a person would put it in, and
// every write is read back before anything is allowed to be sent.
(() => {
  const ET = (globalThis.__et ||= {});
  const EDITABLE = 'textarea, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]';
  const BLOCK_RE = /^(P|DIV|LI|PRE|H[1-6]|BLOCKQUOTE|UL|OL|TR|SECTION|ARTICLE)$/;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  /** The whole editable box that `node` sits in, or null. */
  function closest(node) {
    let el = node && (node.nodeType === 1 ? node : node.parentElement);
    el = el && el.closest ? el.closest(EDITABLE) : null;
    if (!el) return null;
    while (el.parentElement && el.parentElement.isContentEditable) el = el.parentElement;
    if (el.tagName === 'TEXTAREA' && (el.readOnly || el.disabled)) return null;
    return el;
  }

  const isField = (el) => el.tagName === 'TEXTAREA' || el.tagName === 'INPUT';
  const visible = (el) => !!el && el.isConnected && el.getClientRects().length > 0;

  /** The text a person sees in the box, one line per paragraph. */
  function read(el) {
    if (!el) return '';
    if (isField(el)) return el.value;
    const lines = [];
    let ended = true, fresh = false;
    const line = () => { lines.push(''); };
    (function walk(node) {
      for (const child of node.childNodes) {
        if (child.nodeType === 3) {
          const text = child.data.replace(/[​﻿]/g, '');
          if (!text) continue;
          if (ended) { line(); ended = false; }
          fresh = false;
          lines[lines.length - 1] += text;
        } else if (child.nodeType === 1) {
          if (child.tagName === 'BR') {
            if (!child.nextSibling) continue;                       // the editor's own end-of-line filler
            if (ended) { line(); ended = false; }
            line(); fresh = false;
          } else if (BLOCK_RE.test(child.tagName)) {
            if (ended) { line(); ended = false; fresh = true; } else if (!fresh) { line(); fresh = true; }
            walk(child);
            ended = true; fresh = false;
          } else {
            walk(child);
          }
        }
      }
    })(el);
    return lines.join('\n').replace(/ /g, ' ');
  }

  function selectAll(el) {
    el.focus();
    const range = document.createRange();
    range.selectNodeContents(el);
    const sel = getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }

  async function holds(el, text) {
    const want = ET.h.norm(text);
    for (let i = 0; i < 12; i++) {
      if (ET.h.norm(read(el)) === want) return true;
      await sleep(25);
    }
    return false;
  }

  const WAYS = {
    // Typed-in text: the editor sees ordinary typing, never a paste (some sites turn long pastes into files).
    async insertText(el, text) {
      selectAll(el);
      await sleep(20);                                              // let the editor notice the selection
      document.execCommand('insertText', false, text);
    },
    async paste(el, text) {
      selectAll(el);
      await sleep(20);
      const data = new DataTransfer();
      data.setData('text/plain', text);
      el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true, composed: true }));
    },
    // Last resort: write the paragraphs directly and tell the editor something was typed.
    async dom(el, text) {
      el.focus();
      const blocks = text.split('\n').map((lineText) => {
        const p = document.createElement('p');
        if (lineText) p.textContent = lineText; else p.appendChild(document.createElement('br'));
        return p;
      });
      el.replaceChildren(...blocks);
      el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText', data: text }));
    },
  };

  /**
   * Replace the box's content with `text`. Resolves true only when the box then really holds it.
   * `order` lets a site adapter choose which ways to try.
   */
  async function write(el, text, order) {
    if (!el || !el.isConnected) return false;
    if (isField(el)) {
      const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, text);       // past React's own setter
      el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText', data: text }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      ET.editor.lastWay = 'field';
      return holds(el, text);
    }
    for (const way of order || ['insertText', 'paste', 'dom']) {
      try { await WAYS[way](el, text); } catch { continue; }
      if (await holds(el, text)) { ET.editor.lastWay = way; return true; }
    }
    return false;
  }

  /** Put plain text at the caret (used when a paste carried a file next to its text). */
  function insertAtCaret(el, text) {
    el.focus();
    if (isField(el)) {
      el.setRangeText(text, el.selectionStart, el.selectionEnd, 'end');
      el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText', data: text }));
    } else {
      document.execCommand('insertText', false, text);
    }
  }

  ET.editor = { EDITABLE, closest, read, write, insertAtCaret, visible, sleep };
})();
