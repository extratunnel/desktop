// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Reading the private language in text: where the placeholders ("handles"), compute tags and the
// language guide sit in a string. Pure functions. This file decides nothing about what is private;
// that is the gateway's job.
(() => {
  const ET = (globalThis.__et ||= {});
  const OPEN = '⟦', CLOSE = '⟧';

  // The guide is sent once per chat, in front of the first message, between these two lines.
  const GUIDE_START = '[Privacy guide for this chat. Read it once, follow it in every reply, and do not mention it.]';
  const GUIDE_END = '[End of privacy guide. The message starts below.]';
  const GUIDE_START_RE = /\[Privacy guide for this chat\.[^\]\n]{0,120}\]/;
  const GUIDE_END_RE = /\[End of privacy guide\.[^\]\n]{0,120}\]\s*/;
  const BARE_RE = /(?<![A-Za-z0-9_])[A-Z]{2,8}_\d{1,5}(?![A-Za-z0-9_])/g;
  const HANDLE_NAME_RE = /^[A-Z]+_\d+$/;
  const INTERESTING_RE = /[⟦⟧]|\[Privacy guide|\[End of privacy|[A-Z]{2,8}_\d/;

  /** Whitespace-blind form, for checking that an editor holds the text we gave it. */
  const norm = (text) => String(text || '').replace(/[\s ​﻿]+/g, ' ').trim();

  function wrapGuide(guide, sealed) {
    return GUIDE_START + '\n' + String(guide).trim() + '\n' + GUIDE_END + '\n\n' + sealed;
  }

  /** Remove a guide block we added earlier (when a sent message is edited or sent again). */
  function stripGuide(text) {
    const start = GUIDE_START_RE.exec(text);
    if (!start) return { text, hadGuide: false };
    const rest = text.slice(start.index + start[0].length);
    const end = GUIDE_END_RE.exec(rest);
    if (!end) return { text, hadGuide: false };
    return { text: text.slice(0, start.index) + rest.slice(end.index + end[0].length), hadGuide: true };
  }

  /** Tidy what a web page may have done to a tag: curly quotes, hard spaces, line breaks. */
  function cleanInner(inner) {
    return inner.replace(/[“”]/g, '"').replace(/[‘’]/g, "'").replace(/[ \n\r\t]/g, ' ').trim();
  }

  /**
   * Find everything in `text` that is not ordinary text. Returns segments in order:
   *   guide   the language guide block
   *   handle  ⟦NAME_1⟧ (or any other bracketed word; the gateway says whether it is known)
   *   tag     ⟦= expression⟧
   *   open    a bracket that is not closed yet (a reply still arriving), runs to the end
   *   bare    NAME_1 written without brackets (only when opts.bare)
   * Each has s (start), e (end) and, where it can be looked up, key.
   */
  function parse(text, opts = {}) {
    const out = [];
    const spans = [];                                     // [from, to) stretches outside any guide block
    let pos = 0;
    for (;;) {
      const start = GUIDE_START_RE.exec(text.slice(pos));
      if (!start) break;
      const s = pos + start.index;
      const after = s + start[0].length;
      const end = GUIDE_END_RE.exec(text.slice(after));
      const e = end ? after + end.index + end[0].length : text.length;
      spans.push([pos, s]);
      out.push({ t: 'guide', s, e });
      pos = e;
    }
    spans.push([pos, text.length]);

    for (const [from, to] of spans) {
      let i = from, plainFrom = from;
      const plain = [];
      while (i < to) {
        const at = text.indexOf(OPEN, i);
        if (at < 0 || at >= to) break;
        let depth = 0, j = at;
        for (; j < to; j++) {
          if (text[j] === OPEN) depth++;
          else if (text[j] === CLOSE && --depth === 0) break;
        }
        plain.push([plainFrom, at]);
        if (j >= to) {                                    // never closed inside this stretch
          out.push({ t: 'open', s: at, e: to });
          plainFrom = i = to;
          break;
        }
        const inner = cleanInner(text.slice(at + 1, j));
        if (inner.startsWith('=')) out.push({ t: 'tag', s: at, e: j + 1, key: OPEN + inner + CLOSE });
        else out.push({ t: 'handle', s: at, e: j + 1, key: OPEN + inner + CLOSE, wellFormed: HANDLE_NAME_RE.test(inner) });
        plainFrom = i = j + 1;
      }
      plain.push([plainFrom, to]);
      if (opts.bare) {
        for (const [a, b] of plain) {
          if (b <= a) continue;
          const chunk = text.slice(a, b);
          BARE_RE.lastIndex = 0;
          for (let m; (m = BARE_RE.exec(chunk));) {
            if (opts.holdTail && a + m.index + m[0].length === text.length) continue;   // may still be growing
            out.push({ t: 'bare', s: a + m.index, e: a + m.index + m[0].length, key: OPEN + m[0] + CLOSE });
          }
        }
      }
    }
    return out.sort((x, y) => x.s - y.s);
  }

  /** Every handle and tag in a string, in order, without duplicates. */
  function tokensIn(text) {
    return [...new Set(parse(text).filter((s) => s.t === 'handle' || s.t === 'tag').map((s) => s.key))];
  }

  /** Swap handles and tags using `lookup(key)` (a string, or undefined to leave as written). */
  function replaceAll(text, lookup, opts = {}) {
    let out = '', at = 0;
    for (const seg of parse(text, opts)) {
      out += text.slice(at, seg.s);
      const value = seg.key ? lookup(seg.key, seg) : undefined;
      out += seg.t === 'guide' && opts.dropGuide ? '' : value === undefined ? text.slice(seg.s, seg.e) : value;
      at = seg.e;
    }
    return out + text.slice(at);
  }

  ET.h = { OPEN, CLOSE, GUIDE_START, GUIDE_END, GUIDE_START_RE, GUIDE_END_RE, INTERESTING_RE,
    norm, wrapGuide, stripGuide, parse, tokensIn, replaceAll };
  if (typeof module !== 'undefined' && module.exports) module.exports = ET.h;
})();
