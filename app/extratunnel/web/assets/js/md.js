// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* A small, safe Markdown renderer.
   It builds elements directly and only ever sets text, so nothing in the input can become markup or script.
   Handles: headings, paragraphs, bullet and numbered lists (nested), tables, code blocks, quotes, rules,
   inline code, bold, italic, strike-through and links. Placeholders such as ⟦NAME_1⟧ are shown as blue marks,
   and real values wrapped in the private markers from text.js are shown as orange marks. */
import { h } from "./ui.js";
import { handleMark, rawMark, RAW_ON, CALC_ON, MARK_OFF } from "./text.js";

const SAFE_LINK = /^(https?:\/\/|mailto:|\/(?!\/)|#)/i;
const STRIP = new RegExp("[" + RAW_ON + CALC_ON + MARK_OFF + "]", "g");
const INLINE = new RegExp([
  "\\\\([\\\\`*_{}\\[\\]()#+\\-.!|~>])",                       // 1 escaped character
  "(`+)(?!`)([\\s\\S]*?[^`])\\2(?!`)",                         // 2,3 inline code
  "(\\u27E6[^\\u27E7\\n]*\\u27E7)",                            // 4 placeholder or formula
  RAW_ON + "([^" + MARK_OFF + "]*)" + MARK_OFF,                // 5 real value
  CALC_ON + "([^" + MARK_OFF + "]*)" + MARK_OFF,               // 6 value worked out here
  "!?\\[([^\\]\\n]*)\\]\\(\\s*<?([^)\\s>]+)>?(?:\\s+\"[^\"]*\")?\\s*\\)", // 7,8 link
  "<(https?:\\/\\/[^>\\s]+)>",                                 // 9 autolink
  "(https?:\\/\\/[^\\s<>\\u27E6]*[^\\s<>\\u27E6.,;:!?'\")\\]])", // 10 bare link
  "\\*\\*(?=\\S)([\\s\\S]*?\\S)\\*\\*",                        // 11 bold
  "__(?=\\S)([\\s\\S]*?\\S)__",                                // 12 bold
  "\\*(?=[^\\s*])([^*\\n]*?[^\\s*])\\*",                       // 13 italic
  "_(?=[^\\s_])([^_\\n]*?[^\\s_])_",                           // 14 italic
  "~~(?=\\S)([\\s\\S]*?\\S)~~",                                // 15 strike-through
  "(\\n)"                                                      // 16 line break
].join("|"), "g");

function wordChar(c) { return !!c && /[\p{L}\p{N}]/u.test(c); }

function link(href, parent, labelText, opts) {
  href = href.replace(STRIP, "");
  if (!SAFE_LINK.test(href)) {
    parent.append(labelText === null ? href : labelText);
    return;
  }
  const a = h("a", { href });
  if (/^https?:/i.test(href)) { a.target = "_blank"; a.rel = "noopener noreferrer"; }
  if (labelText === null) { a.textContent = href; } else { inline(labelText, a, opts); }
  parent.append(a);
}

function inline(text, parent, opts) {
  let last = 0, m;
  const rx = new RegExp(INLINE.source, "g");
  while ((m = rx.exec(text))) {
    // An underscore inside a word (snake_case, NAME_1) is never emphasis.
    if ((m[12] !== undefined || m[14] !== undefined) &&
        (wordChar(text.charAt(m.index - 1)) || wordChar(text.charAt(m.index + m[0].length)))) {
      rx.lastIndex = m.index + 1;
      continue;
    }
    if (m.index > last) { parent.append(text.slice(last, m.index)); }
    last = m.index + m[0].length;
    if (m[1] !== undefined) { parent.append(m[1]); }
    else if (m[3] !== undefined) { parent.append(h("code", m[3].replace(STRIP, "").replace(/^ (.+) $/, "$1"))); }
    else if (m[4] !== undefined) { parent.append(handleMark(m[4])); }
    else if (m[5] !== undefined) { parent.append(rawMark(m[5], false)); }
    else if (m[6] !== undefined) { parent.append(rawMark(m[6], true)); }
    else if (m[8] !== undefined) { link(m[8], parent, m[7] || m[8], opts); }
    else if (m[9] !== undefined) { link(m[9], parent, null, opts); }
    else if (m[10] !== undefined) { link(m[10], parent, null, opts); }
    else if (m[11] !== undefined || m[12] !== undefined) { const el = h("strong"); inline(m[11] !== undefined ? m[11] : m[12], el, opts); parent.append(el); }
    else if (m[13] !== undefined || m[14] !== undefined) { const el = h("em"); inline(m[13] !== undefined ? m[13] : m[14], el, opts); parent.append(el); }
    else if (m[15] !== undefined) { const el = h("del"); inline(m[15], el, opts); parent.append(el); }
    else if (m[16] !== undefined) { parent.append(opts.breaks ? h("br") : " "); }
  }
  if (last < text.length) { parent.append(text.slice(last)); }
}

const RE = {
  fence: /^\s{0,3}(```+|~~~+)\s*([\w+-]*)\s*$/,
  heading: /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/,
  rule: /^\s{0,3}([-*_])(\s*\1){2,}\s*$/,
  quote: /^\s{0,3}>\s?(.*)$/,
  item: /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/,
  divider: /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/
};

function cells(line) {
  let s = line.trim();
  if (s.startsWith("|")) { s = s.slice(1); }
  if (s.endsWith("|") && !s.endsWith("\\|")) { s = s.slice(0, -1); }
  const out = [];
  let cur = "", depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charAt(i);
    if (c === "\\" && s.charAt(i + 1) === "|") { cur += "|"; i++; }
    else if (c === "`") { depth = depth ? 0 : 1; cur += c; }
    else if (c === "|" && !depth) { out.push(cur.trim()); cur = ""; }
    else { cur += c; }
  }
  out.push(cur.trim());
  return out;
}

function indentOf(line) { return line.match(/^\s*/)[0].replace(/\t/g, "    ").length; }

function list(lines, start, opts) {
  const first = lines[start].match(RE.item);
  const base = indentOf(lines[start]);
  const ordered = /\d/.test(first[2]);
  const el = h(ordered ? "ol" : "ul");
  if (ordered && parseInt(first[2], 10) !== 1) { el.start = parseInt(first[2], 10); }
  let i = start;
  while (i < lines.length) {
    const m = lines[i].match(RE.item);
    if (!m || indentOf(lines[i]) !== base || /\d/.test(m[2]) !== ordered) { break; }
    const li = h("li");
    const text = [m[3]];
    i++;
    const nested = [];
    while (i < lines.length) {
      const line = lines[i];
      if (!line.trim()) {
        // a blank line ends the item unless more indented content follows
        const next = lines[i + 1];
        if (next !== undefined && next.trim() && indentOf(next) > base) { i++; continue; }
        break;
      }
      const sub = line.match(RE.item);
      if (sub && indentOf(line) > base) {
        const res = list(lines, i, opts);
        nested.push(res.el);
        i = res.next;
        continue;
      }
      if (sub || indentOf(line) <= base && (RE.heading.test(line) || RE.fence.test(line) || RE.rule.test(line))) { break; }
      if (indentOf(line) <= base && nested.length) { break; }
      text.push(line.trim());
      i++;
    }
    const task = text[0].match(/^\[([ xX])\]\s+(.*)$/);
    if (task) { text[0] = (task[1] === " " ? "☐ " : "☑ ") + task[2]; }
    inline(text.join("\n"), li, opts);
    nested.forEach((n) => li.append(n));
    el.append(li);
    while (i < lines.length && !lines[i].trim() && lines[i + 1] !== undefined && RE.item.test(lines[i + 1]) && indentOf(lines[i + 1]) === base) { i++; }
  }
  return { el, next: i };
}

export function renderMarkdown(source, options) {
  const opts = Object.assign({ breaks: false }, options);
  const root = h("div.md");
  const lines = String(source || "").replace(/\r\n?/g, "\n").split("\n");
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    let m;
    if ((m = line.match(RE.fence))) {
      const mark = m[1].charAt(0), size = m[1].length, body = [];
      i++;
      while (i < lines.length) {
        const end = lines[i].match(/^\s{0,3}(```+|~~~+)\s*$/);
        if (end && end[1].charAt(0) === mark && end[1].length >= size) { i++; break; }
        body.push(lines[i]);
        i++;
      }
      root.append(h("pre", { tabindex: "0" }, h("code", body.join("\n").replace(STRIP, ""))));
      continue;
    }
    if ((m = line.match(RE.heading))) {
      const el = h("h" + Math.min(m[1].length, 4));
      inline(m[2], el, opts);
      root.append(el);
      i++;
      continue;
    }
    if (RE.rule.test(line)) { root.append(h("hr")); i++; continue; }
    if (RE.quote.test(line)) {
      const body = [];
      while (i < lines.length && RE.quote.test(lines[i])) { body.push(lines[i].match(RE.quote)[1]); i++; }
      const quote = h("blockquote");
      quote.append(...renderMarkdown(body.join("\n"), opts).childNodes);
      root.append(quote);
      continue;
    }
    if (line.includes("|") && lines[i + 1] !== undefined && lines[i + 1].includes("-") && RE.divider.test(lines[i + 1]) &&
        cells(lines[i + 1]).length === cells(line).length) {
      const head = cells(line);
      const align = cells(lines[i + 1]).map((c) => (c.startsWith(":") && c.endsWith(":")) ? "center" : c.endsWith(":") ? "right" : null);
      const table = h("table");
      const tr = h("tr");
      head.forEach((c, k) => { const th = h("th", { scope: "col" }); if (align[k]) { th.style.textAlign = align[k]; } inline(c, th, opts); tr.append(th); });
      table.append(h("thead", tr));
      const body = h("tbody");
      i += 2;
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        const row = h("tr");
        const vals = cells(lines[i]);
        head.forEach((_, k) => { const td = h("td"); if (align[k]) { td.style.textAlign = align[k]; } inline(vals[k] || "", td, opts); row.append(td); });
        body.append(row);
        i++;
      }
      table.append(body);
      root.append(h("div.t-wrap", { tabindex: "0", role: "region", "aria-label": "Table" }, table));
      continue;
    }
    if (RE.item.test(line)) {
      const res = list(lines, i, opts);
      root.append(res.el);
      i = res.next;
      continue;
    }
    const para = [];
    while (i < lines.length && lines[i].trim() && !RE.fence.test(lines[i]) && !RE.heading.test(lines[i]) && !RE.rule.test(lines[i]) &&
           !RE.quote.test(lines[i]) && !(para.length && RE.item.test(lines[i])) &&
           !(lines[i].includes("|") && lines[i + 1] !== undefined && RE.divider.test(lines[i + 1]) && lines[i + 1].includes("-") && para.length)) {
      para.push(lines[i].trim());
      i++;
    }
    if (!para.length) { para.push(lines[i].trim()); i++; }
    const p = h("p");
    inline(para.join("\n"), p, opts);
    root.append(p);
  }
  return root;
}
