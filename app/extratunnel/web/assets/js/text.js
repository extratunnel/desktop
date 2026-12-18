// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Showing the two sides of a message: placeholders (what leaves) and real values (what stays). */
import { h } from "./ui.js";

export const OPEN = "⟦", CLOSE = "⟧";
// Private-use markers the Markdown renderer turns into highlighted real values.
export const RAW_ON = "", CALC_ON = "", MARK_OFF = "";
const HANDLE_SPLIT = /(⟦[^⟧\n]*⟧)/;

export function isFormula(tag) { return tag.charAt(1) === "="; }

export function handleMark(tag) {
  const formula = isFormula(tag);
  return h("mark.h" + (formula ? ".calc" : ""), {
    title: formula ? "A sum the AI asked this device to work out. It never saw the numbers." : "A placeholder. The real value stayed on this device."
  }, tag);
}

export function rawMark(text, worked) {
  return h("mark.raw" + (worked ? ".calc" : ""), {
    title: worked ? "Worked out on this device from your real values." : "A real value. It stayed on this device."
  }, text);
}

/** Text as it left: every placeholder and formula marked in blue. */
export function sealedNodes(text) {
  const frag = document.createDocumentFragment();
  String(text || "").split(HANDLE_SPLIT).forEach((part, i) => {
    if (!part) { return; }
    frag.append(i % 2 ? handleMark(part) : part);
  });
  return frag;
}

function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

/** Text as the person wrote it: the values that were swapped for placeholders marked in orange. */
export function rawNodes(text, originals) {
  const frag = document.createDocumentFragment();
  text = String(text || "");
  const list = Array.from(new Set((originals || []).filter((o) => o && o.trim()))).sort((a, b) => b.length - a.length);
  if (!list.length) { frag.append(text); return frag; }
  const rx = new RegExp("(" + list.map(escapeRe).join("|") + ")", "g");
  let last = 0, m;
  while ((m = rx.exec(text))) {
    const before = text.charAt(m.index - 1), after = text.charAt(m.index + m[0].length);
    const wordy = (c) => /[\p{L}\p{N}]/u.test(c);
    // Skip a hit that sits inside a longer word or number.
    if ((wordy(before) && wordy(m[0].charAt(0))) || (wordy(after) && wordy(m[0].charAt(m[0].length - 1)))) { continue; }
    if (m.index > last) { frag.append(text.slice(last, m.index)); }
    frag.append(rawMark(m[0]));
    last = m.index + m[0].length;
  }
  if (last < text.length) { frag.append(text.slice(last)); }
  return frag;
}

/** Line up the reply the person reads with the reply the AI actually wrote, and wrap each value the
    device put back in markers. Returns the marked text, or the plain reply when the two do not line up. */
export function markRestored(content, outbound, book) {
  if (!content || !outbound || outbound.indexOf(OPEN) < 0) { return content || ""; }
  const parts = outbound.split(HANDLE_SPLIT);
  let pos = 0, out = "", pending = [];
  // Placeholders whose value is in the Codebook can be matched exactly where they stand.
  const takeKnown = () => {
    while (pending.length) {
      const tag = pending[0];
      const known = isFormula(tag) ? null : book.get(tag.slice(1, -1));
      if (known && content.startsWith(known, pos)) {
        out += RAW_ON + known + MARK_OFF;
        pos += known.length;
      } else if (content.startsWith(tag, pos)) {
        out += tag;                       // the device could not put this one back; it is still a placeholder
        pos += tag.length;
      } else {
        break;
      }
      pending.shift();
    }
  };
  // Whatever is left before the next piece of plain text came from the remaining placeholders or formulas.
  const takeGap = (upto) => {
    if (upto > pos) {
      if (!pending.length) { return false; }
      out += (pending.some(isFormula) ? CALC_ON : RAW_ON) + content.slice(pos, upto) + MARK_OFF;
      pos = upto;
    }
    pending = [];
    return true;
  };
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (i % 2) { pending.push(part); continue; }
    if (!part) { continue; }
    takeKnown();
    const at = pending.length ? content.indexOf(part, pos) : (content.startsWith(part, pos) ? pos : -1);
    if (at < 0 || !takeGap(at)) { return content; }
    out += part;
    pos += part.length;
  }
  takeKnown();
  return takeGap(content.length) ? out : content;
}
