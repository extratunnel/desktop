// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Real product marks for AI services and apps (the bundle the classic app already ships: /assets/js/brand.js,
// inline SVG, nothing fetched from anywhere else), drawn in one colour on a neutral tile so the screens stay
// white, black and orange. Unknown names get a two-letter mark.
import { h, toast } from "./ui.js";

let mod = null, loaded = null;
export function loadBrands() {
  if (!loaded) loaded = import("/assets/js/brand.js").then((m) => { mod = m; return m; }).catch(() => { mod = {}; return mod; });
  return loaded;
}

function initials(name) {
  const w = String(name || "?").replace(/[^A-Za-z0-9 ]/g, " ").split(/\s+/).filter(Boolean);
  return (w.length > 1 ? w[0][0] + w[1][0] : String(name || "?").slice(0, 2)).toUpperCase();
}

// names the bundle knows under another key
const KEY = { "anthropic api": "anthropic", "openai api": "openai", "google gemini api": "gemini", "claude code": "claude-code", "chrome": "google chrome",
  "github copilot": "github copilot", "gpt": "openai", "mistral api": "mistral", "xai api": "xai grok", "grok": "xai grok",
  "deepseek api": "deepseek", "perplexity api": "perplexity", "gemini": "gemini", "claude": "claude", "chatgpt": "chatgpt", "codex": "codex" };

/** A mark tile for an AI service or app: `logo("Anthropic API")`, `logo("Cursor", "lg")`. Call loadBrands() first. */
export function logo(name, size) {
  const el = h("span.mk" + (size ? "." + size : ""), { title: name || "", "aria-hidden": "true" });
  const key = KEY[String(name || "").toLowerCase()] || name;
  const mk = mod && mod.productMark ? mod.productMark(null, key) : null;
  if (mk && !mk.classList.contains("is-letters")) {
    if (mk.classList.contains("is-art")) el.classList.add("art");
    if (mk.dataset.tone) el.dataset.tone = mk.dataset.tone;
    el.append(...mk.childNodes);
  } else {
    el.classList.add("letters");
    el.textContent = initials(name);
  }
  return el;
}

/** Copy to the clipboard, with the old way as a fallback (some web views refuse the new one). */
export async function copyText(text, said) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    const t = h("textarea", { style: { position: "fixed", left: "-9999px" } }, text);
    document.body.append(t);
    t.select();
    try { document.execCommand("copy"); } catch (e2) { /* nothing more to try */ }
    t.remove();
  }
  toast(said || "Copied.");
}
