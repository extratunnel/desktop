// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* A product's mark on a neutral tile: the real brand mark where the bundle has one (brand-icons.js, built by
   app/scripts/make_brand_icons.py), else a letter mark. Nothing is fetched: marks are inline SVG, or a data: PNG.
   A Simple Icons glyph takes the brand colour, or the theme ink when that colour is too near black or white to
   read; a vendor's own mark (ART) keeps its colours, and one drawn only in black or only in white is flipped on the
   theme it would vanish on (data-tone, app.css). */
import { ICONS, ART, BRANDS } from "./brand-icons.js";

const SVG = "http://www.w3.org/2000/svg";

function initials(name) {
  const words = String(name || "?").replace(/[^A-Za-z0-9 ]/g, " ").split(/\s+/).filter(Boolean);
  return (words.length > 1 ? words[0][0] + words[1][0] : String(name || "?").slice(0, 2)).toUpperCase();
}

/** What the bundle has for an id or a product name: { slug, color, path }, { slug, svg | png, tone } or
    { letters, color }. */
export function brandOf(...keys) {
  for (const k of keys) {
    const hit = k && BRANDS[String(k).toLowerCase()];
    if (typeof hit === "string" && ICONS[hit]) { return { slug: hit, color: ICONS[hit][0], path: ICONS[hit][1] }; }
    if (typeof hit === "string" && ART[hit]) {
      const [kind, body, tone] = ART[hit];
      return { slug: hit, [kind]: body, tone };
    }
    if (Array.isArray(hit)) { return { letters: hit[0], color: hit[1] }; }
  }
  return { letters: initials(keys.find(Boolean)), color: null };
}

/** A tile for the product: `productMark("chatgpt", "ChatGPT", ".app-mark")`. The first key that resolves wins. */
export function productMark(id, name, cls) {
  const b = brandOf(id, name);
  const el = document.createElement("span");
  el.className = "brand-mark" + (cls ? " " + cls.replace(/^\./, "").split(".").join(" ") : "");
  el.setAttribute("aria-hidden", "true");
  if (id) { el.dataset.app = id; }
  if (b.color) { el.style.setProperty("--brand", b.color); }
  if (b.svg || b.png) {
    el.classList.add("has-icon", "is-art");
    el.dataset.brand = b.slug;
    if (b.tone) { el.dataset.tone = b.tone; }
    if (b.svg) {
      const doc = new DOMParser().parseFromString(b.svg.replace("<svg ", '<svg xmlns="' + SVG + '" '), "image/svg+xml");
      const svg = doc.documentElement;
      if (svg && svg.localName === "svg") {
        svg.setAttribute("focusable", "false");
        el.appendChild(document.importNode(svg, true));
      }
    } else if (/^data:image\/png;base64,/.test(b.png)) {
      const img = document.createElement("img");
      img.alt = "";
      img.decoding = "async";
      img.src = b.png;
      el.appendChild(img);
    }
  } else if (b.path) {
    el.classList.add("has-icon");
    el.dataset.brand = b.slug;
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("focusable", "false");
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", b.path);
    svg.appendChild(p);
    el.appendChild(svg);
  } else {
    el.classList.add("is-letters");
    el.textContent = b.letters;
  }
  return el;
}
