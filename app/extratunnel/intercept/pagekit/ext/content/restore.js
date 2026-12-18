// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Puts real values back into what the page shows: replies as they stream in, and the person's own
// sent messages. The page's text is changed in place (never its elements, so the site's own code
// keeps working) and each restored value gets a faint mark through the CSS Custom Highlight API.
//
// The rule while a reply is arriving: text is shown up to an open bracket and no further, so a
// half-written placeholder is never on screen. This runs inside the mutation callback, which the
// browser calls before it paints.
(() => {
  const ET = (globalThis.__et ||= {});
  const H = ET.h;
  const INLINE = new Set(['SPAN', 'EM', 'STRONG', 'B', 'I', 'A', 'CODE', 'MARK', 'SUB', 'SUP', 'U', 'S', 'DEL', 'FONT',
    'SMALL', 'KBD', 'ABBR', 'CITE', 'Q', 'LABEL', 'TIME', 'VAR', 'SAMP', 'BDI', 'BDO', 'INS']);
  // If the page's Markdown turned "a*b ... c*d" inside a tag into italics, put the stars back.
  const MARKDOWN = { EM: '*', I: '*', STRONG: '**', B: '**', DEL: '~~', S: '~~' };
  const SKIP = 'script,style,noscript,title,textarea,[contenteditable=""],[contenteditable="true"],' +
    '[contenteditable="plaintext-only"],nav,aside,[role="navigation"],[data-et-ui]';
  const SETTLE_MS = 700;        // quiet for this long: placeholders written without brackets are restored too
  const REVEAL_MS = 2500;       // quiet for this long and the reply has ended: show a broken placeholder, marked
  const WAIT = '…';

  const recs = new WeakMap();   // text node -> { orig, shown }
  const groups = new WeakSet(); // elements handled as one unit (a sent message that starts with the guide)
  const blocks = new Set();     // units that hold at least one changed text node
  const active = new Map();     // unit -> time of last change, until it has settled
  const settled = new WeakSet();
  const revealed = new WeakSet();
  const flagsBy = new Map();    // unit -> how many marked problems it shows
  const marked = new Map();     // text node -> [{ range, kind }]
  const cache = new Map();      // conversation -> Map(key -> { status, text })
  const wanted = new Map();     // conversation -> Set(key), waiting for the gateway
  let aiView = false, flushTimer = 0, changeTimer = 0, running = false;
  let rootEl = null, rootAt = 0;

  const HL = {};
  if (globalThis.Highlight && globalThis.CSS && CSS.highlights) {
    for (const kind of ['real', 'calc', 'flag', 'wait', 'ai']) {
      HL[kind] = new Highlight();
      CSS.highlights.set('et-' + kind, HL[kind]);
    }
  }

  function root() {
    const now = Date.now();
    if (!rootEl || !rootEl.isConnected || now - rootAt > 1000) { rootEl = ET.site.root(); rootAt = now; }
    return rootEl;
  }
  function inScope(node) {
    const p = node.parentElement;
    return !!p && p.isConnected && !p.closest(SKIP) && root().contains(p);
  }
  function blockOf(node) {
    let el = node.parentElement;
    while (el && INLINE.has(el.tagName)) el = el.parentElement;
    let block = el;
    for (let a = el; a && a !== document.documentElement; a = a.parentElement) if (groups.has(a)) block = a;
    return block;
  }
  function textNodes(block) {
    const group = groups.has(block), out = [];
    (function walk(el) {
      for (const c of el.childNodes) {
        if (c.nodeType === 3) out.push(c);
        else if (c.nodeType === 1 && !c.matches(SKIP) && (group || INLINE.has(c.tagName))) walk(c);
      }
    })(block);
    return out;
  }
  /** What the page's markup stands for between two neighbouring text nodes. */
  function glue(a, b, block) {
    const chain = (n) => { const out = []; for (let e = n.parentElement; e && e !== block; e = e.parentElement) out.push(e); return out; };
    const ca = chain(a), cb = chain(b);
    let out = '';
    for (const e of ca) if (!cb.includes(e)) out += MARKDOWN[e.tagName] || (INLINE.has(e.tagName) ? '' : '\n');
    for (const e of cb.reverse()) if (!ca.includes(e)) out += MARKDOWN[e.tagName] || (INLINE.has(e.tagName) ? '' : '\n');
    return out.replace(/\n+/g, '\n');
  }

  function setMarks(node, marks) {
    const old = marked.get(node);
    if (old) for (const m of old) HL[m.kind] && HL[m.kind].delete(m.range);
    if (!marks.length) { marked.delete(node); return; }
    const made = [];
    for (const m of marks) {
      if (!HL[m.kind] || m.to <= m.from) continue;
      const range = new Range();
      try { range.setStart(node, m.from); range.setEnd(node, m.to); } catch { continue; }
      HL[m.kind].add(range);
      made.push({ range, kind: m.kind });
    }
    if (made.length) marked.set(node, made); else marked.delete(node);
  }

  // ------------------------------------------------------------------ looking values up
  const convCache = (conv) => { let m = cache.get(conv); if (!m) cache.set(conv, (m = new Map())); return m; };
  function lookup(key) {
    const conv = ET.conv.key();
    const hit = convCache(conv).get(key);
    if (hit) return hit;
    let set = wanted.get(conv);
    if (!set) wanted.set(conv, (set = new Set()));
    set.add(key);
    if (!flushTimer) flushTimer = setTimeout(flush, 15);
    return null;
  }
  async function flush() {
    flushTimer = 0;
    if (running) { flushTimer = setTimeout(flush, 40); return; }
    running = true;
    try {
      await ET.conv.ready();
      const jobs = [...wanted.entries()];
      wanted.clear();
      for (const [conv, keys] of jobs) {
        if (conv !== ET.conv.key()) continue;                 // the chat changed while we waited
        const list = [...keys].filter((k) => !convCache(conv).has(k));
        for (let i = 0; i < list.length; i += 40) {
          const part = list.slice(i, i + 40);
          const r = await ET.send({ type: 'unseal', conversation: conv, tokens: part });
          part.forEach((key, n) => {
            convCache(conv).set(key, r && r.ok && r.results[n] ? r.results[n] : { status: 'offline', text: key });
          });
        }
      }
    } finally { running = false; }
    refresh();
  }
  /** Values the gateway just handed back with a sealed message: no need to ask again. */
  function seed(conv, items) {
    const map = convCache(conv);
    for (const item of items) map.set(H.OPEN + item.handle + H.CLOSE, { status: 'restored', text: item.original });
  }
  /** Forget answers that failed because the gateway was away, and look again. */
  function retry() {
    for (const map of cache.values()) for (const [k, v] of map) if (v.status === 'offline') map.delete(k);
    refresh();
  }

  function resolve(seg) {
    if (seg.t === 'guide') return { text: '', kind: null };
    if (seg.t === 'open') return null;
    const hit = lookup(seg.key);
    if (seg.t === 'bare') return hit && hit.status === 'restored' ? { text: hit.text, kind: 'real' } : null;
    if (!hit) return { text: WAIT, kind: 'wait' };
    if (hit.status === 'restored') return { text: hit.text, kind: 'real' };
    if (hit.status === 'computed') return { text: hit.text, kind: 'calc' };
    if (hit.status === 'failed') return { text: hit.text, kind: 'flag' };
    if (hit.status === 'unknown') return { text: null, kind: 'flag' };          // shown as written, marked
    return { text: null, kind: 'ai' };                                           // gateway away: left as the AI wrote it
  }

  // ------------------------------------------------------------------ one unit of text
  function process(block) {
    if (!block.isConnected) { drop(block); return; }
    const nodes = textNodes(block);
    const pieces = [];
    let full = '', prev = null, any = false;
    for (const node of nodes) {
      const rec = recs.get(node);
      let orig = node.data;
      if (rec) {
        any = true;
        if (orig === rec.shown) orig = rec.orig;
        else if (!orig.startsWith(rec.orig) && orig.startsWith(rec.shown)) orig = rec.orig + orig.slice(rec.shown.length); // the page appended to what we showed
      }
      if (prev) full += glue(prev, node, block);
      pieces.push({ node, orig, start: full.length, end: full.length + orig.length });
      full += orig;
      prev = node;
    }
    if (!any && !H.INTERESTING_RE.test(full)) return;

    const done = revealed.has(block);
    const segs = H.parse(full, { bare: settled.has(block), holdTail: !done });
    let flags = 0, changed = false;
    const plan = segs.map((seg) => {
      if (aiView) return { seg, each: true, kind: 'ai' };
      if (seg.t === 'open') return done ? (flags++, { seg, each: true, kind: 'flag' }) : { seg, text: '', kind: null };
      const r = resolve(seg);
      if (!r) return null;                                           // leave as written
      if (r.kind === 'flag') flags++;
      return r.text === null ? { seg, each: true, kind: r.kind } : { seg, text: r.text, kind: r.kind };
    }).filter(Boolean);

    for (const piece of pieces) {
      let out = '', at = piece.start;
      const marks = [];
      for (const p of plan) {
        if (p.seg.e <= piece.start) continue;
        if (p.seg.s >= piece.end) break;
        const a = Math.max(p.seg.s, piece.start), b = Math.min(p.seg.e, piece.end);
        if (a > at) out += piece.orig.slice(at - piece.start, a - piece.start);
        let rep;
        if (p.each) rep = piece.orig.slice(a - piece.start, b - piece.start);
        else if (!p.placed) { rep = p.text; p.placed = true; } else rep = '';
        if (rep && p.kind) marks.push({ from: out.length, to: out.length + rep.length, kind: p.kind });
        out += rep;
        at = b;
      }
      out += piece.orig.slice(at - piece.start);
      const node = piece.node;
      if (out === piece.orig && !marks.length) {
        if (recs.has(node)) { if (node.data !== piece.orig) node.data = piece.orig; recs.delete(node); setMarks(node, []); }
        continue;
      }
      changed = true;
      if (node.data !== out) node.data = out;
      recs.set(node, { orig: piece.orig, shown: out });
      setMarks(node, marks);
    }
    if (changed) blocks.add(block); else blocks.delete(block);
    if (flags) flagsBy.set(block, flags); else flagsBy.delete(block);
    if (!changeTimer) changeTimer = setTimeout(() => { changeTimer = 0; ET.restore.onChange && ET.restore.onChange(); }, 60);
  }
  function drop(block) { blocks.delete(block); active.delete(block); flagsBy.delete(block); }
  function refresh() { for (const b of [...blocks]) process(b); for (const b of [...active.keys()]) if (!blocks.has(b)) process(b); }

  // ------------------------------------------------------------------ watching the page
  function registerGroup(node) {
    const block = blockOf(node);
    if (!block || groups.has(block) || H.GUIDE_END_RE.test(block.textContent)) return;
    const top = root();
    for (let a = block.parentElement, i = 0; a && i < 6 && top.contains(a) && a !== top; a = a.parentElement, i++) {
      const text = a.textContent;
      if (text.length > 30000) return;
      if (H.GUIDE_END_RE.test(text)) { groups.add(a); return; }
    }
  }
  function tracked(el) {
    for (let a = el; a && a !== document.documentElement; a = a.parentElement) if (blocks.has(a) || active.has(a)) return true;
    return false;
  }
  function gather(el, into) {
    if (el.nodeType !== 1 || el.matches(SKIP)) return;
    if (!H.INTERESTING_RE.test(el.textContent) && !tracked(el)) return;
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    for (let n; (n = walker.nextNode());) into.add(n);
  }
  function run(nodes, elements) {
    const live = [...nodes].filter(inScope);
    for (const node of live) if (node.data.includes('[Privacy guide')) registerGroup(node);
    const todo = new Set();
    for (const node of live) {
      const rec = recs.get(node);
      if (rec && node.data === rec.shown) continue;                       // our own write coming back
      const block = blockOf(node);
      if (block && (rec || H.INTERESTING_RE.test(node.data) || blocks.has(block) || active.has(block))) todo.add(block);
    }
    for (const el of elements) if (blocks.has(el) && el.isConnected) todo.add(el);
    const now = Date.now();
    for (const block of todo) {
      active.set(block, now);
      settled.delete(block);
      revealed.delete(block);
      process(block);
    }
  }
  const observer = new MutationObserver((records) => {
    const nodes = new Set(), elements = new Set();
    for (const r of records) {
      if (r.type === 'characterData') { if (r.target.nodeType === 3) nodes.add(r.target); continue; }
      for (const n of r.addedNodes) {
        if (n.nodeType === 3) nodes.add(n);
        else if (n.nodeType === 1 && !ET.site.ours(n)) gather(n, nodes);
      }
      if (r.removedNodes.length && r.target.nodeType === 1) {
        let el = r.target;
        while (el && INLINE.has(el.tagName)) el = el.parentElement;
        if (el) elements.add(el);
      }
    }
    if (nodes.size || elements.size) run(nodes, elements);
  });

  function scan() {
    if (!document.body) return;
    const nodes = new Set();
    gather(document.body, nodes);
    run(nodes, []);
  }

  let pruneAt = 0;
  setInterval(() => {
    const now = Date.now();
    if (active.size) {
      const streaming = ET.site.streaming();
      for (const [block, at] of [...active]) {
        if (!block.isConnected) { drop(block); continue; }
        const age = now - at;
        if (age >= SETTLE_MS && !settled.has(block)) { settled.add(block); process(block); }
        if (age >= REVEAL_MS && !streaming) { revealed.add(block); active.delete(block); process(block); }
      }
    }
    if (now - pruneAt > 5000) {
      pruneAt = now;
      for (const node of [...marked.keys()]) if (!node.isConnected) setMarks(node, []);
      for (const block of [...blocks]) if (!block.isConnected) drop(block);
    }
  }, 350);

  // Copying with the "what the AI sees" view on still gives real values.
  window.addEventListener('copy', (e) => {
    const text = String(getSelection());
    if (!text.includes(H.OPEN) || !e.clipboardData) return;
    const map = convCache(ET.conv.key());
    const real = H.replaceAll(text, (key) => {
      const hit = map.get(key);
      return hit && (hit.status === 'restored' || hit.status === 'computed') ? hit.text : undefined;
    }, { dropGuide: true });
    if (real === text) return;
    e.clipboardData.setData('text/plain', real);
    e.preventDefault();
  }, true);

  /** For the site's own Copy buttons, which copy the raw reply: the same text with real values. */
  async function unsealText(text, html) {
    const decode = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const keyOf = (key) => (html ? decode(key) : key);
    await ET.conv.ready();
    const conv = ET.conv.key(), map = convCache(conv);
    const missing = [...new Set(H.tokensIn(text).map(keyOf))].filter((k) => !map.has(k));
    for (let i = 0; i < missing.length; i += 40) {
      const part = missing.slice(i, i + 40);
      const r = await ET.send({ type: 'unseal', conversation: conv, tokens: part });
      if (r && r.ok) part.forEach((key, n) => r.results[n] && map.set(key, r.results[n]));
    }
    return H.replaceAll(text, (key) => {
      const hit = map.get(keyOf(key));
      if (!hit || hit.status === 'unknown' || hit.status === 'offline') return undefined;
      return html ? escape(hit.text) : hit.text;
    }, { dropGuide: true });
  }

  ET.restore = {
    start() {
      observer.observe(document.documentElement, { subtree: true, childList: true, characterData: true });
      scan();
    },
    scan, seed, retry, refresh, unsealText,
    setAiView(on) { aiView = !!on; refresh(); scan(); },
    aiView: () => aiView,
    flags() { let n = 0; for (const [b, c] of flagsBy) if (b.isConnected) n += c; return n; },
    /** The chat changed, or its saved name was found: answers asked under the old name are void. */
    rekey() { wanted.clear(); refresh(); scan(); },
    onChange: null,
  };
})();
