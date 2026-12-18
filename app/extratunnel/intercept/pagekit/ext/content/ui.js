// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Everything ExtraTunnel draws on an AI site: the status bar by the chat box, the "nothing was
// sent" banner and the block screen. It all lives in one shadow root so the site's own styles and
// theme cannot change it, and it uses only the colour tokens copied from the product website.
(() => {
  const ET = (globalThis.__et ||= {});
  const SVG = 'http://www.w3.org/2000/svg';

  const CSS = `
:host{all:initial;position:fixed;inset:0;z-index:2147483647;pointer-events:none;display:block;
  font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:13px;line-height:1.4;letter-spacing:-0.005em;color:var(--ink)}
*,*::before,*::after{box-sizing:border-box}
button{font:inherit;color:inherit;cursor:pointer}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.mark{width:17px;height:12px;flex:none;color:var(--ink)}
.mark rect{fill:var(--accent)}

.bar{position:fixed;pointer-events:auto;display:flex;flex-direction:column;align-items:flex-start;max-width:min(430px,calc(100vw - 24px))}
.bar[hidden]{display:none}
.pill{display:inline-flex;align-items:center;gap:8px;height:26px;padding:0 11px 0 9px;border-radius:99px;
  background:var(--surface);border:1px solid var(--line-2);color:var(--muted);font-size:12px;font-weight:500;white-space:nowrap}
.pill b{font-weight:600;color:var(--raw)}
.dot{width:6px;height:6px;border-radius:50%;background:var(--dim);flex:none}
.bar[data-tone="ok"] .dot{background:var(--ok)}
.bar[data-tone="warn"] .dot{background:var(--accent)}
.bar[data-tone="warn"] .pill{border-color:var(--raw-line);color:var(--raw)}
.bar[data-tone="busy"] .dot{background:var(--seal)}
.chev{width:8px;height:8px;border-right:1.5px solid var(--dim);border-bottom:1.5px solid var(--dim);transform:rotate(45deg) translateY(-2px);flex:none}
.pill[aria-expanded="true"] .chev{transform:rotate(-135deg) translateY(-2px)}
.pill.plain .chev{display:none}
.panel{position:absolute;left:0;width:min(400px,calc(100vw - 24px));max-height:min(380px,60vh);overflow:auto;
  background:var(--surface);border:1px solid var(--line-2);border-radius:14px;padding:14px 14px 12px;color:var(--ink)}
.bar[data-open="up"] .panel{bottom:calc(100% + 8px)}
.bar[data-open="down"] .panel{top:calc(100% + 8px)}
.panel[hidden]{display:none}
.panel h2{margin:0;font-size:13px;font-weight:600;letter-spacing:-0.01em}
.panel p{margin:4px 0 0;color:var(--muted);font-size:12px}
.panel ul{list-style:none;margin:12px 0 0;padding:0;display:grid;gap:6px}
.panel li{display:flex;align-items:center;gap:8px;min-width:0}
.tk{font-weight:500;font-size:12px;border-radius:7px;padding:2px 7px;font-variant-numeric:tabular-nums;white-space:nowrap}
.tk.raw{background:var(--raw-bg);color:var(--raw);box-shadow:inset 0 0 0 1px var(--raw-line);overflow:hidden;text-overflow:ellipsis;min-width:0}
.tk.seal{background:var(--seal-bg);color:var(--seal);box-shadow:inset 0 0 0 1px var(--seal-line);flex:none}
.arrow{color:var(--dim);flex:none}
.receipt{margin-top:12px;padding-top:10px;border-top:1px solid var(--line);display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted)}
.receipt i{font-style:normal;width:6px;height:6px;border-radius:50%;background:var(--ok);flex:none}
.receipt b{color:var(--ok);font-weight:600}
.receipt code{font:inherit;color:var(--dim)}
.flag{margin-top:10px;padding:8px 10px;border-radius:9px;background:var(--raw-bg);color:var(--raw);font-size:12px;box-shadow:inset 0 0 0 1px var(--raw-line)}
.foot{margin-top:10px;color:var(--dim);font-size:11.5px}

.banners{position:fixed;top:14px;left:50%;transform:translateX(-50%);display:grid;gap:8px;width:min(560px,calc(100vw - 24px));pointer-events:none}
.banner{pointer-events:auto;display:flex;align-items:flex-start;gap:11px;padding:12px 12px 12px 14px;border-radius:14px;
  background:var(--surface);border:1px solid var(--raw-line);color:var(--ink)}
.banner[data-tone="info"]{border-color:var(--line-2)}
.banner .mark{margin-top:3px}
.banner .body{flex:1;min-width:0;font-size:13px}
.banner strong{display:block;font-weight:600;color:var(--raw)}
.banner[data-tone="info"] strong{color:var(--ink)}
.banner span{color:var(--muted)}
.banner .x{flex:none;width:26px;height:26px;border-radius:50%;border:1px solid var(--line-2);background:none;color:var(--muted);font-size:15px;line-height:1;padding:0}
.banner .act{margin-top:8px;height:28px;padding:0 12px;border-radius:99px;border:1px solid var(--line-2);background:var(--surface-2);color:var(--ink);font-size:12px;font-weight:500}

.block{position:fixed;inset:0;pointer-events:auto;background:var(--bg);display:grid;place-items:center;padding:24px;color:var(--ink)}
.block[hidden]{display:none}
.card{width:min(420px,100%);text-align:center}
.card .mark{width:56px;height:40px;margin:0 auto 26px;display:block}
.card h1{margin:0;font-size:30px;font-weight:500;letter-spacing:-0.04em;line-height:1.05}
.card p{margin:14px auto 0;color:var(--muted);font-size:15px;max-width:34ch}
.card .on{margin-top:28px;min-height:48px;padding:0 30px;border-radius:99px;border:1px solid var(--accent);background:var(--accent);color:var(--bg);font-size:15px;font-weight:600}
.card small{display:block;margin-top:18px;color:var(--dim);font-size:12px}
`;

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  };
  /** The brand mark from the site's navigation: two brackets and a square. */
  function mark() {
    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', '0 0 28 20');
    svg.setAttribute('class', 'mark');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(SVG, 'path');
    path.setAttribute('d', 'M8 1.5H2v17h6M20 1.5h6v17h-6');
    path.setAttribute('fill', 'none');
    path.setAttribute('stroke', 'currentColor');
    path.setAttribute('stroke-width', '3');
    const rect = document.createElementNS(SVG, 'rect');
    for (const [k, v] of [['x', 11], ['y', 7], ['width', 6], ['height', 6]]) rect.setAttribute(k, v);
    svg.append(path, rect);
    return svg;
  }

  let host, root, bar, pill, pillText, panel, banners, block, blockButton;
  let theme = 'dark';

  function ensure() {
    if (host) {
      if (!host.isConnected) document.documentElement.appendChild(host);
      return;
    }
    host = document.createElement('div');
    host.setAttribute('data-et-ui', '');
    host.setAttribute('data-theme', theme);
    root = host.attachShadow({ mode: 'open' });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(ET.TOKENS_CSS + CSS);                 // no <style> tag, so the site's own rules cannot refuse it
    root.adoptedStyleSheets = [sheet];

    bar = el('div', 'bar');
    bar.hidden = true;
    bar.dataset.open = 'up';
    pill = el('button', 'pill plain');
    pill.type = 'button';
    pill.setAttribute('aria-expanded', 'false');
    pillText = el('span', 'txt');
    pill.append(mark(), el('span', 'dot'), pillText, el('span', 'chev'));
    panel = el('div', 'panel');
    panel.hidden = true;
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-label', 'Details that stayed on this device');
    pill.addEventListener('click', () => {
      if (pill.classList.contains('plain')) return;
      panel.hidden = !panel.hidden;
      pill.setAttribute('aria-expanded', String(!panel.hidden));
    });
    bar.append(pill, panel);

    banners = el('div', 'banners');
    banners.setAttribute('aria-live', 'assertive');

    block = el('div', 'block');
    block.hidden = true;
    block.setAttribute('role', 'dialog');
    block.setAttribute('aria-modal', 'true');
    block.setAttribute('aria-label', 'ExtraTunnel is off');
    const card = el('div', 'card');
    blockButton = el('button', 'on', 'Turn on');
    blockButton.type = 'button';
    card.append(mark(), el('h1', '', 'ExtraTunnel is off'),
      el('p', '', 'This AI site is covered by ExtraTunnel. It stays blocked while ExtraTunnel is off, so a message cannot go out unprotected by mistake.'),
      blockButton, el('small', '', 'Turning it on seals each message you send here before it goes.'));
    block.append(card);

    root.append(bar, banners, block);
    document.documentElement.appendChild(host);
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && panel && !panel.hidden) { panel.hidden = true; pill.setAttribute('aria-expanded', 'false'); }
    }, true);
  }

  ET.ui = {
    setTheme(next) {
      theme = next === 'light' ? 'light' : 'dark';
      if (host) host.setAttribute('data-theme', theme);
    },

    /** tone: ok | warn | busy | idle. `count` (a number) is shown in the orange "stays here" colour. */
    bar(tone, text, count) {
      ensure();
      bar.hidden = false;
      bar.dataset.tone = tone;
      pillText.replaceChildren();
      if (typeof count === 'number') pillText.append(el('b', '', String(count)), ' ' + text);
      else pillText.append(text);
    },
    hideBar() { if (bar) bar.hidden = true; },

    /** What the bar opens to show. `items` come straight from the gateway's seal response. */
    details(info) {
      ensure();
      panel.replaceChildren();
      const can = !!info && (info.items.length > 0 || !!info.receipt || info.flags > 0);
      pill.classList.toggle('plain', !can);
      if (!can) { panel.hidden = true; pill.setAttribute('aria-expanded', 'false'); return; }
      panel.append(el('h2', '', info.items.length ? 'Stayed ' + info.where : 'Nothing private in the last message'));
      if (info.items.length) {
        panel.append(el('p', '', 'The AI saw the placeholders. The orange values stayed here.'));
        const list = el('ul');
        for (const item of info.items) {
          const row = el('li');
          const raw = el('span', 'tk raw', item.original);
          raw.title = item.original;
          row.append(raw, el('span', 'arrow', '→'), el('span', 'tk seal', ET.h.OPEN + item.handle + ET.h.CLOSE));
          list.append(row);
        }
        panel.append(list);
      }
      if (info.flags > 0) {
        panel.append(el('div', 'flag', info.flags === 1
          ? 'The AI wrote 1 placeholder ExtraTunnel does not know. It is marked in the reply. Check that part before you use it.'
          : 'The AI wrote ' + info.flags + ' placeholders ExtraTunnel does not know. They are marked in the reply. Check those parts before you use them.'));
      }
      if (info.receipt) {
        const line = el('div', 'receipt');
        line.append(el('i'), el('b', '', 'Receipt ' + info.receipt.n), 'signed record of what left', el('code', '', info.receipt.id));
        panel.append(line);
      }
      const foot = [];
      if (info.guide) foot.push('The AI was also sent the short guide that explains placeholders (once per chat).');
      if (info.total > info.items.length) foot.push('This chat so far: ' + info.total + ' details.');
      if (foot.length) panel.append(el('div', 'foot', foot.join(' ')));
    },

    /** Put the bar next to the chat box (a DOMRect), or in the corner when there is none. */
    place(rect) {
      if (!bar || bar.hidden) return;
      if (host && !host.isConnected) document.documentElement.appendChild(host);
      const vh = innerHeight, vw = innerWidth;
      let top, left;
      if (!rect || rect.width === 0) { top = vh - 38; left = 12; }
      else {
        left = Math.max(8, Math.min(rect.left + 10, vw - 220));
        top = rect.bottom + 34 <= vh ? rect.bottom + 6 : rect.top - 32;
        top = Math.max(6, Math.min(top, vh - 32));
      }
      bar.style.left = left + 'px';
      bar.style.top = top + 'px';
      bar.dataset.open = top > vh / 2 ? 'up' : 'down';
    },

    /** A small banner at the top of the page. Returns a function that removes it. */
    banner(title, text, opts = {}) {
      ensure();
      if (opts.id) for (const old of banners.querySelectorAll('[data-id="' + opts.id + '"]')) old.remove();
      const box = el('div', 'banner');
      box.setAttribute('role', 'alert');
      box.dataset.tone = opts.tone || 'stop';
      if (opts.id) box.dataset.id = opts.id;
      const body = el('div', 'body');
      body.append(el('strong', '', title), el('span', '', text));
      const close = el('button', 'x', '×');
      close.type = 'button';
      close.setAttribute('aria-label', 'Close');
      const remove = () => box.remove();
      close.addEventListener('click', remove);
      box.append(mark(), body, close);
      banners.append(box);
      while (banners.children.length > 3) banners.firstChild.remove();
      if (opts.timeout) setTimeout(remove, opts.timeout);
      return remove;
    },
    clearBanners(id) {
      if (!banners) return;
      for (const b of [...banners.children]) if (!id || b.dataset.id === id) b.remove();
    },

    /** The block screen for a covered AI site while the switch is off. */
    block(show, onTurnOn) {
      if (!show && !host) return;
      ensure();
      if (block.hidden === !show) return;
      block.hidden = !show;
      blockButton.onclick = onTurnOn || null;
      if (show) { blockButton.disabled = false; blockButton.textContent = 'Turn on'; blockButton.focus(); }
    },
    blocking() { return !!block && !block.hidden; },
    busyBlock() { if (blockButton) { blockButton.disabled = true; blockButton.textContent = 'Turning on…'; } },
    keepFocus() { if (block && !block.hidden && root.activeElement !== blockButton) blockButton.focus(); },
    host() { return host; },
  };
})();
