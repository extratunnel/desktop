// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The browser half of chat_site_live.py: opens the real chatgpt.com with nobody signed in, through the
// sandbox tunnel, with NO add-on loaded, and types the messages it is given. Planted values only.
//   node chat_site_live.mjs <out folder> <chromium|webkit> <tunnel port> <tunnel key fingerprint> <messages as JSON>
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const { chromium, webkit } = createRequire(path.join(here, '../../../extension/package.json'))('playwright');
const [out, engineName, port, spki, messagesJson] = process.argv.slice(2);
const plan = JSON.parse(messagesJson);                 // { first: [..], afterReload: [..] }
const engine = engineName === 'webkit' ? webkit : chromium;
const BOX = '#prompt-textarea, #mobile-composer-prompt, textarea[name="prompt"]';
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
fs.mkdirSync(out, { recursive: true });

// Chromium is told to trust the tunnel's key (what the owner's browser does through the keychain). WebKit has
// no such option here, so certificate errors are ignored for it.
const browser = await engine.launch({ headless: true, proxy: { server: 'http://127.0.0.1:' + port },
  args: engine === chromium ? ['--disable-blink-features=AutomationControlled', '--ignore-certificate-errors-spki-list=' + spki] : [] });
const context = await browser.newContext({ ignoreHTTPSErrors: true, ...(engine === chromium ? { userAgent: UA } : {}) });
const page = await context.newPage();
const log = { engine: engineName, extensions: 0, steps: [], typed: [], documents: [] };
const save = () => fs.writeFileSync(path.join(out, 'log.json'), JSON.stringify(log, null, 1));

page.on('request', (r) => {
  const u = new URL(r.url());
  if (r.method() === 'POST' && /\/conversation(\/updates)?$/.test(u.pathname)) log.typed.push({ path: u.pathname, body: (r.postData() || '').slice(0, 4000) });
});
page.on('response', (r) => {
  if (r.request().resourceType() === 'document' && new URL(r.url()).pathname.indexOf('/sentinel/') < 0) {
    log.documents.push({ url: r.url(), status: r.status(), csp: r.headers()['content-security-policy'] || null });
  }
});

const look = () => page.evaluate(() => {
  const host = document.querySelector('[data-et-ui]');
  const root = host && host.shadowRoot;
  const pill = root && root.querySelector('.bar:not([hidden]) .pill');
  return {
    url: location.href,
    helper: document.documentElement.getAttribute('data-et-page'),
    guard: document.documentElement.getAttribute('data-et-guard'),
    helperTag: [...document.scripts].filter((s) => s.src.includes('/__extratunnel__/')).map((s) => ({ src: s.src, nonce: !!s.nonce })),
    main: (document.querySelector('main') || document.body).innerText.slice(0, 6000),
    bar: pill ? pill.textContent : null,
    kept: root ? [...root.querySelectorAll('.panel li')].map((li) => li.textContent) : [],
    banners: root ? [...root.querySelectorAll('.banner')].map((b) => b.textContent) : [],
  };
});

async function open() {
  await page.goto('https://chatgpt.com/', { waitUntil: 'domcontentloaded', timeout: 60000 });
  await page.waitForSelector(BOX, { timeout: 45000 });
  await page.waitForTimeout(2500);
}
async function say(text, label) {
  await page.click(BOX);
  await page.keyboard.type(text, { delay: 6 });
  await page.waitForTimeout(400);
  await page.keyboard.press('Enter');
  await page.waitForTimeout(Number(process.env.WAIT_MS || 16000));
  await page.screenshot({ path: path.join(out, label + '.png') });
  log.steps.push({ step: label, typed: text, ...(await look()) });
  save();
}

try {
  await open();
  log.steps.push({ step: 'opened', ...(await look()) });
  let n = 0;
  for (const text of plan.first) await say(text, 'message-' + (++n));
  if (plan.afterReload && plan.afterReload.length) {
    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(6000);
    if (!(await page.$(BOX))) await open();           // the real site sends a signed-out visitor back to its first page
    else await page.waitForTimeout(2000);
    log.steps.push({ step: 'reloaded', ...(await look()) });
    for (const text of plan.afterReload) await say(text, 'message-' + (++n));
  }
} catch (error) {
  log.error = String(error && error.stack || error).slice(0, 1500);
  try { await page.screenshot({ path: path.join(out, 'error.png') }); } catch { /* the page is gone */ }
}
save();
await browser.close();
