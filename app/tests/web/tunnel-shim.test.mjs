// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The stand-in for chrome.runtime and chrome.storage that the tunnel serves into a chat site when there is
// no browser add-on (app/extratunnel/intercept/pagekit/shim.js). Run in a pretend page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const SOURCE = fs.readFileSync(new URL('../../extratunnel/intercept/pagekit/shim.js', import.meta.url), 'utf8');

function page(answer) {
  const calls = [];
  const listeners = {};
  const window = {
    fetch: async (url, init) => {
      calls.push({ url, init });
      const data = await answer(JSON.parse(init.body), calls.length);
      return { json: async () => { if (data === undefined) throw new Error('not JSON'); return data; } };
    },
  };
  const context = vm.createContext({
    window, document: { visibilityState: 'visible', addEventListener: (type, fn) => { listeners[type] = fn; } },
    addEventListener: (type, fn) => { listeners[type] = fn; }, setInterval: () => 0, setTimeout, clearTimeout, AbortController, console,
  });
  vm.runInContext(SOURCE, context);
  return { chrome: context.__et_chrome, calls, window, listeners };
}
const settle = () => new Promise((r) => setTimeout(r, 5));

test('a message goes to the page\'s own address, with no sign-in of any kind', async () => {
  const p = page((msg) => ({ extratunnel: true, ok: true, results: msg.tokens.map((t) => ({ status: 'restored', text: 'real ' + t })) }));
  const r = await p.chrome.runtime.sendMessage({ type: 'unseal', conversation: 'site', tokens: ['⟦NAME_1⟧'] });
  assert.deepEqual(JSON.parse(JSON.stringify(r.results)), [{ status: 'restored', text: 'real ⟦NAME_1⟧' }]);
  const { url, init } = p.calls[0];
  assert.equal(url, '/__extratunnel__/rpc');                                   // same origin: a path, never another address
  assert.equal(init.method, 'POST');
  assert.equal(init.credentials, 'omit');                                      // not even the site's cookies travel with it
  assert.deepEqual(Object.keys(init.headers), ['Content-Type']);               // no Authorization, no token: the tunnel knows who it works for
  assert.deepEqual(JSON.parse(init.body), { type: 'unseal', conversation: 'site', tokens: ['⟦NAME_1⟧'] });
  assert.equal(init.redirect, 'error');
});

test('an answer that did not come from the tunnel is not believed', async () => {
  for (const answer of [() => ({ ok: true, results: [{ status: 'restored', text: 'made up by the site' }] }), () => undefined, () => 'text',
    () => { throw new Error('network'); }]) {
    const p = page(answer);
    const r = await p.chrome.runtime.sendMessage({ type: 'unseal', tokens: ['⟦NAME_1⟧'] });
    assert.equal(r.ok, false);
    assert.equal(r.kind, 'unreachable');
  }
});

test('the site wrapping fetch later does not change where messages go', async () => {
  const p = page(() => ({ extratunnel: true, ok: true }));
  p.window.fetch = async () => { throw new Error('the site took over fetch'); };
  assert.equal((await p.chrome.runtime.sendMessage({ type: 'unseal:text', text: 'x' })).ok, true);
});

test('the open line checks in, reports the state and asks for each note only once', async () => {
  const seen = [];
  const p = page((msg, n) => {
    seen.push(msg);
    return { extratunnel: true, ok: true, on: true, site: 'ChatGPT', note: n === 1 ? 7 : 7, last: { items: [] },
      notes: n === 1 ? [{ n: 7, title: 'Nothing was sent.', text: 'why' }] : [] };
  });
  const states = [];
  const line = p.chrome.runtime.connect({ name: 'et-tab' });
  line.onMessage.addListener((m) => states.push(m));
  await settle();
  assert.equal(seen[0].type, 'hello');
  assert.equal(seen[0].since, 0);
  assert.equal(states.length, 1);
  assert.equal(states[0].type, 'state');
  assert.equal(states[0].state.ready && states[0].state.enabled && states[0].state.connected, true);
  assert.equal(states[0].state.notes[0].title, 'Nothing was sent.');
  line.postMessage({ type: 'check' });
  await settle();
  assert.equal(seen[1].since, 7);                                              // a note already shown is not asked for again
  assert.equal(states[1].state.notes.length, 0);
  const viaMessage = await p.chrome.runtime.sendMessage({ type: 'state:get' });
  assert.equal(viaMessage.ok && viaMessage.state.connected, true);
});

test('when the tunnel does not answer, the page says so instead of pretending', async () => {
  const p = page(() => { throw new Error('gone'); });
  const states = [];
  p.chrome.runtime.connect().onMessage.addListener((m) => states.push(m.state));
  await settle();
  assert.equal(states[0].ready, true);
  assert.equal(states[0].connected, false);
  assert.equal(states[0].reason, 'unreachable');
});

test('nothing is kept in the page', async () => {
  const p = page(() => ({ extratunnel: true, ok: true }));
  await p.chrome.storage.local.set({ token: 'never-used', theme: 'light' });
  assert.deepEqual(JSON.parse(JSON.stringify(await p.chrome.storage.local.get(['theme']))), { theme: 'light' });
  assert.deepEqual(JSON.parse(JSON.stringify(await p.chrome.storage.managed.get())), {});
  assert.equal(p.calls.length, 0);                                             // storage is memory: no request, no localStorage
  assert.equal(p.chrome.runtime.getURL('page.js'), '/__extratunnel__/page.js');
  assert.ok(!/localStorage|indexedDB|document\.cookie/.test(SOURCE));
});
