// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Any other chat site the user chose to protect. No site knowledge: the chat box is whichever
// text box the person is typing in, and a send button is anything that looks like one.
(() => {
  const ET = (globalThis.__et ||= {});
  (ET.adapters ||= {}).generic = {
    name: 'generic',
    label: 'this site',
    composer: [],
    send: [
      'button[type="submit"]', 'input[type="submit"]', 'button[aria-label*="send" i]', 'button[title*="send" i]',
      '[data-testid*="send" i]', 'button[class*="send" i]', 'button[id*="send" i]',
    ],
    sendText: /^\s*(send|submit|ask)\s*$/i,
    streaming: ['[aria-busy="true"]', 'button[aria-label*="stop" i]'],
    root: ['main'],
    box: ['form'],
    attachments: ['[data-testid*="attachment" i]', '[class*="attachment" i]', '[class*="file-preview" i]'],
    conversationId(loc) {
      // The last part of the address that looks like an id (letters with digits, eight or more).
      const parts = (loc.pathname + loc.hash).split(/[/#?&=]/).filter((p) => /^[A-Za-z0-9_-]{8,}$/.test(p) && /\d/.test(p));
      return parts.length ? parts[parts.length - 1] : null;
    },
  };
})();
