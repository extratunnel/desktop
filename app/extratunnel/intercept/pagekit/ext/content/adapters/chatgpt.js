// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// ChatGPT (chatgpt.com, chat.openai.com). Only selectors and address rules live here.
// Each list is tried in order; the first entries are the best-known live markup, checked by hand
// (see README), the rest are fallbacks. The local mock page reproduces the first entry of each.
(() => {
  const ET = (globalThis.__et ||= {});
  (ET.adapters ||= {}).chatgpt = {
    name: 'chatgpt',
    label: 'ChatGPT',
    composer: ['#prompt-textarea', 'div.ProseMirror[contenteditable="true"]', 'textarea[data-testid="prompt-textarea"]', 'form textarea'],
    send: [
      'button[data-testid="send-button"]',
      '#composer-submit-button:not([data-testid="stop-button"]):not([aria-label*="Stop" i])',
      'button[aria-label="Send prompt"]',
      'button[aria-label="Send message"]',
    ],
    streaming: ['button[data-testid="stop-button"]', '.result-streaming'],
    root: ['main'],
    box: ['form[data-type="unified-composer"]', 'form'],
    attachments: [
      '[data-testid*="attachment" i]', 'button[aria-label^="Remove file" i]', 'button[aria-label*="Remove attachment" i]',
      'img[alt*="Uploaded" i]', '[class*="file-upload" i]',
    ],
    conversationId(loc) {
      const m = loc.pathname.match(/\/c\/([A-Za-z0-9-]{8,})/);
      return m ? m[1] : null;
    },
  };
})();
