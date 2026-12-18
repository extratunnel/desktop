// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Gemini (gemini.google.com). Only selectors and address rules live here.
(() => {
  const ET = (globalThis.__et ||= {});
  (ET.adapters ||= {}).gemini = {
    name: 'gemini',
    label: 'Gemini',
    composer: ['rich-textarea .ql-editor[contenteditable="true"]', '.ql-editor[contenteditable="true"]', 'div[contenteditable="true"][role="textbox"]'],
    send: [
      'button.send-button:not(.stop)', 'button[aria-label="Send message"]', '.send-button-container button:not(.stop)',
      'button[data-test-id="send-button"]',
    ],
    streaming: ['button.send-button.stop', 'button[aria-label="Stop response"]', '[aria-busy="true"]'],
    root: ['main', 'chat-window', '.conversation-container'],
    box: ['input-area-v2', '.input-area', '.text-input-field'],
    attachments: [
      'uploader-file-preview', '.file-preview-chip', '[data-test-id*="file-preview" i]', '.attachment-preview-wrapper',
      '[data-test-id*="uploaded" i]',
    ],
    conversationId(loc) {
      const m = loc.pathname.match(/\/(?:app|gem\/[^/]+)\/([0-9a-f]{8,})/i);
      return m ? m[1] : null;
    },
  };
})();
