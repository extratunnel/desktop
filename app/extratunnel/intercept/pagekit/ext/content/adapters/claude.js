// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Claude (claude.ai). Only selectors and address rules live here.
(() => {
  const ET = (globalThis.__et ||= {});
  (ET.adapters ||= {}).claude = {
    name: 'claude',
    label: 'Claude',
    composer: ['div[data-testid="chat-input"]', 'div.ProseMirror[contenteditable="true"]', 'fieldset div[contenteditable="true"]'],
    send: [
      'button[aria-label="Send message"]', 'button[aria-label="Send Message"]', 'button[data-testid="send-button"]',
      'fieldset button[aria-label*="Send" i]',
    ],
    streaming: ['[data-is-streaming="true"]', 'button[aria-label="Stop response"]'],
    root: ['main'],
    box: ['fieldset', 'form'],
    attachments: [
      '[data-testid="file-thumbnail"]', '[data-testid*="attachment" i]', '[data-testid*="file-preview" i]',
      'button[aria-label^="Remove" i]',
    ],
    // Claude turns a long paste into an attached file, so text is typed in, never pasted.
    writeOrder: ['insertText', 'dom'],
    conversationId(loc) {
      const m = loc.pathname.match(/\/chat\/([A-Za-z0-9-]{8,})/);
      return m ? m[1] : null;
    },
  };
})();
