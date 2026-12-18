// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Shared by the background worker, the popup and the settings page. No DOM, no network.
(() => {
  const DEFAULT_GATEWAY = 'http://127.0.0.1:8787';

  // The AI sites covered out of the box. When the switch is off these show the block screen.
  const BUILTIN_SITES = {
    'chatgpt.com': 'chatgpt',
    'chat.openai.com': 'chatgpt',
    'claude.ai': 'claude',
    'gemini.google.com': 'gemini',
  };

  const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

  /**
   * "http://host:port" with no path, or null when the address cannot be used. A gateway that is not on this
   * computer must use https: the message and the token travel to it, and plain http would send both in the clear.
   * An address typed without a scheme gets http only for this computer, https for anything else.
   */
  function normaliseGateway(value) {
    let text = String(value || '').trim();
    if (!text) return DEFAULT_GATEWAY;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
      const host = text.replace(/^\[/, '[').split(/[/:?#]/)[0].toLowerCase();
      text = (LOCAL_HOSTS.has(host) || text.startsWith('[::1]') ? 'http://' : 'https://') + text;
    }
    let url;
    try { url = new URL(text); } catch { return null; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    if (/\s/.test(text) || !/^([a-z0-9-]+(\.[a-z0-9-]+)*|\[[0-9a-f:.]+\])$/i.test(url.hostname)) return null;   // some browsers let odd hosts through
    if (url.protocol === 'http:' && !LOCAL_HOSTS.has(url.hostname)) return null;
    return url.origin;
  }

  /** Why an address was refused, in plain words, or '' when it is fine. */
  function gatewayProblem(value) {
    if (normaliseGateway(value)) return '';
    try {
      const url = new URL(String(value || '').trim());
      if (url.protocol === 'http:' && !LOCAL_HOSTS.has(url.hostname)) return 'Use an https:// address for a gateway that is not on this computer.';
    } catch { /* not a web address at all */ }
    return 'That is not a valid web address.';
  }

  function isLocalGateway(gateway) {
    try {
      return LOCAL_HOSTS.has(new URL(gateway).hostname);
    } catch { return false; }
  }

  /** Chrome match pattern that covers every port of the gateway's host. */
  function originPattern(origin) {
    const url = new URL(origin);
    return url.protocol + '//' + url.hostname + '/*';
  }

  /**
   * What is in force: company policy (chrome.storage.managed) wins over what the user typed.
   * `lockOn` keeps the switch on and cannot be changed from the popup.
   */
  function effectiveConfig(local, managed) {
    local = local || {};
    managed = managed || {};
    const has = (k) => typeof managed[k] === 'string' && managed[k].trim() !== '';
    const lockOn = managed.lockOn === true;
    // Managed by IT: anything set by policy. Managed installs stay closed until set up; a person's own install
    // only warns until it has a token.
    const managedAny = lockOn || has('gatewayUrl') || has('token');
    const gateway = normaliseGateway(has('gatewayUrl') ? managed.gatewayUrl : local.gatewayUrl);
    return {
      enabled: lockOn ? true : local.enabled !== false,       // on unless the user switched it off
      lockOn,
      gatewayUrl: gateway || DEFAULT_GATEWAY,
      gatewayInvalid: gateway === null,
      token: String(has('token') ? managed.token : local.token || '').trim(),
      managed: { gatewayUrl: has('gatewayUrl'), token: has('token'), any: managedAny },
      theme: local.theme === 'light' ? 'light' : 'dark',
    };
  }

  /** Plain words for each reason a message could not be protected. Shown in the popup and on the page. */
  const REASONS = {
    setup: 'ExtraTunnel is not set up yet. Open the ExtraTunnel icon in the toolbar and add your token.',
    setupOpen: 'Finish setup to protect your chats. Until then this site works as normal, and what you type is not sealed.',
    unreachable: 'ExtraTunnel could not reach its gateway. Check that the ExtraTunnel app is running.',
    auth: 'The gateway did not accept your token. Create a new one: in the ExtraTunnel app, open AI calls, then Browser extension, then Create token.',
    permission: 'The browser has not been allowed to reach your gateway yet. Open the ExtraTunnel icon and choose Allow.',
    address: 'The gateway address cannot be used. It must be a web address, and https:// unless it is on this computer. Open the ExtraTunnel icon and correct it.',
    blocked: 'The safety check found something private that could not be hidden.',
    timeout: 'The gateway took too long to answer.',
    error: 'The gateway answered with an error.',
    off: 'ExtraTunnel is switched off.',
    starting: 'ExtraTunnel is still starting. Try again in a moment.',
  };

  const api = { DEFAULT_GATEWAY, BUILTIN_SITES, normaliseGateway, gatewayProblem, isLocalGateway, originPattern, effectiveConfig, REASONS };
  globalThis.ET_SHARED = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
