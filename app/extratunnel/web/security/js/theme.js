// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Light by default, dark when the system is dark, unless the person picked one (Settings or the top-bar button).
// Loaded before the stylesheet paints so there is no flash of the wrong theme.
(function () {
  var KEY = "et-sec-theme";
  var mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function pick() {
    var p = localStorage.getItem(KEY) || "system";
    return p === "dark" || p === "light" ? p : (mq && mq.matches ? "dark" : "light");
  }
  function apply() {
    var t = pick();
    document.documentElement.dataset.theme = t;
    var m = document.querySelector('meta[name="theme-color"]');
    if (m) m.setAttribute("content", t === "dark" ? "#0A0A0A" : "#F7F5F0");
  }
  apply();
  if (mq && mq.addEventListener) mq.addEventListener("change", function () {
    if ((localStorage.getItem(KEY) || "system") === "system") { apply(); window.dispatchEvent(new Event("et-theme")); }
  });
  window.etTheme = {
    get: function () { return localStorage.getItem(KEY) || "system"; },
    set: function (p) { localStorage.setItem(KEY, p); apply(); window.dispatchEvent(new Event("et-theme")); },
    now: pick,
  };
})();
