// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Runs before the first paint: applies the remembered theme so the page never flashes. */
(function (d) {
  var theme = "dark";
  try {
    var saved = localStorage.getItem("et-theme");
    if (saved === "light" || saved === "dark") { theme = saved; }
  } catch (e) { /* private mode */ }
  d.setAttribute("data-theme", theme);
})(document.documentElement);
