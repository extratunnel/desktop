// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* ExtraTunnel service worker: the app shell only.
   It never stores or answers anything under /api/, /v1/ or /t/, and never touches a request that is not a GET.
   Shell files are fetched from the device first; the stored copy is only a fallback when the device cannot be reached. */
const CACHE = "et-shell-v15";
const SHELL = [
  "/", "/manifest.webmanifest", "/assets/app.css", "/assets/switch.css", "/assets/bench.css", "/assets/language.css", "/assets/pages-a.css", "/assets/pages-b.css", "/assets/mark.svg", "/assets/chev-dark.svg", "/assets/chev-light.svg",
  "/assets/fonts/inter-400.woff2", "/assets/fonts/inter-500.woff2", "/assets/fonts/inter-600.woff2",
  "/assets/icons/icon-192.png",
  "/assets/js/boot.js", "/assets/js/main.js", "/assets/js/api.js", "/assets/js/ui.js", "/assets/js/md.js", "/assets/js/charts.js", "/assets/js/wording.js", "/assets/js/protect.js", "/assets/js/brand.js", "/assets/js/brand-icons.js",
  "/assets/js/text.js", "/assets/js/views/auth.js", "/assets/js/views/chat.js", "/assets/js/views/files.js",
  "/assets/js/views/receipts.js", "/assets/js/views/connect.js", "/assets/js/views/settings.js",
  "/assets/js/views/bench.js", "/assets/js/views/switch.js", "/assets/js/views/live.js", "/assets/js/views/activity.js",
  "/assets/js/views/language.js", "/assets/js/views/coverage.js", "/assets/js/views/welcome.js", "/assets/js/loop.js"
];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

function isPrivate(url) {
  return url.pathname.startsWith("/api/") || url.pathname.startsWith("/v1/") || url.pathname.startsWith("/t/") ||
    url.pathname === "/healthz";
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== self.location.origin || isPrivate(url)) {
    return;                                   // straight to the device, nothing kept
  }
  const isPage = req.mode === "navigate";
  const isShell = isPage || url.pathname.startsWith("/assets/") || url.pathname === "/manifest.webmanifest";
  if (!isShell) { return; }
  event.respondWith(
    fetch(req).then((resp) => {
      if (resp.ok && !isPage) {
        const copy = resp.clone();
        caches.open(CACHE).then((c) => c.put(req, copy));
      } else if (resp.ok && isPage) {
        const copy = resp.clone();
        caches.open(CACHE).then((c) => c.put("/", copy));
      }
      return resp;
    }).catch(() => caches.match(isPage ? "/" : req).then((hit) => hit || Response.error()))
  );
});
