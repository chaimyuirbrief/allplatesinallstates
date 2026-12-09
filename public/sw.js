// Set by scripts/version.mjs (matches public/js/version.js). A new version makes installed apps update.
const VERSION = "0.0.11-alpha";
const CACHE = `allplates-${VERSION}`;
const ASSETS = [
  "./",
  "index.html",
  "css/styles.css",
  "js/app.js",
  "js/states.js",
  "js/merge.js",
  "js/version.js",
  "js/stats.js",
  "js/geo.js",
  "js/voice.js",
  "js/passkey.js",
  "js/android-app.js",
  "manifest.webmanifest",
  "icons/favicon.svg",
  "icons/icon-192.png",
  "icons/icon-512.png",
  "icons/maskable-512.png",
  "icons/apple-touch-icon.png",
];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Network-first for pages (fresh when online), cache-first for everything else.
self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/")) return;
  // The Android app download (a redirect) and /.well-known are never the app shell.
  if (url.pathname === "/android" || url.pathname.startsWith("/.well-known/")) return;
  if (req.mode === "navigate") {
    e.respondWith(
      fetch(req)
        .then((res) => {
          // Only the game's own page is the offline shell (not /privacy, /guidelines, /contact).
          const shell = url.pathname === "/" || url.pathname === "/index.html";
          if (shell && res.ok && res.type === "basic") { const copy = res.clone(); caches.open(CACHE).then((c) => c.put("index.html", copy)); }
          return res;
        })
        .catch(() => caches.match("index.html"))
    );
    return;
  }
  // Cache-first; files fetched later (like the state boundaries) are kept for offline use.
  e.respondWith(caches.match(req).then((hit) => hit || fetch(req).then((res) => {
    if (res.ok && url.pathname.startsWith("/data/")) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
    return res;
  })));
});
