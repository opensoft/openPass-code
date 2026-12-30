
const cacheName = "openpass-offline-shell-v16";
const shell = new Set([
  "/offline/",
  "/assets/offline-page.mjs",
  "/assets/offline-cache.mjs",
  "/assets/offline-sync.mjs",
  "/assets/crypto.mjs",
  "/assets/incident-response.mjs",
  "/assets/breach-monitoring.mjs",
  "/assets/vault-lock.mjs",
  "/assets/item-types.mjs",
  "/assets/item-controls.mjs",
  "/assets/organization.mjs",
  "/assets/totp.mjs",
  "/assets/vault.css",
]);

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(cacheName);
    await cache.addAll([...shell].map(path => new Request(path, {
      cache: "reload", credentials: "omit", redirect: "error",
    })));
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith("openpass-offline-shell-") && name !== cacheName) await caches.delete(name);
    }
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", event => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin || url.search ||
      !shell.has(url.pathname)) return;
  event.respondWith((async () => {
    const cache = await caches.open(cacheName);
    return await cache.match(url.pathname) ?? fetch(event.request);
  })());
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  event.waitUntil((async () => {
    const pages = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const home = pages.find(page => {
      const url = new URL(page.url);
      return url.origin === self.location.origin && url.pathname === "/";
    });
    if (home) await home.focus();
    else await self.clients.openWindow("/");
  })());
});
