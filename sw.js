// Self-destructing Service Worker v6: purges all old caches so app always runs 100% LIVE network!
self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(keys.map((k) => caches.delete(k)));
      await self.registration.unregister();
      const clients = await self.clients.matchAll({ type: "window" });
      for (const c of clients) {
        c.navigate(c.url).catch(() => {});
      }
    })()
  );
});
