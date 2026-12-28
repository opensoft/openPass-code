// This worker has no fetch handler or protected data. A generic notification
// returns to the ordinary sign-in entry point; the vault checks access again.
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
