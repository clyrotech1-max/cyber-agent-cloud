/* Avin service worker: branded notifications + click-to-open.
   No offline caching / no push subscription — notifications only fire
   while the app is open (task complete, scheduled runs). */
self.addEventListener("install", (e) => { self.skipWaiting(); });
self.addEventListener("activate", (e) => { e.waitUntil(self.clients.claim()); });
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || "/";
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const client of list) {
        if ("focus" in client) return client.focus();
      }
      return self.clients.openWindow(url);
    })
  );
});
self.addEventListener("push", (e) => {
  let data = {};
  try { data = e.data ? e.data.json() : {}; } catch { data = { body: e.data ? e.data.text() : "" }; }
  e.waitUntil(self.registration.showNotification(data.title || "Avin", {
    body: data.body || "You have a new update.",
    icon: "/icon-192.png", badge: "/badge-96.png",
    tag: data.tag || "avin-push",
    data: { url: data.url || "/" },
  }));
});
