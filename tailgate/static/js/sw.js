/* Orbit service worker: web push only (no caching, no fetch handler).
 *
 * Rules:
 * - EVERY push shows a notification. Safari revokes subscriptions that get
 *   pushes without one, so the server decides who gets pushed, never this file.
 * - Notifications carry no user content. The payload only ever holds fixed
 *   strings from the server; this file also whitelists them, so even a bad
 *   payload can't put anything else on the lock screen.
 */
"use strict";

const TITLE = "Orbit";
const BODIES = ["New DM", "New message in a group", "New group invite", "New story", "Incoming call", "Test notification"];
const TAGS = ["tg-dm", "tg-chat", "tg-invite", "tg-story", "tg-call", "tg-test"];
const URLS = ["/#dms", "/#chat", "/#stories"];
const ICON = "/static/icons/icon-192.png";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

async function closeExpired() {
  const now = Date.now();
  const shown = await self.registration.getNotifications();
  for (const n of shown) {
    const exp = n.data && n.data.tailgate ? Number(n.data.expires_at) : NaN;
    if (Number.isFinite(exp) && exp <= now) n.close();
  }
}

self.addEventListener("push", (event) => {
  event.waitUntil((async () => {
    let d = {};
    try { d = event.data ? event.data.json() : {}; } catch (_) { d = {}; }
    const body = BODIES.includes(d.body) ? d.body : "New activity";
    const tag = TAGS.includes(d.tag) ? d.tag : "tg-other";
    const url = URLS.includes(d.url) ? d.url : "/";
    const expires = Number.isFinite(d.expires_at) ? d.expires_at : Date.now() + 3600 * 1000;
    try { await closeExpired(); } catch (_) { /* never skip showing */ }
    await self.registration.showNotification(TITLE, {
      body, tag, icon: ICON, badge: ICON, renotify: true,
      data: { tailgate: true, url, expires_at: expires },
    });
  })());
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const raw = event.notification.data && event.notification.data.url;
  const url = URLS.includes(raw) ? raw : "/";
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const w of wins) {
      if (new URL(w.url).origin !== self.location.origin) continue;
      await w.focus();
      w.postMessage({ type: "tailgate-open", url });   // the app switches tabs
      return;
    }
    await self.clients.openWindow(url);
  })());
});
