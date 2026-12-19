// Tailgate: web push settings, app badge, notification taps.
// Loaded by gate.js only inside the Home Screen app, after app.js.
//
// iOS rules this file follows:
// - Notification.requestPermission() and pushManager.subscribe() run only
//   inside the "Enable notifications" tap handler, never on page load.
// - The service worker shows every push; who gets pushed is decided on the
//   server. This file just reports whether the app is visible.
(function () {
  "use strict";

  const T = window.Tailgate;
  const socket = T.socket;
  const $ = (id) => document.getElementById(id);

  const standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
  const supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

  // ---------- Home Screen badge: the unread DM count, nothing else ----------
  T.setAppBadge = (n) => {
    try {
      if (n > 0 && navigator.setAppBadge) navigator.setAppBadge(n).catch(() => {});
      else if (navigator.clearAppBadge) navigator.clearAppBadge().catch(() => {});
    } catch (_) { /* unsupported */ }
  };

  // ---------- visibility: the server skips pushes while the app is on screen ----------
  const reportVisibility = () => {
    if (socket.connected) socket.emit("visibility", { visible: document.visibilityState === "visible" });
  };
  socket.on("connect", reportVisibility);
  document.addEventListener("visibilitychange", reportVisibility);
  window.addEventListener("pagehide", () => { if (socket.connected) socket.emit("visibility", { visible: false }); });

  // ---------- notification taps: /#dms, /#chat, /#stories ----------
  const PANES = { "#dms": "pane-dms", "#chat": "pane-chat", "#stories": "pane-stories" };
  function route(hash) {
    const pane = PANES[hash];
    if (pane) T.showPane(pane);
    if (location.hash) history.replaceState(null, "", location.pathname);
  }
  if (location.hash) route(location.hash);
  window.addEventListener("hashchange", () => route(location.hash));

  // ---------- service worker ----------
  let reg = null;
  async function clearNotifications() {
    if (!reg || !reg.getNotifications) return;
    try { for (const n of await reg.getNotifications()) n.close(); } catch (_) { /* ignore */ }
  }
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.addEventListener("message", (e) => {
      if (e.data && e.data.type === "tailgate-open" && typeof e.data.url === "string") {
        route(new URL(e.data.url, location.origin).hash);
      }
    });
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).then((r) => {
      reg = r;
      clearNotifications();   // opening the app clears Tailgate's notifications
      refresh();
    }).catch(() => { /* push just stays unavailable */ });
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) clearNotifications(); });

  // ---------- settings sheet ----------
  const ui = {
    section: $("push-section"), enable: $("push-enable"), on: $("push-on"), msg: $("push-msg"),
    dm: $("push-dm"), chat: $("push-chat"), story: $("push-story"), test: $("push-test"), off: $("push-off"),
  };
  const show = standalone && supported;
  ui.section.hidden = !show;
  if (!show) return;

  let publicKey = null;
  let subscribed = false;

  function say(text) {
    ui.msg.textContent = text || "";
    ui.msg.hidden = !text;
  }

  function render(prefs) {
    if (prefs) { ui.dm.checked = prefs.dm; ui.chat.checked = prefs.chat; ui.story.checked = prefs.story; }
    ui.enable.hidden = subscribed;
    ui.enable.disabled = !publicKey;
    ui.on.hidden = !subscribed;
    if (!subscribed && Notification.permission === "denied") {
      say("Notifications are turned off for Tailgate. Turn them on in the iPhone Settings app, under Notifications, then Tailgate.");
    }
  }

  async function currentSub() {
    try { return reg ? await reg.pushManager.getSubscription() : null; } catch (_) { return null; }
  }

  async function refresh() {
    if (!show || !socket.connected) return;   // browser tab: no push UI (and publicKey below isn't declared)
    const sub = await currentSub();
    socket.timeout(8000).emit("push_state", { endpoint: sub ? sub.endpoint : null }, (err, res) => {
      if (err || !res || !res.ok) return;
      publicKey = res.public_key;
      // A subscription made with another key gets 403 BadJwtToken forever: treat it as off.
      subscribed = !!sub && res.subscribed && Notification.permission === "granted" && sameKey(sub, publicKey);
      render(res.prefs);
    });
  }
  socket.on("connect", refresh);
  document.addEventListener("tailgate:settings", () => { say(""); refresh(); });

  function keyBytes(b64url) {
    const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
    const raw = atob(b64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  function sameKey(sub, b64url) {
    const k = sub && sub.options && sub.options.applicationServerKey;
    if (!k || !b64url) return true;   // can't tell (older Safari): assume it's ours
    const a = new Uint8Array(k), b = keyBytes(b64url);
    return a.length === b.length && a.every((x, i) => x === b[i]);
  }

  // Directly in the tap handler: permission first, then subscribe.
  ui.enable.addEventListener("click", async () => {
    say("");
    let perm;
    try { perm = await Notification.requestPermission(); } catch (_) { perm = Notification.permission; }
    if (perm !== "granted") {
      say(perm === "denied"
        ? "Notifications are turned off for Tailgate. Turn them on in the iPhone Settings app, under Notifications, then Tailgate."
        : "Notifications weren't allowed.");
      return;
    }
    try {
      const r = reg || await navigator.serviceWorker.ready;
      let sub = await r.pushManager.getSubscription();
      if (sub && !sameKey(sub, publicKey)) {
        // made with a different server key: drop it here and on the server, then start fresh
        socket.emit("push_unsubscribe", { endpoint: sub.endpoint });
        try { await sub.unsubscribe(); } catch (_) { /* ignore */ }
        sub = null;
      }
      if (!sub) sub = await r.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(publicKey) });
      socket.timeout(8000).emit("push_subscribe", sub.toJSON(), (err, res) => {
        if (err || !res || !res.ok) { say("Couldn't turn on notifications. Try again."); return; }
        subscribed = res.subscribed;
        render(res.prefs);
        say("Notifications are on.");
      });
    } catch (_) {
      say("Couldn't turn on notifications on this device.");
    }
  });

  for (const key of ["dm", "chat", "story"]) {
    ui[key].addEventListener("change", () => {
      socket.timeout(8000).emit("push_prefs", { [key]: ui[key].checked }, (err, res) => {
        if (err || !res || !res.ok) { ui[key].checked = !ui[key].checked; say("Couldn't save. Try again."); return; }
        render(res.prefs);
      });
    });
  }

  ui.test.addEventListener("click", () => {
    socket.timeout(8000).emit("push_test", (err, res) => {
      if (err || !res) { say("Couldn't send. Check your connection."); return; }
      if (!res.ok) { say(res.error === "rate_limited" ? "Wait a few seconds and try again." : "Turn on notifications first."); return; }
      say("Sent. Close Tailgate now; it arrives in about " + res.delay + " seconds.");
    });
  });

  ui.off.addEventListener("click", async () => {
    const sub = await currentSub();
    socket.timeout(8000).emit("push_unsubscribe", { endpoint: sub ? sub.endpoint : null }, async () => {
      try { if (sub) await sub.unsubscribe(); } catch (_) { /* ignore */ }
      subscribed = false;
      render();
      say("Notifications are off on this device.");
    });
  });
})();
