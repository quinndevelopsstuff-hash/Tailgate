/* Tailgate chat client. No build step, no frameworks.
 * SECURITY: user-provided text is only ever rendered with textContent. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const els = {
    messages: $("messages"), scroller: $("scroller"), status: $("status"),
    input: $("input"), send: $("send"), composer: $("composer"),
    onlineBtn: $("online-btn"), onlineCount: $("online-count"), onlinePop: $("online-pop"), onlineList: $("online-list"),
    settings: $("settings"), settingsBtn: $("settings-btn"), settingsForm: $("settings-form"),
    settingsCancel: $("settings-cancel"), settingsError: $("settings-error"), nickname: $("nickname"),
    lifetimeLabel: $("lifetime-label"),
  };

  const HOUR = 3600 * 1000, MIN = 60 * 1000;
  const GROUP_GAP = 5 * MIN;

  const state = {
    me: null,
    offset: 0,            // serverNow - clientNow, so fading uses the server's clock
    lifetime: 24 * HOUR,
    maxLength: 2000,
    msgs: new Map(),      // id -> { data, li, bubble, meta, author }
    statusTimer: null,
    blocked: false,
  };

  const now = () => Date.now() + state.offset;

  // ---------- status banner ----------
  function showStatus(text, ms) {
    clearTimeout(state.statusTimer);
    els.status.textContent = text;
    els.status.hidden = false;
    if (ms) state.statusTimer = setTimeout(() => { els.status.hidden = true; }, ms);
  }
  function hideStatus() { clearTimeout(state.statusTimer); els.status.hidden = true; }

  // ---------- rendering ----------
  function nearBottom() {
    const s = els.scroller;
    return s.scrollHeight - s.scrollTop - s.clientHeight < 120;
  }
  function scrollToBottom() { els.scroller.scrollTop = els.scroller.scrollHeight; }

  function buildMessage(m) {
    const li = document.createElement("li");
    li.className = "msg";
    li.dataset.id = String(m.id);
    if (state.me && m.author === state.me.login) li.classList.add("mine");

    const author = document.createElement("div");
    author.className = "author";
    author.textContent = m.name;

    const bubble = document.createElement("div");
    bubble.className = "bubble";
    bubble.textContent = m.body;          // never innerHTML

    const meta = document.createElement("div");
    meta.className = "meta";

    li.append(author, bubble, meta);
    const entry = { data: m, li, bubble, meta, author };
    updateHeat(entry, now());
    return entry;
  }

  function regroup() {
    let prev = null;
    for (const li of els.messages.children) {
      const e = state.msgs.get(Number(li.dataset.id));
      if (!e) continue;
      const start = !prev || prev.data.author !== e.data.author || e.data.created_at - prev.data.created_at > GROUP_GAP;
      li.classList.toggle("group-start", start);
      e.author.hidden = !start;
      prev = e;
    }
  }

  function addMessage(m, opts) {
    if (state.msgs.has(m.id) || m.expires_at <= now()) return;
    const stick = (opts && opts.forceScroll) || nearBottom();
    const entry = buildMessage(m);
    state.msgs.set(m.id, entry);
    els.messages.appendChild(entry.li);   // ids are monotonic; append keeps order
    regroup();
    if (stick) scrollToBottom();
  }

  function removeMessages(ids, animate) {
    for (const id of ids) {
      const e = state.msgs.get(id);
      if (!e) continue;
      state.msgs.delete(id);
      if (animate) {
        e.li.classList.add("leaving");
        setTimeout(() => { e.li.remove(); regroup(); }, 400);
      } else {
        e.li.remove();
      }
    }
    if (!animate) regroup();
  }

  function replaceAll(list) {
    state.msgs.clear();
    els.messages.replaceChildren();
    for (const m of list) {
      if (m.expires_at <= now()) continue;
      const entry = buildMessage(m);
      state.msgs.set(m.id, entry);
      els.messages.appendChild(entry.li);
    }
    regroup();
    scrollToBottom();
  }

  // ---------- cooling embers ----------
  function updateHeat(e, t) {
    const remaining = e.data.expires_at - t;
    const lifetime = Math.max(1, e.data.expires_at - e.data.created_at) || state.lifetime;
    const heat = Math.max(0, Math.min(1, remaining / lifetime));
    // ease so messages stay warm for a while, then cool faster near the end
    const eased = Math.pow(heat, 0.7);
    e.bubble.style.setProperty("--heat", eased.toFixed(3));
    const ember = remaining <= HOUR;
    e.li.classList.toggle("ember", ember);
    e.meta.textContent = ember
      ? "ember, " + Math.max(1, Math.ceil(remaining / MIN)) + "m"
      : Math.floor(remaining / HOUR) + "h left";
  }

  function tick() {
    const t = now();
    const expired = [];
    for (const [id, e] of state.msgs) {
      if (e.data.expires_at <= t) expired.push(id);
      else updateHeat(e, t);
    }
    if (expired.length) removeMessages(expired, true);
  }

  let tickTimer = null;
  function startTicking() {
    clearInterval(tickTimer);
    // every minute normally; faster when testing with a short lifetime
    const every = state.lifetime < 2 * HOUR ? 5000 : 60000;
    tickTimer = setInterval(tick, every);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });

  function lifetimeText(ms) {
    if (ms % HOUR === 0) { const h = ms / HOUR; return h === 1 ? "1 hour" : h + " hours"; }
    const m = Math.round(ms / MIN); return m === 1 ? "1 minute" : m + " minutes";
  }

  // ---------- presence ----------
  function renderPresence(p) {
    els.onlineCount.textContent = String(p.count);
    els.onlineList.replaceChildren(...p.names.map((n) => {
      const li = document.createElement("li");
      li.textContent = n;
      return li;
    }));
  }
  els.onlineBtn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    const open = els.onlinePop.hidden;
    els.onlinePop.hidden = !open;
    els.onlineBtn.setAttribute("aria-expanded", String(open));
  });
  document.addEventListener("click", (ev) => {
    if (!els.onlinePop.hidden && !els.onlinePop.contains(ev.target)) {
      els.onlinePop.hidden = true;
      els.onlineBtn.setAttribute("aria-expanded", "false");
    }
  });

  // ---------- socket ----------
  const socket = io({ reconnectionDelayMax: 10000 });

  socket.on("hello", (h) => {
    state.me = h.me;
    state.offset = h.server_now - Date.now();
    state.lifetime = h.lifetime_ms;
    state.maxLength = h.max_length;
    state.blocked = false;
    els.input.maxLength = h.max_length;
    els.nickname.maxLength = h.max_nickname;
    els.lifetimeLabel.textContent = lifetimeText(h.lifetime_ms);
    replaceAll(h.messages);
    renderPresence(h.presence);
    startTicking();
    hideStatus();
    updateSendState();
  });

  socket.on("message", (m) => addMessage(m, { forceScroll: state.me && m.author === state.me.login }));
  socket.on("messages_removed", (p) => removeMessages(p.ids, true));
  socket.on("presence", renderPresence);
  socket.on("user_updated", (u) => {
    for (const e of state.msgs.values()) {
      if (e.data.author === u.login) { e.data.name = u.name; e.author.textContent = u.name; }
    }
  });
  socket.on("removed", () => {
    state.blocked = true;
    showStatus("You've been removed from Tailgate.");
  });

  socket.on("connect_error", (err) => {
    const reason = err && err.message;
    if (reason === "not_invited" || reason === "no_identity") {
      state.blocked = true;
      socket.disconnect();
      showStatus(reason === "not_invited" ? "You're not on the guest list. Reload for details." : "No Tailscale identity. Reload for details.");
    } else {
      showStatus("Reconnecting…");
    }
    updateSendState();
  });
  socket.on("disconnect", (reason) => {
    if (reason === "io server disconnect") {
      state.blocked = true;
      showStatus("Disconnected by the host. Reload to try again.");
    } else if (reason !== "io client disconnect") {
      showStatus("Reconnecting…");
    }
    updateSendState();
  });

  // ---------- composer ----------
  const coarse = window.matchMedia("(pointer: coarse)").matches;
  let sending = false;

  function autosize() {
    els.input.style.height = "auto";
    els.input.style.height = Math.min(els.input.scrollHeight, 140) + "px";
  }
  function updateSendState() {
    els.send.disabled = sending || state.blocked || !socket.connected || !els.input.value.trim();
  }
  els.input.addEventListener("input", () => { autosize(); updateSendState(); });
  els.input.addEventListener("keydown", (ev) => {
    // Desktop: Enter sends, Shift+Enter newline. Phones: return inserts a newline.
    if (ev.key === "Enter" && !ev.shiftKey && !coarse && !ev.isComposing) {
      ev.preventDefault();
      els.composer.requestSubmit();
    }
  });

  const ERRORS = {
    rate_limited: "Easy there, slow down a sec.",
    too_long: "That's too long for one message.",
    empty: "Nothing to send.",
    not_invited: "You're not on the guest list anymore.",
  };

  els.composer.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const body = els.input.value;
    if (!body.trim() || sending || !socket.connected) return;
    sending = true;
    updateSendState();
    socket.timeout(8000).emit("send", { body }, (err, res) => {
      sending = false;
      if (err) {
        showStatus("Couldn't send. Check your connection.", 3000);
      } else if (!res.ok) {
        showStatus(ERRORS[res.error] || "Couldn't send that.", 3000);
      } else if (els.input.value === body) {
        els.input.value = "";
        autosize();
      }
      updateSendState();
    });
  });

  // ---------- tabs ----------
  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => {
      for (const t of document.querySelectorAll(".tab")) {
        const active = t === tab;
        t.classList.toggle("active", active);
        if (active) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
        $(t.dataset.pane).hidden = !active;
      }
      if (tab.dataset.pane === "pane-chat") scrollToBottom();
    });
  }

  // ---------- settings (nickname) ----------
  els.settingsBtn.addEventListener("click", () => {
    els.nickname.value = state.me ? state.me.nickname : "";
    els.settingsError.hidden = true;
    els.settings.showModal();
  });
  els.settingsCancel.addEventListener("click", () => els.settings.close());
  els.settingsForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    socket.timeout(8000).emit("set_nickname", { nickname: els.nickname.value }, (err, res) => {
      if (err || !res.ok) {
        els.settingsError.textContent = "Couldn't save. Try again.";
        els.settingsError.hidden = false;
        return;
      }
      state.me.nickname = res.nickname;
      state.me.name = res.name;
      els.settings.close();
    });
  });

  // ---------- iPhone keyboard / visual viewport ----------
  const vv = window.visualViewport;
  function fitViewport() {
    if (!vv) return;
    const stick = nearBottom();
    document.documentElement.style.setProperty("--app-h", vv.height + "px");
    document.body.classList.toggle("kb-open", window.innerHeight - vv.height > 120);
    window.scrollTo(0, 0);
    if (stick) scrollToBottom();
  }
  if (vv) {
    vv.addEventListener("resize", fitViewport);
    vv.addEventListener("scroll", fitViewport);
    fitViewport();
  }
})();
