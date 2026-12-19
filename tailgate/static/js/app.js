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
    seenRow: $("seen-row"), typing: $("typing"),
    replyBar: $("reply-bar"), replyName: $("reply-name"), replySnippet: $("reply-snippet"), replyCancel: $("reply-cancel"),
    menu: $("msg-menu"), menuBackdrop: $("menu-backdrop"), menuEmojis: $("menu-emojis"),
    menuReply: $("menu-reply"), menuCopy: $("menu-copy"),
    welcome: $("welcome"), rulesAgree: $("rules-agree"), rulesClose: $("rules-close"), rulesError: $("rules-error"),
    rulesBtn: $("rules-btn"),
  };

  const HOUR = 3600 * 1000, MIN = 60 * 1000;
  const GROUP_GAP = 5 * MIN;
  const LONG_PRESS_MS = 450;
  const SWIPE_TRIGGER = 60;
  const TYPING_SEND_EVERY = 2000;   // client sends at most one typing ping per 2s
  const TYPING_CLEAR_AFTER = 3000;  // and hides someone ~3s after their last ping
  const AVATAR_COLORS = ["#FFD27A", "#E8B4A0", "#9FC7B8", "#B8A9D9", "#D9C3A0", "#A8C5E8", "#E6A6B8", "#C9D99F"];

  const state = {
    me: null,
    offset: 0,            // serverNow - clientNow, so fading uses the server's clock
    lifetime: 24 * HOUR,
    maxLength: 2000,
    reactionSet: [],
    msgs: new Map(),      // id -> entry
    users: new Map(),     // login -> display name
    seen: new Map(),      // login -> last seen message id
    typers: new Map(),    // login -> { name, timer }
    replyTo: null,        // message id being replied to
    menuFor: null,        // entry the action menu is open for
    rulesOk: true,
    rulesVersion: 0,
    lastSeenSent: 0,
    lastTypingSent: 0,
    statusTimer: null,
    blocked: false,
  };

  const now = () => Date.now() + state.offset;
  const nameOf = (login) => state.users.get(login) || login.split("@")[0];

  // ---------- status banner ----------
  function showStatus(text, ms) {
    clearTimeout(state.statusTimer);
    els.status.textContent = text;
    els.status.hidden = false;
    if (ms) state.statusTimer = setTimeout(() => { els.status.hidden = true; }, ms);
  }
  function hideStatus() { clearTimeout(state.statusTimer); els.status.hidden = true; }

  // ---------- small DOM helpers ----------
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function svgIcon(kind) {
    // static markup only; never user text
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("width", "16"); svg.setAttribute("height", "16");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(ns, "path");
    path.setAttribute("fill", "none"); path.setAttribute("stroke", "currentColor"); path.setAttribute("stroke-width", "2");
    path.setAttribute("stroke-linecap", "round"); path.setAttribute("stroke-linejoin", "round");
    path.setAttribute("d", kind === "reply"
      ? "M10 7L5 12l5 5M5 12h9a5 5 0 015 5v1"
      : "M12 21a9 9 0 100-18 9 9 0 000 18zM8.5 14.5s1.3 1.8 3.5 1.8 3.5-1.8 3.5-1.8M9 9.5h.01M15 9.5h.01");
    svg.appendChild(path);
    return svg;
  }

  // ---------- scrolling ----------
  function nearBottom() {
    const s = els.scroller;
    return s.scrollHeight - s.scrollTop - s.clientHeight < 120;
  }
  function scrollToBottom() { els.scroller.scrollTop = els.scroller.scrollHeight; }
  function keepBottom(fn) {
    const stick = nearBottom();
    fn();
    if (stick) scrollToBottom();
  }

  // ---------- message rendering ----------
  function buildMessage(m) {
    const li = el("li", "msg");
    li.dataset.id = String(m.id);
    if (state.me && m.author === state.me.login) li.classList.add("mine");

    const author = el("div", "author", m.name);

    const quote = el("button", "quote");
    quote.type = "button";

    const row = el("div", "row");
    const bubble = el("div", "bubble", m.body);   // never innerHTML
    const tools = el("div", "tools");
    const reactBtn = el("button", "tool");
    reactBtn.type = "button"; reactBtn.title = "React"; reactBtn.setAttribute("aria-label", "React");
    reactBtn.appendChild(svgIcon("react"));
    const replyBtn = el("button", "tool");
    replyBtn.type = "button"; replyBtn.title = "Reply"; replyBtn.setAttribute("aria-label", "Reply");
    replyBtn.appendChild(svgIcon("reply"));
    tools.append(reactBtn, replyBtn);
    row.append(bubble, tools);

    const reactions = el("div", "reactions");
    const meta = el("div", "meta");

    li.append(author, quote, row, reactions, meta);
    const entry = { data: m, li, author, quote, row, bubble, reactions, meta };

    reactBtn.addEventListener("click", (ev) => { ev.stopPropagation(); openMenu(entry); });
    replyBtn.addEventListener("click", () => startReply(entry));
    quote.addEventListener("click", () => { if (m.reply && !m.reply.expired) jumpTo(m.reply.id); });
    bubble.addEventListener("contextmenu", (ev) => { ev.preventDefault(); openMenu(entry); });
    attachTouch(entry);

    renderQuote(entry);
    renderReactions(entry);
    updateHeat(entry, now());
    return entry;
  }

  function renderQuote(e) {
    const m = e.data;
    if (m.reply_to == null) { e.quote.hidden = true; return; }
    e.quote.hidden = false;
    e.quote.replaceChildren();
    if (m.reply && !m.reply.expired) {
      e.quote.classList.remove("expired");
      e.quote.append(el("span", "quote-name", m.reply.name), el("span", "quote-body", m.reply.body));
      e.quote.setAttribute("aria-label", "Reply to " + m.reply.name + ". Show original.");
    } else {
      e.quote.classList.add("expired");
      e.quote.append(el("span", "quote-body", "original message expired"));
      e.quote.removeAttribute("aria-label");
    }
  }

  function renderReactions(e) {
    const rx = e.data.reactions || {};
    const order = state.reactionSet.concat(Object.keys(rx).filter((k) => !state.reactionSet.includes(k)));
    const chips = [];
    for (const emoji of order) {
      const logins = rx[emoji];
      if (!logins || !logins.length) continue;
      const chip = el("button", "chip");
      chip.type = "button";
      if (state.me && logins.includes(state.me.login)) chip.classList.add("mine");
      chip.append(el("span", "", emoji), el("span", "n", String(logins.length)));
      const who = logins.map(nameOf).join(", ");
      chip.title = who;
      chip.setAttribute("aria-label", emoji + " from " + who);
      chip.addEventListener("click", () => react(e.data.id, emoji));
      chips.push(chip);
    }
    e.reactions.replaceChildren(...chips);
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

  function lastEntry() {
    const li = els.messages.lastElementChild;
    return li ? state.msgs.get(Number(li.dataset.id)) : null;
  }

  function addMessage(m, opts) {
    if (state.msgs.has(m.id) || m.expires_at <= now()) return;
    state.users.set(m.author, m.name);
    const stick = (opts && opts.forceScroll) || nearBottom();
    const entry = buildMessage(m);
    state.msgs.set(m.id, entry);
    els.messages.appendChild(entry.li);   // ids are monotonic; append keeps order
    regroup();
    renderSeen();
    if (stick) scrollToBottom();
    maybeMarkSeen();
    requestAnimationFrame(maybeMarkSeen);  // again after layout settles
  }

  function removeMessages(ids, animate) {
    const gone = new Set(ids);
    for (const id of ids) {
      const e = state.msgs.get(id);
      if (!e) continue;
      state.msgs.delete(id);
      if (state.menuFor === e) closeMenu();
      if (animate) {
        e.li.classList.add("leaving");
        setTimeout(() => { e.li.remove(); regroup(); renderSeen(); }, 400);
      } else {
        e.li.remove();
      }
    }
    // replies pointing at a removed message now show "original message expired"
    for (const e of state.msgs.values()) {
      if (e.data.reply_to != null && gone.has(e.data.reply_to) && !(e.data.reply && e.data.reply.expired)) {
        e.data.reply = { id: e.data.reply_to, expired: true };
        renderQuote(e);
      }
    }
    if (state.replyTo != null && gone.has(state.replyTo)) {
      cancelReply();
      showStatus("The message you were replying to just burned out.", 3000);
    }
    if (!animate) { regroup(); renderSeen(); }
  }

  function replaceAll(list) {
    closeMenu();
    state.msgs.clear();
    els.messages.replaceChildren();
    for (const m of list) {
      if (m.expires_at <= now()) continue;
      const entry = buildMessage(m);
      state.msgs.set(m.id, entry);
      els.messages.appendChild(entry.li);
    }
    if (state.replyTo != null && !state.msgs.has(state.replyTo)) cancelReply();
    regroup();
    renderSeen();
    scrollToBottom();
  }

  function jumpTo(id) {
    const e = state.msgs.get(id);
    if (!e) return;
    e.li.scrollIntoView({ block: "center", behavior: "smooth" });
    e.li.classList.remove("flash");
    void e.li.offsetWidth;  // restart the animation
    e.li.classList.add("flash");
    setTimeout(() => e.li.classList.remove("flash"), 1300);
  }

  // ---------- cooling embers ----------
  // Shared by chat, files and stories: how "hot" something is and its label.
  function emberOf(created, expires, t) {
    const remaining = expires - t;
    const lifetime = Math.max(1, expires - created) || state.lifetime;
    const heat = Math.max(0, Math.min(1, remaining / lifetime));
    const ember = remaining <= HOUR;
    return {
      heat: Math.pow(heat, 0.7),   // stay warm for a while, then cool faster near the end
      ember,
      label: ember ? "ember, " + Math.max(1, Math.ceil(remaining / MIN)) + "m"
                   : Math.min(23, Math.floor(remaining / HOUR)) + "h left",
      expired: remaining <= 0,
    };
  }
  function applyEmber(node, labelNode, created, expires, t) {
    const e = emberOf(created, expires, t);
    node.style.setProperty("--heat", e.heat.toFixed(3));
    node.classList.toggle("ember", e.ember);
    labelNode.textContent = e.label;
    return e;
  }
  function updateHeat(e, t) {
    applyEmber(e.li, e.meta, e.data.created_at, e.data.expires_at, t);
  }

  function tick() {
    const t = now();
    document.dispatchEvent(new CustomEvent("tailgate:tick", { detail: { now: t } }));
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

  function lifetimeText(ms) {
    if (ms % HOUR === 0) { const h = ms / HOUR; return h === 1 ? "1 hour" : h + " hours"; }
    const m = Math.round(ms / MIN); return m === 1 ? "1 minute" : m + " minutes";
  }

  // ---------- reactions ----------
  function react(id, emoji) {
    if (!state.rulesOk) return showRules(true);
    socket.timeout(6000).emit("react", { id, emoji }, (err, res) => {
      if (err) showStatus("Couldn't react. Check your connection.", 3000);
      else if (!res.ok) showStatus(ERRORS[res.error] || "Couldn't react to that.", 3000);
    });
  }

  function buildEmojiMenu() {
    els.menuEmojis.replaceChildren(...state.reactionSet.map((emoji) => {
      const b = el("button", "", emoji);
      b.type = "button";
      b.dataset.emoji = emoji;
      b.setAttribute("role", "menuitem");
      b.setAttribute("aria-label", "React " + emoji);
      b.addEventListener("click", () => {
        const e = state.menuFor;
        closeMenu();
        if (e) react(e.data.id, emoji);
      });
      return b;
    }));
  }

  // ---------- action menu (long-press / hover) ----------
  function openMenu(entry) {
    if (state.menuFor) closeMenu();
    state.menuFor = entry;
    const mine = (entry.data.reactions || {});
    for (const b of els.menuEmojis.children) {
      const logins = mine[b.dataset.emoji] || [];
      b.classList.toggle("active", !!state.me && logins.includes(state.me.login));
    }
    entry.li.classList.add("focused");
    els.messages.classList.add("has-focus");
    els.menuBackdrop.hidden = false;
    els.menu.hidden = false;
    const r = entry.bubble.getBoundingClientRect();
    const mw = els.menu.offsetWidth, mh = els.menu.offsetHeight;
    const vw = window.innerWidth, vh = (window.visualViewport ? window.visualViewport.height : window.innerHeight);
    let top = r.top - mh - 8;
    if (top < 70) top = r.bottom + 8;
    if (top + mh > vh - 10) top = Math.max(10, vh - mh - 10);
    let left = entry.li.classList.contains("mine") ? r.right - mw : r.left;
    left = Math.max(8, Math.min(left, vw - mw - 8));
    els.menu.style.top = top + "px";
    els.menu.style.left = left + "px";
    const first = els.menuEmojis.firstElementChild;
    if (first && !coarse) first.focus({ preventScroll: true });
  }
  function closeMenu() {
    if (!state.menuFor) return;
    state.menuFor.li.classList.remove("focused");
    els.messages.classList.remove("has-focus");
    state.menuFor = null;
    els.menu.hidden = true;
    els.menuBackdrop.hidden = true;
  }
  els.menuBackdrop.addEventListener("click", closeMenu);
  els.menuReply.addEventListener("click", () => { const e = state.menuFor; closeMenu(); if (e) startReply(e); });
  els.menuCopy.addEventListener("click", () => {
    const e = state.menuFor; closeMenu();
    if (!e) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(e.data.body).then(() => showStatus("Copied", 1200), () => showStatus("Couldn't copy.", 2000));
    }
  });
  els.scroller.addEventListener("scroll", () => { if (state.menuFor) closeMenu(); }, { passive: true });

  // ---------- no page text selection outside text fields (iOS long-press) ----------
  const asEl = (t) => (t && t.nodeType === 3 ? t.parentElement : t);  // text nodes -> element
  const isField = (t) => { t = asEl(t); return !!(t && t.closest && t.closest("input, textarea, [contenteditable]")); };
  document.addEventListener("selectstart", (ev) => {
    const t = asEl(ev.target);
    if (!isField(t) && !(t && t.closest && t.closest(".sheet, .welcome"))) ev.preventDefault();
  });
  els.messages.addEventListener("contextmenu", (ev) => {
    if (!isField(ev.target)) ev.preventDefault();  // no system menu over messages
  });

  // ---------- touch: long-press for menu, swipe right to reply ----------
  function attachTouch(entry) {
    let x0 = 0, y0 = 0, dx = 0, mode = null, timer = null;
    const reset = () => {
      clearTimeout(timer);
      entry.li.classList.remove("swiping");
      entry.row.style.transform = "";
      mode = null; dx = 0;
    };
    entry.li.addEventListener("touchstart", (ev) => {
      if (ev.touches.length !== 1 || !ev.target.closest(".row, .quote") || ev.target.closest(".tools")) return;
      const t = ev.touches[0];
      x0 = t.clientX; y0 = t.clientY; dx = 0; mode = "pending";
      timer = setTimeout(() => {
        if (mode !== "pending") return;
        mode = "menu";
        const sel = window.getSelection && window.getSelection();
        if (sel && !isField(document.activeElement)) sel.removeAllRanges();
        if (navigator.vibrate) navigator.vibrate(10);
        openMenu(entry);
      }, LONG_PRESS_MS);
    }, { passive: true });

    entry.li.addEventListener("touchmove", (ev) => {
      if (!mode || mode === "scroll" || mode === "menu") return;
      const t = ev.touches[0];
      dx = t.clientX - x0;
      const dy = t.clientY - y0;
      if (mode === "pending") {
        if (Math.hypot(dx, dy) < 10) return;
        clearTimeout(timer);
        if (dx > 0 && dx > Math.abs(dy) * 1.5) { mode = "swipe"; entry.li.classList.add("swiping"); }
        else { mode = "scroll"; return; }
      }
      if (mode === "swipe") {
        ev.preventDefault();
        const shift = Math.max(0, Math.min(dx, 90));
        entry.row.style.transform = "translateX(" + shift + "px)";
        if (shift >= SWIPE_TRIGGER && !entry._buzzed) { entry._buzzed = true; if (navigator.vibrate) navigator.vibrate(8); }
      }
    }, { passive: false });

    const end = (ev) => {
      if (mode === "swipe" && dx >= SWIPE_TRIGGER) startReply(entry);
      if (mode === "menu" && ev.cancelable) ev.preventDefault();  // don't let the lift "click" the backdrop
      entry._buzzed = false;
      reset();
    };
    entry.li.addEventListener("touchend", end, { passive: false });
    entry.li.addEventListener("touchcancel", reset, { passive: true });
  }

  // ---------- replies ----------
  function startReply(entry) {
    state.replyTo = entry.data.id;
    els.replyName.textContent = entry.data.name;
    els.replySnippet.textContent = entry.data.body.replace(/\s+/g, " ").slice(0, 120);
    keepBottom(() => { els.replyBar.hidden = false; });
    els.input.focus();
  }
  function cancelReply() {
    state.replyTo = null;
    keepBottom(() => { els.replyBar.hidden = true; });
  }
  els.replyCancel.addEventListener("click", cancelReply);

  // ---------- typing indicator ----------
  function renderTyping() {
    const names = [...state.typers.values()].map((t) => t.name);
    let text = "";
    if (names.length === 1) text = names[0] + " is typing…";
    else if (names.length === 2) text = names[0] + " and " + names[1] + " are typing…";
    else if (names.length > 2) text = "Several people are typing…";
    keepBottom(() => {
      els.typing.textContent = text;
      els.typing.classList.toggle("on", names.length > 0);
    });
    setTimeout(() => { if (nearBottom()) scrollToBottom(); }, 200);  // after the height transition
  }
  function clearTyper(login) {
    const t = state.typers.get(login);
    if (!t) return;
    clearTimeout(t.timer);
    state.typers.delete(login);
    renderTyping();
  }

  // ---------- seen receipts ----------
  function initials(name) {
    const words = name.trim().split(/\s+/).filter(Boolean);
    const chars = words.length > 1 ? [Array.from(words[0])[0], Array.from(words[1])[0]] : Array.from(words[0] || "?").slice(0, 2);
    return chars.join("").toUpperCase();
  }
  function colorFor(login) {
    let h = 0;
    for (let i = 0; i < login.length; i++) h = (h * 31 + login.charCodeAt(i)) | 0;
    return AVATAR_COLORS[Math.abs(h) % AVATAR_COLORS.length];
  }
  function renderSeen() {
    const last = lastEntry();
    if (!last || !state.me) { els.seenRow.hidden = true; return; }
    const viewers = [];
    for (const [login, id] of state.seen) {
      if (id >= last.data.id && login !== state.me.login && login !== last.data.author) viewers.push(login);
    }
    if (!viewers.length) { els.seenRow.hidden = true; return; }
    viewers.sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
    const MAX = 6;
    const nodes = viewers.slice(0, MAX).map((login) => {
      const a = el("span", "avatar", initials(nameOf(login)));
      a.style.backgroundColor = colorFor(login);
      a.title = nameOf(login);
      return a;
    });
    if (viewers.length > MAX) nodes.push(el("span", "avatar more", "+" + (viewers.length - MAX)));
    els.seenRow.replaceChildren(...nodes);
    els.seenRow.classList.toggle("mine-side", last.li.classList.contains("mine"));
    els.seenRow.setAttribute("aria-label", "Seen by " + viewers.map(nameOf).join(", "));
    els.seenRow.hidden = false;
  }
  function chatVisible() { return !$("pane-chat").hidden && els.welcome.hidden; }
  function onScreen(e) {
    const r = e.li.getBoundingClientRect(), s = els.scroller.getBoundingClientRect();
    return r.top < s.bottom - 8 && r.bottom > s.top;
  }
  function maybeMarkSeen() {
    if (!socket.connected || document.hidden || !state.rulesOk || !chatVisible()) return;
    const last = lastEntry();
    if (!last || last.data.id <= state.lastSeenSent || !onScreen(last)) return;
    state.lastSeenSent = last.data.id;
    socket.emit("seen", { id: last.data.id });
  }
  let seenScrollQueued = false;
  els.scroller.addEventListener("scroll", () => {
    if (seenScrollQueued) return;
    seenScrollQueued = true;
    requestAnimationFrame(() => { seenScrollQueued = false; maybeMarkSeen(); });
  }, { passive: true });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) { tick(); maybeMarkSeen(); } });
  window.addEventListener("focus", maybeMarkSeen);

  // ---------- presence ----------
  function renderPresence(p) {
    els.onlineCount.textContent = String(p.count);
    els.onlineList.replaceChildren(...p.names.map((n) => el("li", "", n)));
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

  // ---------- house rules ----------
  function showRules(agreeMode) {
    els.rulesAgree.hidden = !agreeMode;
    els.rulesClose.hidden = agreeMode;
    els.rulesError.hidden = true;
    els.welcome.hidden = false;
    els.welcome.scrollTop = 0;
    closeMenu();
  }
  function hideRules() {
    els.welcome.hidden = true;
    maybeMarkSeen();
  }
  els.rulesAgree.addEventListener("click", () => {
    els.rulesAgree.disabled = true;
    socket.timeout(8000).emit("agree_rules", { version: state.rulesVersion }, (err, res) => {
      els.rulesAgree.disabled = false;
      if (!err && res.ok) {
        state.rulesOk = true;
        hideRules();
        updateSendState();
      } else if (!err && res.error === "stale") {
        location.reload();  // the rules changed since this page loaded
      } else {
        els.rulesError.textContent = "Couldn't save that. Check your connection and try again.";
        els.rulesError.hidden = false;
      }
    });
  });
  els.rulesClose.addEventListener("click", hideRules);
  els.rulesBtn.addEventListener("click", () => { els.settings.close(); showRules(false); });

  // ---------- socket ----------
  const socket = io({ reconnectionDelayMax: 10000 });

  // Small shared surface for files.js / stories.js (loaded after this file).
  window.Tailgate = {
    socket, state, el, now, nameOf, showStatus, emberOf, applyEmber, initials, colorFor,
    rulesOk: () => state.rulesOk, showRules: () => showRules(true),
  };

  socket.on("hello", (h) => {
    state.me = h.me;
    state.offset = h.server_now - Date.now();
    state.lifetime = h.lifetime_ms;
    state.maxLength = h.max_length;
    state.reactionSet = h.reactions;
    state.rulesOk = h.me.rules_ok;
    state.rulesVersion = h.rules_version;
    state.blocked = false;
    state.users = new Map(Object.entries(h.users));
    state.seen = new Map(Object.entries(h.seen));
    state.lastSeenSent = h.seen[h.me.login] || 0;
    els.input.maxLength = h.max_length;
    els.nickname.maxLength = h.max_nickname;
    els.lifetimeLabel.textContent = lifetimeText(h.lifetime_ms);
    buildEmojiMenu();
    replaceAll(h.messages);
    renderPresence(h.presence);
    startTicking();
    hideStatus();
    if (!state.rulesOk) showRules(true);
    else if (!els.rulesAgree.hidden && !els.welcome.hidden) hideRules();
    updateSendState();
    maybeMarkSeen();
  });

  socket.on("message", (m) => {
    clearTyper(m.author);
    addMessage(m, { forceScroll: state.me && m.author === state.me.login });
  });
  socket.on("messages_removed", (p) => removeMessages(p.ids, true));
  socket.on("reactions", (p) => {
    const e = state.msgs.get(p.id);
    if (!e) return;
    e.data.reactions = p.reactions;
    keepBottom(() => renderReactions(e));
  });
  socket.on("typing", (t) => {
    if (state.me && t.login === state.me.login) return;
    const prev = state.typers.get(t.login);
    if (prev) clearTimeout(prev.timer);
    state.typers.set(t.login, { name: t.name, timer: setTimeout(() => clearTyper(t.login), TYPING_CLEAR_AFTER) });
    renderTyping();
  });
  socket.on("seen", (s) => {
    if ((state.seen.get(s.login) || 0) >= s.message_id) return;
    state.seen.set(s.login, s.message_id);
    renderSeen();
  });
  socket.on("presence", renderPresence);
  socket.on("user_updated", (u) => {
    state.users.set(u.login, u.name);
    for (const e of state.msgs.values()) {
      if (e.data.author === u.login) { e.data.name = u.name; e.author.textContent = u.name; }
      if (e.data.reply && !e.data.reply.expired && e.data.reply.author === u.login) { e.data.reply.name = u.name; renderQuote(e); }
    }
    renderSeen();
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
    for (const login of [...state.typers.keys()]) clearTyper(login);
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
    els.send.disabled = sending || state.blocked || !state.rulesOk || !socket.connected || !els.input.value.trim();
  }
  els.input.addEventListener("input", () => {
    autosize();
    updateSendState();
    const t = Date.now();
    if (els.input.value.trim() && socket.connected && state.rulesOk && t - state.lastTypingSent > TYPING_SEND_EVERY) {
      state.lastTypingSent = t;
      socket.emit("typing");
    }
  });
  els.input.addEventListener("keydown", (ev) => {
    // Desktop: Enter sends, Shift+Enter newline. Phones: return inserts a newline.
    if (ev.key === "Enter" && !ev.shiftKey && !coarse && !ev.isComposing) {
      ev.preventDefault();
      els.composer.requestSubmit();
    }
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    if (state.menuFor) closeMenu();
    else if (!els.welcome.hidden && els.rulesAgree.hidden) hideRules();
    else if (state.replyTo != null) cancelReply();
  });

  const ERRORS = {
    rate_limited: "Easy there, slow down a sec.",
    too_long: "That's too long for one message.",
    empty: "Nothing to send.",
    not_invited: "You're not on the guest list anymore.",
    reply_gone: "The message you replied to has burned out.",
    not_found: "That message is gone.",
    rules: "Please agree to the house rules first.",
  };

  els.composer.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const body = els.input.value;
    if (!body.trim() || sending || !socket.connected) return;
    if (!state.rulesOk) return showRules(true);
    sending = true;
    updateSendState();
    const payload = { body };
    if (state.replyTo != null) payload.reply_to = state.replyTo;
    socket.timeout(8000).emit("send", payload, (err, res) => {
      sending = false;
      if (err) {
        showStatus("Couldn't send. Check your connection.", 3000);
      } else if (!res.ok) {
        showStatus(ERRORS[res.error] || "Couldn't send that.", 3000);
        if (res.error === "reply_gone") cancelReply();
        if (res.error === "rules") { state.rulesOk = false; showRules(true); }
      } else {
        if (els.input.value === body) { els.input.value = ""; autosize(); }
        cancelReply();
        state.lastTypingSent = 0;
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
      closeMenu();
      if (tab.dataset.pane === "pane-chat") { scrollToBottom(); maybeMarkSeen(); }
      document.dispatchEvent(new CustomEvent("tailgate:tab", { detail: { pane: tab.dataset.pane } }));
    });
  }

  // ---------- menu sheet (nickname, rules) ----------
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
