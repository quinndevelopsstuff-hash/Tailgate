/* Tailgate chat client. No build step, no frameworks.
 * SECURITY: user-provided text is only ever rendered with textContent. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const els = {
    status: $("status"),
    onlineBtn: $("online-btn"), onlineCount: $("online-count"), onlinePop: $("online-pop"), onlineList: $("online-list"),
    settings: $("settings"), settingsBtn: $("settings-btn"), settingsForm: $("settings-form"),
    settingsCancel: $("settings-cancel"), settingsError: $("settings-error"), nickname: $("nickname"),
    lifetimeLabel: $("lifetime-label"),
    menu: $("msg-menu"), menuBackdrop: $("menu-backdrop"), menuEmojis: $("menu-emojis"),
    menuReply: $("menu-reply"), menuCopy: $("menu-copy"), menuReport: $("menu-report"),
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
    users: new Map(),     // login -> display name
    seen: new Map(),      // group chat: login -> last seen message id
    menuFor: null,        // entry the action menu is open for (entry.view is its chat view)
    rulesOk: true,
    rulesVersion: 0,
    statusTimer: null,
    blocked: false,
  };

  const now = () => Date.now() + state.offset;
  const nameOf = (login) => state.users.get(login) || login.split("@")[0];
  const coarse = window.matchMedia("(pointer: coarse)").matches;

  const ERRORS = {
    rate_limited: "Easy there, slow down a sec.",
    too_long: "That's too long for one message.",
    empty: "Nothing to send.",
    not_invited: "You're not on the guest list anymore.",
    reply_gone: "The message you replied to has burned out.",
    not_found: "That message is gone.",
    rules: "Please agree to the house rules first.",
    user_removed: "This person isn't on Tailgate anymore.",
    cant_message: "You can't message this person.",
    blocked: "You've blocked this person. Unblock them in the menu.",
  };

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

  // ---------- cooling embers ----------
  // Shared by chat, DMs, files and stories: how "hot" something is and its label.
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
  function lifetimeText(ms) {
    if (ms % HOUR === 0) { const h = ms / HOUR; return h === 1 ? "1 hour" : h + " hours"; }
    const m = Math.round(ms / MIN); return m === 1 ? "1 minute" : m + " minutes";
  }

  // ---------- no page text selection outside text fields (iOS long-press) ----------
  const asEl = (t) => (t && t.nodeType === 3 ? t.parentElement : t);  // text nodes -> element
  const isField = (t) => { t = asEl(t); return !!(t && t.closest && t.closest("input, textarea, [contenteditable]")); };
  document.addEventListener("selectstart", (ev) => {
    const t = asEl(ev.target);
    if (!isField(t) && !(t && t.closest && t.closest(".sheet, .welcome"))) ev.preventDefault();
  });

  // =====================================================================
  // A chat view: message list + composer + replies + typing + seen.
  // The group chat and the open DM conversation are two instances. Each
  // has its own DOM and state; how messages are sent and receipts shown
  // is passed in, so the same bubbles and menus serve both.
  //   o.backend: { send(payload, cb), react(id, emoji, cb), seen(id), typing(), report(entry) }
  //   o.seenMode: "group" (avatars) or "dm" (just "Seen")
  // =====================================================================
  const views = [];

  function createChatView(o) {
    const v = {
      o, msgs: new Map(),   // String(id) -> entry
      typers: new Map(), replyTo: null, lastSeenSent: null, lastTypingSent: 0,
      sending: false, seenUpto: null, canSend: true,
    };
    views.push(v);
    const key = (id) => String(id);

    // scrolling
    v.nearBottom = () => { const s = o.scroller; return s.scrollHeight - s.scrollTop - s.clientHeight < 120; };
    v.scrollToBottom = () => { o.scroller.scrollTop = o.scroller.scrollHeight; };
    v.keepBottom = (fn) => { const stick = v.nearBottom(); fn(); if (stick) v.scrollToBottom(); };

    function buildMessage(m) {
      const li = el("li", "msg");
      li.dataset.id = key(m.id);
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
      const entry = { view: v, data: m, li, author, quote, row, bubble, reactions, meta };

      reactBtn.addEventListener("click", (ev) => { ev.stopPropagation(); openMenu(entry); });
      replyBtn.addEventListener("click", () => v.startReply(entry));
      quote.addEventListener("click", () => { if (m.reply && !m.reply.expired) v.jumpTo(m.reply.id); });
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
        chip.addEventListener("click", () => v.react(e.data.id, emoji));
        chips.push(chip);
      }
      e.reactions.replaceChildren(...chips);
    }

    function regroup() {
      let prev = null;
      for (const li of o.messages.children) {
        const e = v.msgs.get(li.dataset.id);
        if (!e) continue;
        const start = !prev || prev.data.author !== e.data.author || e.data.created_at - prev.data.created_at > GROUP_GAP;
        li.classList.toggle("group-start", start);
        e.author.hidden = !start || o.hideAuthors === true;
        prev = e;
      }
    }

    v.lastEntry = () => {
      const li = o.messages.lastElementChild;
      return li ? v.msgs.get(li.dataset.id) : null;
    };

    function updateHeat(e, t) { applyEmber(e.li, e.meta, e.data.created_at, e.data.expires_at, t); }

    v.add = (m, opts) => {
      if (v.msgs.has(key(m.id)) || m.expires_at <= now()) return;
      state.users.set(m.author, m.name);
      const stick = (opts && opts.forceScroll) || v.nearBottom();
      const entry = buildMessage(m);
      v.msgs.set(key(m.id), entry);
      o.messages.appendChild(entry.li);   // server order; append keeps it
      regroup();
      v.renderSeen();
      if (stick) v.scrollToBottom();
      v.maybeMarkSeen();
      requestAnimationFrame(v.maybeMarkSeen);  // again after layout settles
    };

    v.remove = (ids, animate) => {
      const gone = new Set(ids.map(key));
      for (const id of gone) {
        const e = v.msgs.get(id);
        if (!e) continue;
        v.msgs.delete(id);
        if (state.menuFor === e) closeMenu();
        if (animate) {
          e.li.classList.add("leaving");
          setTimeout(() => { e.li.remove(); regroup(); v.renderSeen(); }, 400);
        } else {
          e.li.remove();
        }
      }
      // replies pointing at a removed message now show "original message expired"
      for (const e of v.msgs.values()) {
        if (e.data.reply_to != null && gone.has(key(e.data.reply_to)) && !(e.data.reply && e.data.reply.expired)) {
          e.data.reply = { id: e.data.reply_to, expired: true };
          renderQuote(e);
        }
      }
      if (v.replyTo != null && gone.has(key(v.replyTo))) {
        v.cancelReply();
        showStatus("The message you were replying to just burned out.", 3000);
      }
      if (!animate) { regroup(); v.renderSeen(); }
    };

    v.replaceAll = (list) => {
      if (state.menuFor && state.menuFor.view === v) closeMenu();
      v.msgs.clear();
      o.messages.replaceChildren();
      for (const m of list) {
        if (m.expires_at <= now()) continue;
        const entry = buildMessage(m);
        v.msgs.set(key(m.id), entry);
        o.messages.appendChild(entry.li);
      }
      if (v.replyTo != null && !v.msgs.has(key(v.replyTo))) v.cancelReply();
      regroup();
      v.renderSeen();
      v.scrollToBottom();
    };

    v.setReactions = (id, reactions) => {
      const e = v.msgs.get(key(id));
      if (!e) return;
      e.data.reactions = reactions;
      v.keepBottom(() => renderReactions(e));
    };

    v.renameUser = (login, name) => {
      for (const e of v.msgs.values()) {
        if (e.data.author === login) { e.data.name = name; e.author.textContent = name; }
        if (e.data.reply && !e.data.reply.expired && e.data.reply.author === login) { e.data.reply.name = name; renderQuote(e); }
      }
      v.renderSeen();
    };

    v.jumpTo = (id) => {
      const e = v.msgs.get(key(id));
      if (!e) return;
      e.li.scrollIntoView({ block: "center", behavior: "smooth" });
      e.li.classList.remove("flash");
      void e.li.offsetWidth;  // restart the animation
      e.li.classList.add("flash");
      setTimeout(() => e.li.classList.remove("flash"), 1300);
    };

    v.tick = (t) => {
      const expired = [];
      for (const [id, e] of v.msgs) {
        if (e.data.expires_at <= t) expired.push(id);
        else updateHeat(e, t);
      }
      if (expired.length) v.remove(expired, true);
    };

    v.react = (id, emoji) => {
      if (!state.rulesOk) return showRules(true);
      o.backend.react(id, emoji, (err, res) => {
        if (err) showStatus("Couldn't react. Check your connection.", 3000);
        else if (!res.ok) showStatus(ERRORS[res.error] || "Couldn't react to that.", 3000);
      });
    };

    // replies
    v.startReply = (entry) => {
      v.replyTo = entry.data.id;
      o.replyName.textContent = entry.data.name;
      o.replySnippet.textContent = entry.data.body.replace(/\s+/g, " ").slice(0, 120);
      v.keepBottom(() => { o.replyBar.hidden = false; });
      o.input.focus();
    };
    v.cancelReply = () => {
      v.replyTo = null;
      v.keepBottom(() => { o.replyBar.hidden = true; });
    };
    o.replyCancel.addEventListener("click", v.cancelReply);

    // typing indicator
    function renderTyping() {
      const names = [...v.typers.values()].map((t) => t.name);
      let text = "";
      if (names.length === 1) text = names[0] + " is typing…";
      else if (names.length === 2) text = names[0] + " and " + names[1] + " are typing…";
      else if (names.length > 2) text = "Several people are typing…";
      v.keepBottom(() => {
        o.typing.textContent = text;
        o.typing.classList.toggle("on", names.length > 0);
      });
      setTimeout(() => { if (v.nearBottom()) v.scrollToBottom(); }, 200);  // after the height transition
    }
    v.setTyper = (login, name) => {
      if (state.me && login === state.me.login) return;
      const prev = v.typers.get(login);
      if (prev) clearTimeout(prev.timer);
      v.typers.set(login, { name, timer: setTimeout(() => v.clearTyper(login), TYPING_CLEAR_AFTER) });
      renderTyping();
    };
    v.clearTyper = (login) => {
      const t = v.typers.get(login);
      if (!t) return;
      clearTimeout(t.timer);
      v.typers.delete(login);
      renderTyping();
    };
    v.clearTypers = () => { for (const login of [...v.typers.keys()]) v.clearTyper(login); };

    // seen receipts
    v.renderSeen = () => {
      const last = v.lastEntry();
      const row = o.seenRow;
      if (!last || !state.me) { row.hidden = true; return; }
      if (o.seenMode === "dm") {
        // "Seen" under my last message once the other person has read it
        let show = false;
        if (last.data.author === state.me.login && v.seenUpto != null) {
          const ids = [...o.messages.children].map((li) => li.dataset.id);
          show = ids.indexOf(key(v.seenUpto)) >= ids.indexOf(key(last.data.id));
        }
        row.hidden = !show;
        return;
      }
      const viewers = [];
      for (const [login, id] of state.seen) {
        if (id >= last.data.id && login !== state.me.login && login !== last.data.author) viewers.push(login);
      }
      if (!viewers.length) { row.hidden = true; return; }
      viewers.sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
      const MAX = 6;
      const nodes = viewers.slice(0, MAX).map((login) => {
        const a = el("span", "avatar", initials(nameOf(login)));
        a.style.backgroundColor = colorFor(login);
        a.title = nameOf(login);
        return a;
      });
      if (viewers.length > MAX) nodes.push(el("span", "avatar more", "+" + (viewers.length - MAX)));
      row.replaceChildren(...nodes);
      row.classList.toggle("mine-side", last.li.classList.contains("mine"));
      row.setAttribute("aria-label", "Seen by " + viewers.map(nameOf).join(", "));
      row.hidden = false;
    };
    function onScreen(e) {
      const r = e.li.getBoundingClientRect(), s = o.scroller.getBoundingClientRect();
      return r.top < s.bottom - 8 && r.bottom > s.top;
    }
    v.maybeMarkSeen = () => {
      if (!socket.connected || document.hidden || !state.rulesOk || !o.visible()) return;
      const last = v.lastEntry();
      if (!last || !onScreen(last)) return;
      if (o.seenMode === "dm") {
        if (last.data.author === state.me.login || v.lastSeenSent === key(last.data.id)) return;
      } else if (last.data.id <= (v.lastSeenSent || 0)) {
        return;
      }
      v.lastSeenSent = o.seenMode === "dm" ? key(last.data.id) : last.data.id;
      o.backend.seen(last.data.id);
    };
    let seenScrollQueued = false;
    o.scroller.addEventListener("scroll", () => {
      if (state.menuFor && state.menuFor.view === v) closeMenu();
      if (seenScrollQueued) return;
      seenScrollQueued = true;
      requestAnimationFrame(() => { seenScrollQueued = false; v.maybeMarkSeen(); });
    }, { passive: true });
    o.messages.addEventListener("contextmenu", (ev) => {
      if (!isField(ev.target)) ev.preventDefault();  // no system menu over messages
    });

    // composer
    function autosize() {
      o.input.style.height = "auto";
      o.input.style.height = Math.min(o.input.scrollHeight, 140) + "px";
    }
    v.clearInput = () => { o.input.value = ""; autosize(); v.updateSendState(); };
    v.updateSendState = () => {
      o.send.disabled = v.sending || state.blocked || !state.rulesOk || !socket.connected || !v.canSend || !o.input.value.trim();
    };
    o.input.addEventListener("input", () => {
      autosize();
      v.updateSendState();
      const t = Date.now();
      if (o.input.value.trim() && socket.connected && state.rulesOk && v.canSend && t - v.lastTypingSent > TYPING_SEND_EVERY) {
        v.lastTypingSent = t;
        o.backend.typing();
      }
    });
    o.input.addEventListener("keydown", (ev) => {
      // Desktop: Enter sends, Shift+Enter newline. Phones: return inserts a newline.
      if (ev.key === "Enter" && !ev.shiftKey && !coarse && !ev.isComposing) {
        ev.preventDefault();
        o.composer.requestSubmit();
      }
    });
    o.composer.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const body = o.input.value;
      if (!body.trim() || v.sending || !socket.connected || !v.canSend) return;
      if (!state.rulesOk) return showRules(true);
      v.sending = true;
      v.updateSendState();
      const payload = { body };
      if (v.replyTo != null) payload.reply_to = v.replyTo;
      o.backend.send(payload, (err, res) => {
        v.sending = false;
        if (err) {
          showStatus("Couldn't send. Check your connection.", 3000);
        } else if (!res.ok) {
          showStatus(ERRORS[res.error] || "Couldn't send that.", 3000);
          if (res.error === "reply_gone") v.cancelReply();
          if (res.error === "rules") { state.rulesOk = false; showRules(true); }
          if (o.onSendError) o.onSendError(res.error);
        } else {
          if (o.input.value === body) { o.input.value = ""; autosize(); }
          v.cancelReply();
          v.lastTypingSent = 0;
        }
        v.updateSendState();
      });
    });

    return v;
  }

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
      if (mode === "swipe" && dx >= SWIPE_TRIGGER) entry.view.startReply(entry);
      if (mode === "menu" && ev.cancelable) ev.preventDefault();  // don't let the lift "click" the backdrop
      entry._buzzed = false;
      reset();
    };
    entry.li.addEventListener("touchend", end, { passive: false });
    entry.li.addEventListener("touchcancel", reset, { passive: true });
  }

  // ---------- action menu (long-press / hover), shared by every view ----------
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
        if (e) e.view.react(e.data.id, emoji);
      });
      return b;
    }));
  }
  function openMenu(entry) {
    if (state.menuFor) closeMenu();
    state.menuFor = entry;
    const mine = (entry.data.reactions || {});
    for (const b of els.menuEmojis.children) {
      const logins = mine[b.dataset.emoji] || [];
      b.classList.toggle("active", !!state.me && logins.includes(state.me.login));
    }
    const o = entry.view.o;
    // Report: only in DMs, only for the other person's messages
    els.menuReport.hidden = !(o.backend.report && state.me && entry.data.author !== state.me.login);
    entry.li.classList.add("focused");
    o.messages.classList.add("has-focus");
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
    state.menuFor.view.o.messages.classList.remove("has-focus");
    state.menuFor = null;
    els.menu.hidden = true;
    els.menuBackdrop.hidden = true;
  }
  els.menuBackdrop.addEventListener("click", closeMenu);
  els.menuReply.addEventListener("click", () => { const e = state.menuFor; closeMenu(); if (e) e.view.startReply(e); });
  els.menuCopy.addEventListener("click", () => {
    const e = state.menuFor; closeMenu();
    if (!e) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(e.data.body).then(() => showStatus("Copied", 1200), () => showStatus("Couldn't copy.", 2000));
    }
  });
  els.menuReport.addEventListener("click", () => {
    const e = state.menuFor; closeMenu();
    if (e && e.view.o.backend.report) e.view.o.backend.report(e);
  });

  function activeView() { return views.find((v) => v.o.visible()) || null; }

  function tick() {
    const t = now();
    document.dispatchEvent(new CustomEvent("tailgate:tick", { detail: { now: t } }));
    for (const v of views) v.tick(t);
  }
  let tickTimer = null;
  function startTicking() {
    clearInterval(tickTimer);
    // every minute normally; faster when testing with a short lifetime
    const every = state.lifetime < 2 * HOUR ? 5000 : 60000;
    tickTimer = setInterval(tick, every);
  }
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) { tick(); for (const v of views) v.maybeMarkSeen(); }
  });
  window.addEventListener("focus", () => { for (const v of views) v.maybeMarkSeen(); });

  // ---------- presence ----------
  function renderPresence(p) {
    els.onlineCount.textContent = String(p.count);
    const people = p.people || p.names.map((n) => ({ login: null, name: n }));
    els.onlineList.replaceChildren(...people.map((person) => {
      const li = el("li");
      const isMe = state.me && person.login === state.me.login;
      if (person.login && !isMe && window.Tailgate.openDM) {
        // tap a name to start a DM
        const b = el("button", "person", person.name);
        b.type = "button";
        b.setAttribute("aria-label", "Message " + person.name);
        b.addEventListener("click", () => {
          els.onlinePop.hidden = true;
          els.onlineBtn.setAttribute("aria-expanded", "false");
          window.Tailgate.openDM(person.login);
        });
        li.appendChild(b);
      } else {
        li.textContent = isMe ? person.name + " (you)" : person.name;
      }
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
    for (const v of views) v.maybeMarkSeen();
  }
  els.rulesAgree.addEventListener("click", () => {
    els.rulesAgree.disabled = true;
    socket.timeout(8000).emit("agree_rules", { version: state.rulesVersion }, (err, res) => {
      els.rulesAgree.disabled = false;
      if (!err && res.ok) {
        state.rulesOk = true;
        hideRules();
        for (const v of views) v.updateSendState();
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

  // ---------- the group chat ----------
  const group = createChatView({
    messages: $("messages"), scroller: $("scroller"), seenRow: $("seen-row"), typing: $("typing"),
    replyBar: $("reply-bar"), replyName: $("reply-name"), replySnippet: $("reply-snippet"), replyCancel: $("reply-cancel"),
    input: $("input"), send: $("send"), composer: $("composer"),
    seenMode: "group",
    visible: () => !$("pane-chat").hidden && els.welcome.hidden,
    backend: {
      send: (payload, cb) => socket.timeout(8000).emit("send", payload, cb),
      react: (id, emoji, cb) => socket.timeout(6000).emit("react", { id, emoji }, cb),
      seen: (id) => socket.emit("seen", { id }),
      typing: () => socket.emit("typing"),
      report: null,
    },
  });

  // Small shared surface for dms.js / files.js / stories.js (loaded after this file).
  window.Tailgate = {
    socket, state, el, now, nameOf, showStatus, emberOf, applyEmber, initials, colorFor, ERRORS,
    rulesOk: () => state.rulesOk, showRules: () => showRules(true),
    createChatView, closeMenu, showPane: (id) => showPane(id), openDM: null,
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
    group.lastSeenSent = h.seen[h.me.login] || 0;
    for (const v of views) v.o.input.maxLength = h.max_length;
    els.nickname.maxLength = h.max_nickname;
    els.lifetimeLabel.textContent = lifetimeText(h.lifetime_ms);
    buildEmojiMenu();
    group.replaceAll(h.messages);
    renderPresence(h.presence);
    startTicking();
    hideStatus();
    if (!state.rulesOk) showRules(true);
    else if (!els.rulesAgree.hidden && !els.welcome.hidden) hideRules();
    for (const v of views) v.updateSendState();
    group.maybeMarkSeen();
  });

  socket.on("message", (m) => {
    group.clearTyper(m.author);
    group.add(m, { forceScroll: state.me && m.author === state.me.login });
  });
  socket.on("messages_removed", (p) => group.remove(p.ids, true));
  socket.on("reactions", (p) => group.setReactions(p.id, p.reactions));
  socket.on("typing", (t) => group.setTyper(t.login, t.name));
  socket.on("seen", (s) => {
    if ((state.seen.get(s.login) || 0) >= s.message_id) return;
    state.seen.set(s.login, s.message_id);
    group.renderSeen();
  });
  socket.on("presence", renderPresence);
  socket.on("user_updated", (u) => {
    state.users.set(u.login, u.name);
    for (const v of views) v.renameUser(u.login, u.name);
    document.dispatchEvent(new CustomEvent("tailgate:user", { detail: u }));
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
    for (const v of views) v.updateSendState();
  });
  socket.on("disconnect", (reason) => {
    for (const v of views) v.clearTypers();
    if (reason === "io server disconnect") {
      state.blocked = true;
      showStatus("Disconnected by the host. Reload to try again.");
    } else if (reason !== "io client disconnect") {
      showStatus("Reconnecting…");
    }
    for (const v of views) v.updateSendState();
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    const v = activeView();
    if (state.menuFor) closeMenu();
    else if (!els.welcome.hidden && els.rulesAgree.hidden) hideRules();
    else if (v && v.replyTo != null) v.cancelReply();
    else document.dispatchEvent(new CustomEvent("tailgate:escape"));
  });

  // ---------- tabs ----------
  function showPane(paneId) {
    for (const t of document.querySelectorAll(".tab")) {
      const active = t.dataset.pane === paneId;
      t.classList.toggle("active", active);
      if (active) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
      $(t.dataset.pane).hidden = !active;
    }
    closeMenu();
    if (paneId === "pane-chat") { group.scrollToBottom(); group.maybeMarkSeen(); }
    document.dispatchEvent(new CustomEvent("tailgate:tab", { detail: { pane: paneId } }));
  }
  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => showPane(tab.dataset.pane));
  }

  // ---------- menu sheet (nickname, rules, blocked people) ----------
  els.settingsBtn.addEventListener("click", () => {
    els.nickname.value = state.me ? state.me.nickname : "";
    els.settingsError.hidden = true;
    document.dispatchEvent(new CustomEvent("tailgate:settings"));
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

  // ---------- iPhone keyboard ----------
  // The layout itself is pure CSS (the "vh-root" fix in app.css): nothing
  // here measures or sets heights while the keyboard is closed. iOS doesn't
  // shrink the layout viewport for the keyboard, so a fixed shell would sit
  // behind it. Only while a text field is focused AND the keyboard is up,
  // pin the shell to the visual viewport; on close, remove every inline
  // style so the CSS layout is back exactly as it was.
  const vv = window.visualViewport;
  const shell = $("app");
  let kbOpen = false;
  function typingField() {
    const a = document.activeElement;
    return !!a && (a.tagName === "TEXTAREA" || (a.tagName === "INPUT" && a.type === "text")) && shell.contains(a);
  }
  function keyboardCheck() {
    if (!vv) return;
    // vv.scale > 1 means pinch-zoom, not the keyboard: leave that alone.
    const open = typingField() && vv.scale < 1.01 && window.innerHeight - vv.height > 100;
    const v = activeView();
    const stick = v ? v.nearBottom() : false;
    if (open) {
      if (window.scrollY) window.scrollTo(0, 0);
      shell.style.top = vv.offsetTop + "px";
      shell.style.bottom = "auto";
      shell.style.height = vv.height + "px";
      if (!kbOpen) document.body.classList.add("kb-open");
      kbOpen = true;
    } else if (kbOpen) {
      shell.style.removeProperty("top");
      shell.style.removeProperty("bottom");
      shell.style.removeProperty("height");
      document.body.classList.remove("kb-open");
      kbOpen = false;
      if (window.scrollY) window.scrollTo(0, 0);
    } else {
      return;
    }
    if (v && stick) v.scrollToBottom();
  }
  if (vv) {
    vv.addEventListener("resize", keyboardCheck);
    vv.addEventListener("scroll", keyboardCheck);
    document.addEventListener("focusin", () => setTimeout(keyboardCheck, 50));
    document.addEventListener("focusout", () => setTimeout(keyboardCheck, 50));
  }
})();
