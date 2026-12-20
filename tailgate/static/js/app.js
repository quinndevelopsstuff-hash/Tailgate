/* Tailgate chat client. No build step, no frameworks.
 * SECURITY: user-provided text is only ever rendered with textContent. */
(function () {
  "use strict";

  // Home Screen enforcement, checked here too (gate.js normally doesn't load
  // this file in a browser tab): not standalone means the install page, and
  // no socket and no chat data.
  const standalone = window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  if (!standalone && document.body.dataset.requireStandalone !== "false") {
    document.body.classList.remove("gating");
    if (window.TailgateInstallPage) window.TailgateInstallPage();
    else { document.body.classList.add("install-mode"); document.getElementById("install").hidden = false; }
    window.Tailgate = null;
    return;
  }

  const $ = (id) => document.getElementById(id);
  const els = {
    status: $("status"),
    onlineBtn: $("online-btn"), onlineCount: $("online-count"), onlineAvatars: $("online-avatars"),
    onlineSheet: $("online-sheet"), onlineList: $("online-list"), onlineClose: $("online-close"),
    title: $("app-title"), attach: $("attach-btn"),
    settings: $("settings"), settingsBtn: $("settings-btn"),
    settingsError: $("settings-error"), nickname: $("nickname"),
    menu: $("msg-menu"), menuBackdrop: $("menu-backdrop"), menuEmojis: $("menu-emojis"),
    menuReply: $("menu-reply"), menuCopy: $("menu-copy"), menuReport: $("menu-report"), menuExpiry: $("menu-expiry"),
    welcome: $("welcome"), rulesAgree: $("rules-agree"), rulesClose: $("rules-close"), rulesError: $("rules-error"),
    rulesBtn: $("rules-btn"),
  };

  const HOUR = 3600 * 1000, MIN = 60 * 1000;
  const GROUP_GAP = 3 * MIN;          // same sender within 3 minutes: one group
  const DIVIDER_GAP = 30 * MIN;       // a 30+ minute gap gets a centered timestamp
  const FADE_FLOOR = 0.55;            // cooling embers: opacity in the very last moments
  const LONG_PRESS_MS = 450;
  const SWIPE_TRIGGER = 60;
  const TYPING_SEND_EVERY = 2000;   // client sends at most one typing ping per 2s
  const TYPING_CLEAR_AFTER = 3000;  // and hides someone ~3s after their last ping

  const state = {
    me: null,
    offset: 0,            // serverNow - clientNow, so fading uses the server's clock
    lifetime: 24 * HOUR,
    maxLength: 2000,
    reactionSet: [],
    users: new Map(),     // opaque user id -> display name (logins never reach the browser)
    menuFor: null,        // entry the action menu is open for (entry.view is its chat view)
    rulesOk: true,
    rulesVersion: 0,
    statusTimer: null,
    blocked: false,
  };

  const now = () => Date.now() + state.offset;
  const nameOf = (uid) => state.users.get(uid) || "Someone";
  const coarse = window.matchMedia("(pointer: coarse)").matches;

  const ERRORS = {
    rate_limited: "Easy there, slow down a sec.",
    too_long: "That's too long for one message.",
    empty: "Nothing to send.",
    not_invited: "You're not on the guest list anymore.",
    reply_gone: "The message you replied to has burned out.",
    not_found: "That message is gone.",
    closed: "That poll is closed.",
    already_opened: "You've already opened this photo.",
    own_viewonce: "View-once photos can't be reopened, even by the sender.",
    forbidden: "Only the person who made it can do that.",
    bad_request: "That didn't look right. Check it and try again.",
    rules: "Please agree to the house rules first.",
    user_removed: "This person isn't on Orbit anymore.",
    cant_message: "You can't message this person.",
    blocked: "You've blocked this person. Unblock them in the menu.",
    no_keys: "Someone here hasn't set up encryption yet, so nothing can be sent until they open the latest Orbit.",
    no_device: "Encryption keys aren't set up on this device yet. Reopen Orbit to try again.",
    too_many_devices: "This device can't send encrypted messages: you already have 5 devices. Remove one in the menu.",
    encryption_required: "Messages here have to be end-to-end encrypted. Reopen Orbit to update it.",
    devices_changed: "Their devices just changed. Try sending again.",
    unknown_device: "Their devices just changed. Try sending again.",
    members_changed: "The group's members just changed. Try sending again.",
    invalid: "That doesn't look right. Check it and try again.",
    not_votable: "You can't vote on that.",
    wrong_target: "Couldn't do that. Try again.",
    wrong_conversation: "Couldn't do that. Try again.",
    bad_envelope: "Couldn't send that. Reopen Orbit to update it.",
    encrypt_failed: "Couldn't encrypt that message. Try again.",
    network: "Couldn't send. Check your connection.",
    copy_required: "Couldn't report that message.",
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
  // A stable pastel per person, from their opaque user id (never a login).
  // Light enough that the dark initials (CSS) stay well above 4.5:1.
  function colorFor(uid) {
    let h = 0;
    for (let i = 0; i < uid.length; i++) h = (h * 31 + uid.charCodeAt(i)) | 0;
    const hue = Math.abs(h) % 360;
    const sat = 55 + (Math.abs(h >> 9) % 4) * 5;     // 55-70%
    return "hsl(" + hue + ", " + sat + "%, 78%)";
  }
  function avatarFor(uid, name, cls) {
    const a = el("span", cls || "avatar", initials(name));
    a.style.backgroundColor = colorFor(uid || name);
    return a;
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
  // Chat bubbles show no countdown: they just fade toward FADE_FLOOR over
  // their last hours (the last quarter of the lifetime, at most 6 hours).
  function fadeOf(created, expires, t) {
    const span = Math.min(6 * HOUR, Math.max(MIN, (expires - created) / 4));
    const r = Math.max(0, Math.min(1, (expires - t) / span));
    return FADE_FLOOR + (1 - FADE_FLOOR) * r;
  }
  function expiresText(ms) {
    if (ms >= HOUR) return "Expires in " + Math.floor(ms / HOUR) + "h";
    return "Expires in " + Math.max(1, Math.ceil(ms / MIN)) + "m";
  }
  function dividerText(t) {
    const d = new Date(t), today = new Date(now());
    const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const diff = Math.round((day(today) - day(d)) / (24 * HOUR));
    const time = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    const prefix = diff === 0 ? "Today" : diff === 1 ? "Yesterday" : d.toLocaleDateString([], { weekday: "long" });
    return prefix + " " + time;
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
  // The open group and the open DM conversation are two instances. Each
  // has its own DOM and state; how messages are sent and receipts shown
  // is passed in, so the same bubbles and menus serve both.
  //   o.backend: { send(payload, cb), react(id, emoji, cb), seen(id), typing(), report(entry) }
  //   o.seenMode: "group" (names, from v.seenBy {uid: msg id}) or "dm" (just "Seen", from v.seenUpto)
  // =====================================================================
  const views = [];

  function createChatView(o) {
    const v = {
      o, msgs: new Map(),   // String(id) -> entry
      typers: new Map(), replyTo: null, lastSeenSent: null, lastTypingSent: 0,
      sending: false, seenUpto: null, seenBy: new Map(), canSend: true,
    };
    views.push(v);
    const key = (id) => String(id);

    // scrolling
    v.nearBottom = () => { const s = o.scroller; return s.scrollHeight - s.scrollTop - s.clientHeight < 120; };
    v.scrollToBottom = () => { o.scroller.scrollTop = o.scroller.scrollHeight; };
    v.keepBottom = (fn) => { const stick = v.nearBottom(); fn(); if (stick) v.scrollToBottom(); };

    // "Sam joined", "Jordan was removed": a centered line, no bubble, no
    // reactions, replies or menu. Text from the server, via textContent.
    function buildSystem(m) {
      const li = el("li", "msg system-line");
      li.dataset.id = key(m.id);
      li.dataset.kind = "system";
      const text = el("span", "system-text", m.body);
      li.appendChild(text);
      // detached stand-ins so code that walks every entry still works
      const entry = { view: v, data: m, li, author: el("div"), quote: el("button"), row: el("div"),
        bubble: el("div"), reactions: el("div"), text, rich: el("div"), fuse: el("span"), system: true };
      entry.reactions.appendChild(el("span"));
      updateHeat(entry, now());
      return entry;
    }

    function buildMessage(m) {
      if (m.kind === "system") return buildSystem(m);
      const li = el("li", "msg");
      li.dataset.id = key(m.id);
      if (state.me && m.author === state.me.uid) li.classList.add("mine");
      const author = el("div", "author", m.name);
      const quote = el("button", "quote");
      quote.type = "button";
      const row = el("div", "row");
      const stack = el("div", "stack");
      const bubble = el("div", "bubble");
      const text = el("span", "text", m.body);   // never innerHTML
      const rich = el("div", "rich");
      rich.hidden = true;
      const fuse = el("span", "fuse-tag");
      fuse.hidden = true;
      bubble.append(quote, text, rich, fuse);
      const tools = el("div", "tools");
      const reactBtn = el("button", "tool");
      reactBtn.type = "button"; reactBtn.title = "React"; reactBtn.setAttribute("aria-label", "React");
      reactBtn.appendChild(svgIcon("react"));
      const replyBtn = el("button", "tool");
      replyBtn.type = "button"; replyBtn.title = "Reply"; replyBtn.setAttribute("aria-label", "Reply");
      replyBtn.appendChild(svgIcon("reply"));
      tools.append(reactBtn, replyBtn);
      const reactions = el("div", "reactions");
      stack.append(bubble, reactions);
      row.append(stack, tools);
      li.append(author, row);
      const entry = { view: v, data: m, li, author, quote, row, bubble, reactions, text, rich, fuse };

      reactBtn.addEventListener("click", (ev) => { ev.stopPropagation(); openMenu(entry); });
      replyBtn.addEventListener("click", () => v.startReply(entry));
      quote.addEventListener("click", () => { if (m.reply && !m.reply.expired) v.jumpTo(m.reply.id); });
      bubble.addEventListener("contextmenu", (ev) => { ev.preventDefault(); openMenu(entry); });
      attachTouch(entry);
      renderQuote(entry);
      renderReactions(entry);
      renderRich(entry);
      updateHeat(entry, now());
      return entry;
    }

    // The "+" menu's message types. Everything shown comes from the server's
    // data object; user-written parts (questions, options, titles, places,
    // file names) only ever go through textContent.
    function renderRich(e) {
      if (e.system) return;
      const m = e.data, d = m.data || {};
      const kind = m.kind || "text";
      e.li.dataset.kind = kind;
      e.bubble.classList.toggle("rich-bubble", kind !== "text");
      e.bubble.classList.toggle("media-bubble", kind === "photo" || kind === "video" || kind === "doodle");
      // short fuse: fuse icon + live countdown
      e.fuse.hidden = !d.fuse;
      if (d.fuse) {
        e.fuse.replaceChildren(fuseIcon(), el("span", "fuse-left"));
        updateFuse(e, now());
      }
      const R = RICH[kind];
      if (!R) { e.text.hidden = false; e.rich.hidden = true; e.rich.replaceChildren(); }
      else {
        e.text.hidden = true;
        e.rich.hidden = false;
        e.rich.replaceChildren(...R(e, v));
      }
      if (o.decorate) o.decorate(e);   // lock / "rolled by the server"
    }
    v.rerender = (e) => v.keepBottom(() => renderRich(e));

    function renderQuote(e) {
      const m = e.data;
      if (m.reply_to == null) { e.quote.hidden = true; return; }
      e.quote.hidden = false;
      e.quote.replaceChildren();
      if (m.reply && !m.reply.expired) {
        e.quote.classList.remove("expired");
        e.quote.removeAttribute("tabindex");
        e.quote.removeAttribute("aria-disabled");
        e.quote.append(el("span", "quote-name", m.reply.name), el("span", "quote-body", m.reply.body));
        e.quote.setAttribute("aria-label", "Reply to " + m.reply.name + ". Show original.");
      } else {
        e.quote.classList.add("expired");
        e.quote.append(el("span", "quote-body", "original message expired"));
        e.quote.removeAttribute("aria-label");
        e.quote.tabIndex = -1;
        e.quote.setAttribute("aria-disabled", "true");
      }
    }

    function renderReactions(e) {
      const rx = e.data.reactions || {};
      const order = state.reactionSet.concat(Object.keys(rx).filter((k) => !state.reactionSet.includes(k)));
      const chips = [];
      for (const emoji of order) {
        const uids = rx[emoji];
        if (!uids || !uids.length) continue;
        const chip = el("button", "chip");
        chip.type = "button";
        if (state.me && uids.includes(state.me.uid)) chip.classList.add("mine");
        chip.append(el("span", "", emoji), el("span", "n", String(uids.length)));
        const who = uids.map(nameOf).join(", ");
        chip.title = who;
        chip.setAttribute("aria-label", emoji + " from " + who);
        chip.addEventListener("click", () => v.react(e.data.id, emoji));
        chips.push(chip);
      }
      e.reactions.replaceChildren(...chips);
      e.reactions.parentElement.classList.toggle("has-rx", chips.length > 0);
    }

    // Consecutive messages from one person (within GROUP_GAP) form a group:
    // name once above it, tail corner only on its last bubble. A gap of
    // DIVIDER_GAP or more gets a centered timestamp (rebuilt each time).
    function regroup() {
      for (const d of [...o.messages.querySelectorAll(":scope > .time-divider")]) d.remove();
      const list = [];
      for (const li of o.messages.children) { const e = v.msgs.get(li.dataset.id); if (e) list.push(e); }
      const who = (e) => (e.system ? "" : e.data.author);   // a system line breaks a run
      for (let i = 0; i < list.length; i++) {
        const e = list[i], prev = list[i - 1], next = list[i + 1];
        const divider = !prev || e.data.created_at - prev.data.created_at >= DIVIDER_GAP;
        const start = divider || who(prev) !== who(e) || e.data.created_at - prev.data.created_at > GROUP_GAP;
        const end = !next || who(next) !== who(e) || next.data.created_at - e.data.created_at > GROUP_GAP
          || next.data.created_at - e.data.created_at >= DIVIDER_GAP;
        if (divider) {
          const d = el("li", "time-divider", dividerText(e.data.created_at));
          d.setAttribute("role", "separator");
          o.messages.insertBefore(d, e.li);
        }
        e.li.classList.toggle("group-start", start);
        e.li.classList.toggle("group-end", end);
        e.author.hidden = !start || o.hideAuthors === true || e.li.classList.contains("mine");
      }
    }

    v.lastEntry = () => {
      for (let li = o.messages.lastElementChild; li; li = li.previousElementSibling) {
        const e = v.msgs.get(li.dataset.id);
        if (e) return e;
      }
      return null;
    };

    function updateHeat(e, t) {
      e.li.style.setProperty("--fade", fadeOf(e.data.created_at, e.data.expires_at, t).toFixed(3));
    }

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
      if (m.data && m.data.fuse) startFuseTimer();
      if (m.kind === "dice" && opts && opts.live) rollIn(entry);
      v.maybeMarkSeen();
      requestAnimationFrame(v.maybeMarkSeen);  // again after layout settles
    };

    v.remove = (ids, animate) => {
      const gone = new Set(ids.map(key));
      for (const id of gone) {
        const e = v.msgs.get(id);
        if (!e) continue;
        v.msgs.delete(id);
        releaseAttachment(e);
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
      for (const e of v.msgs.values()) releaseAttachment(e);   // a blob URL / OPFS file per opened attachment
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
      startFuseTimer();
    };

    v.setReactions = (id, reactions) => {
      const e = v.msgs.get(key(id));
      if (!e) return;
      e.data.reactions = reactions;
      v.keepBottom(() => renderReactions(e));
    };

    v.renameUser = (uid, name) => {
      for (const e of v.msgs.values()) {
        if (e.data.author === uid) { e.data.name = name; e.author.textContent = name; }
        if (e.data.reply && !e.data.reply.expired && e.data.reply.author === uid) { e.data.reply.name = name; renderQuote(e); }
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
    // Every second while short-fuse messages are on screen: the countdown,
    // and hiding them right at expires_at (the server deletes them too).
    v.fuseTick = (t) => {
      let any = false;
      const expired = [];
      for (const [id, e] of v.msgs) {
        if (!e.data.data || !e.data.data.fuse) continue;
        if (e.data.expires_at <= t) expired.push(id);
        else { any = true; updateFuse(e, t); }
      }
      if (expired.length) v.remove(expired, true);
      return any;
    };
    v.setVotes = (id, votes) => {
      const e = v.msgs.get(key(id));
      if (!e) return;
      e.data.votes = votes;
      v.rerender(e);
    };
    v.setOpened = (id, opened) => {
      const e = v.msgs.get(key(id));
      if (!e) return;
      e.data.opened = opened;
      v.rerender(e);
    };
    v.openViewOnce = (entry) => {
      if (!state.rulesOk) return showRules(true);
      o.backend.viewOnce(entry.data.id, (err, res) => {
        if (err) return showStatus("Couldn't open it. Check your connection.", 3000);
        if (!res.ok) {
          showStatus(ERRORS[res.error] || "That photo isn't available any more.", 3000);
          if (res.error === "already_opened" && state.me) v.setOpened(entry.data.id, (entry.data.opened || []).concat([state.me.uid]));
          return;
        }
        const A = window.OrbitAttach, sec = entry.data.data && entry.data.data.secret;
        if (!A || !sec) return showStatus(ATT_FAIL, 3000);
        A.viewOnce(res.url, sec).then((url) => openViewOnce(url, entry),
          (e) => showStatus((e && e.userMessage) || ATT_FAIL, 3000));
        if (state.me) v.setOpened(entry.data.id, (entry.data.opened || []).concat([state.me.uid]));
      });
    };
    v.setData = (id, data) => {
      const e = v.msgs.get(key(id));
      if (!e) return;
      e.data.data = data;
      v.rerender(e);
    };

    v.react = (id, emoji) => {
      if (!state.rulesOk) return showRules(true);
      o.backend.react(id, emoji, (err, res) => {
        if (err) showStatus("Couldn't react. Check your connection.", 3000);
        else if (!res.ok) showStatus(ERRORS[res.error] || "Couldn't react to that.", 3000);
      });
    };

    v.vote = (id, choice) => {
      if (!state.rulesOk) return showRules(true);
      if (!o.backend.vote) return;
      o.backend.vote(id, choice, (err, res) => {
        if (err) showStatus("Couldn't vote. Check your connection.", 3000);
        else if (!res.ok) showStatus(ERRORS[res.error] || "Couldn't do that.", 3000);
      });
    };
    v.closePoll = (id) => {
      if (!o.backend.closePoll) return;
      o.backend.closePoll(id, (err, res) => {
        if (err || !res.ok) showStatus(res && ERRORS[res.error] ? ERRORS[res.error] : "Couldn't close the poll.", 3000);
      });
    };
    v.post = (payload, cb) => {
      if (!state.rulesOk) { showRules(true); return cb && cb(false); }
      o.backend.post(payload, (err, res) => {
        if (err) showStatus("Couldn't send. Check your connection.", 3000);
        else if (!res.ok) {
          showStatus(ERRORS[res.error] || "Couldn't send that.", 3000);
          if (o.onSendError) o.onSendError(res.error);
        }
        if (cb) cb(!err && res.ok, res);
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
    // An iMessage-style gray bubble with three dots. The words stay
    // available to screen readers ("Justin is typing").
    function renderTyping() {
      const names = [...v.typers.values()].map((t) => t.name);
      let text = "";
      if (names.length === 1) text = names[0] + " is typing";
      else if (names.length === 2) text = names[0] + " and " + names[1] + " are typing";
      else if (names.length > 2) text = "Several people are typing";
      v.keepBottom(() => {
        if (!text) {
          o.typing.replaceChildren();
          o.typing.removeAttribute("aria-label");
        } else {
          const dots = el("span", "typing-bubble");
          dots.setAttribute("aria-hidden", "true");
          dots.append(el("i"), el("i"), el("i"));
          o.typing.replaceChildren(el("span", "sr-only", text), dots);
          o.typing.setAttribute("aria-label", text);
        }
        o.typing.classList.toggle("on", names.length > 0);
      });
    }
    v.setTyper = (uid, name) => {
      if (state.me && uid === state.me.uid) return;
      const prev = v.typers.get(uid);
      if (prev) clearTimeout(prev.timer);
      v.typers.set(uid, { name, timer: setTimeout(() => v.clearTyper(uid), TYPING_CLEAR_AFTER) });
      renderTyping();
    };
    v.clearTyper = (uid) => {
      const t = v.typers.get(uid);
      if (!t) return;
      clearTimeout(t.timer);
      v.typers.delete(uid);
      renderTyping();
    };
    v.clearTypers = () => { for (const uid of [...v.typers.keys()]) v.clearTyper(uid); };

    // seen receipts
    // "Seen" sits under my latest message, while it's the newest one here.
    v.renderSeen = () => {
      const last = v.lastEntry();
      const row = o.seenRow;
      if (!last || !state.me || last.system || last.data.author !== state.me.uid) { row.hidden = true; return; }
      const ids = [...o.messages.children].map((li) => li.dataset.id);
      const at = ids.indexOf(key(last.data.id));
      if (o.seenMode === "dm") {
        // "Seen" under my last message once the other person has read it
        let show = false;
        if (v.seenUpto != null) show = ids.indexOf(key(v.seenUpto)) >= at;
        row.hidden = !show;
        return;
      }
      const viewers = [];
      for (const [uid, id] of v.seenBy) {
        if (uid !== state.me.uid && ids.indexOf(key(id)) >= at) viewers.push(uid);
      }
      if (!viewers.length) { row.hidden = true; return; }
      viewers.sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
      const names = viewers.map(nameOf);
      row.textContent = names.length === 1 ? "Seen by " + names[0]
        : names.length === 2 ? "Seen by " + names[0] + " and " + names[1]
        : "Seen by " + names.length;
      row.title = names.join(", ");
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
      if (last.data.author === state.me.uid || v.lastSeenSent === key(last.data.id)) return;
      v.lastSeenSent = key(last.data.id);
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
      // the composer lives at the end of the scroller: keep the newest message in view as it grows
      v.keepBottom(() => {
        o.input.style.height = "auto";
        o.input.style.height = Math.min(o.input.scrollHeight, 140) + "px";
      });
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
      if (v.fuse) payload.fuse = v.fuse;   // the server clamps it and sets expires_at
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
          v.setFuse(null);
          v.lastTypingSent = 0;
        }
        v.updateSendState();
      });
    });

    // short fuse: armed from the "+" menu, shown as a chip above the composer
    v.fuse = null;
    const fuseChip = el("div", "fuse-chip");
    fuseChip.hidden = true;
    const fuseText = el("span", "fuse-chip-text");
    const fuseCancel = el("button", "round-btn small", "");
    fuseCancel.type = "button";
    fuseCancel.setAttribute("aria-label", "Cancel short fuse");
    fuseCancel.appendChild(closeIcon());
    fuseChip.append(fuseIcon(), fuseText, fuseCancel);
    o.composer.parentElement.insertBefore(fuseChip, o.composer);
    fuseCancel.addEventListener("click", () => v.setFuse(null));
    v.setFuse = (seconds) => {
      v.fuse = seconds || null;
      v.keepBottom(() => {
        fuseChip.hidden = !v.fuse;
        fuseText.textContent = v.fuse ? "Short fuse: this message burns out in " + fuseName(v.fuse) : "";
      });
      o.input.placeholder = v.fuse ? "Short-fuse message" : "Message";
    };

    return v;
  }

  // ---------- rich message renderers ----------
  function svgPath(d, size, fill) {
    // static path data only; never user text
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(size || 16)); svg.setAttribute("height", String(size || 16));
    svg.setAttribute("aria-hidden", "true");
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    if (fill) { p.setAttribute("fill", "currentColor"); }
    else {
      p.setAttribute("fill", "none"); p.setAttribute("stroke", "currentColor"); p.setAttribute("stroke-width", "2");
      p.setAttribute("stroke-linecap", "round"); p.setAttribute("stroke-linejoin", "round");
    }
    svg.appendChild(p);
    return svg;
  }
  const fuseIcon = () => svgPath("M12 22a6 6 0 006-6c0-3.5-2.5-5-3.5-8-1 1.5-2 2.5-3.5 3 .5-3-1-6-3-8 0 4-4 6.5-4 11a6 6 0 006 6z", 14, true);
  const closeIcon = () => svgPath("M6 6l12 12M18 6L6 18", 16);
  function fuseName(s) { return s >= HOUR / 1000 ? (s / 3600) + (s === 3600 ? " hour" : " hours") : Math.round(s / 60) + " min"; }
  function fuseLeft(ms) {
    const s = Math.max(0, Math.ceil(ms / 1000));
    if (s >= 3600) return Math.floor(s / 3600) + "h " + String(Math.floor((s % 3600) / 60)).padStart(2, "0") + "m";
    return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
  }
  function updateFuse(e, t) {
    const left = e.fuse.querySelector(".fuse-left");
    if (!left) return;
    const text = fuseLeft(e.data.expires_at - t);
    if (left.textContent !== text) left.textContent = text;
    e.fuse.setAttribute("aria-label", "Short fuse, burns out in " + text);
  }
  let fuseTimer = null;
  function startFuseTimer() {
    if (fuseTimer) return;
    fuseTimer = setInterval(() => {
      const t = now();
      let any = false;
      for (const v of views) any = v.fuseTick(t) || any;
      if (!any) { clearInterval(fuseTimer); fuseTimer = null; }
    }, 1000);
  }

  function fmtBytes(n) {
    if (window.Tailgate && window.Tailgate.fmtSize) return window.Tailgate.fmtSize(n);
    return Math.max(1, Math.round(n / 1024)) + " KB";
  }
  function votersOf(m, choice) { return ((m.votes || {})[choice] || []).slice(); }
  function whoText(uids) {
    return uids.map((u) => (state.me && u === state.me.uid ? "You" : nameOf(u))).join(", ");
  }

  function playIcon(playing) {
    return svgPath(playing ? "M7 5h3.5v14H7zM13.5 5H17v14h-3.5z" : "M8 5.5v13l11-6.5z", 18, true);
  }
  function mmss(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
  }
  let nowPlaying = null;

  // ---------- encrypted attachments (Phase E3) ----------
  const ATT_FAIL = "Couldn't decrypt this attachment";
  const b64std = (s) => String(s).replace(/-/g, "+").replace(/_/g, "/");
  function attError(msg) {
    const box = el("div", "att-error");
    box.setAttribute("role", "note");
    box.textContent = msg;   // a fixed message, never anything from the file
    return box;
  }
  function v_attError(node, err) {
    node.replaceWith(attError((err && err.userMessage) || ATT_FAIL));
  }
  function releaseAttachment(e) {
    const d = e && e.data && e.data.data;
    if (d && d.secret && window.OrbitAttach) window.OrbitAttach.release(d.att);
  }

  const RICH = {
    // A view-once photo: no thumbnail, no preview. Recipients get one look,
    // through a single-use token; the sender sees who opened it.
    viewonce(e, v) {
      const m = e.data;
      const opened = m.opened || [];
      const mine = !!state.me && m.author === state.me.uid;
      const seen = !!state.me && opened.includes(state.me.uid);
      const icon = svgPath("M12 21a9 9 0 100-18 9 9 0 000 18zM10 9l2-1.5V16", 20);
      if (mine || seen) {
        const box = el("div", "viewonce-card done");
        const txt = el("span", "viewonce-text");
        txt.append(el("span", "viewonce-title", mine ? "Photo \u00B7 view once" : "Photo \u00B7 opened"));
        if (mine) txt.append(el("span", "viewonce-sub", opened.length ? "Opened by " + whoText(opened) : "Not opened yet"));
        box.append(icon, txt);
        return [box];
      }
      const b = el("button", "viewonce-card");
      b.type = "button";
      b.append(icon, el("span", "viewonce-title", "Photo \u00B7 tap to view"));
      b.setAttribute("aria-label", "View-once photo from " + m.name + ". Tap to view. You can only open it once.");
      b.addEventListener("click", () => v.openViewOnce(e));
      return [b];
    },
    // Phase E3: attachments are end-to-end encrypted. The bubble shows the
    // sender's tiny thumbnail (inside the envelope) while attach.js fetches,
    // decrypts and checks the real thing; any failure shows "Couldn't decrypt
    // this attachment" and nothing partial.
    voice(e) {
      const d = e.data.data;
      if (!d.secret) return [attError(ATT_FAIL)];
      const box = el("div", "voice");
      const btn = el("button", "voice-play");
      btn.type = "button";
      btn.setAttribute("aria-label", "Play voice message, " + mmss(d.duration_ms));
      btn.appendChild(playIcon(false));
      const bar = el("div", "voice-bar");
      const fill = el("div", "voice-fill");
      bar.appendChild(fill);
      bar.setAttribute("aria-hidden", "true");
      const time = el("span", "voice-time", mmss(d.duration_ms));
      const audio = document.createElement("audio");
      audio.preload = "none";
      const total = d.duration_ms || 1;
      const sync = () => {
        const t = audio.currentTime * 1000;
        fill.style.setProperty("width", Math.min(100, (t / total) * 100).toFixed(1) + "%");
        time.textContent = audio.paused && !t ? mmss(total) : mmss(t) + " / " + mmss(total);
      };
      const setPlaying = (on) => {
        btn.replaceChildren(playIcon(on));
        btn.setAttribute("aria-label", (on ? "Pause" : "Play") + " voice message, " + mmss(total));
      };
      audio.addEventListener("timeupdate", sync);
      audio.addEventListener("play", () => setPlaying(true));
      audio.addEventListener("pause", () => setPlaying(false));
      audio.addEventListener("ended", () => { audio.currentTime = 0; setPlaying(false); sync(); });
      const ready = () => (audio.src ? Promise.resolve() : window.OrbitAttach.get(d.secret).then((r) => {
        if (!r.inline) throw new Error("type");
        audio.src = r.url;
      }));
      btn.addEventListener("click", () => {
        if (!audio.paused) { audio.pause(); return; }
        btn.disabled = true;
        ready().then(() => {
          btn.disabled = false;
          if (nowPlaying && nowPlaying !== audio) nowPlaying.pause();
          nowPlaying = audio;
          audio.play().catch(() => showStatus("Couldn't play that.", 2500));
        }, (err) => { btn.disabled = false; v_attError(box, err); });
      });
      // tap the bar to jump
      bar.addEventListener("click", (ev) => {
        if (!audio.src) return;
        const r = bar.getBoundingClientRect();
        const f = Math.max(0, Math.min(1, (ev.clientX - r.left) / r.width));
        audio.currentTime = (f * total) / 1000;
        sync();
      });
      box.append(btn, bar, time, audio);
      return [box];
    },
    doodle(e) {
      return RICH.photo(e, null, "Doodle");
    },
    photo(e, _v, label) {
      const d = e.data.data;
      if (!d.secret || !window.OrbitAttach) return [attError(ATT_FAIL)];
      const b = el("button", "photo-btn loading");
      b.type = "button";
      const what = label || "Photo";
      b.setAttribute("aria-label", what + " from " + e.data.name + ". Open full screen.");
      const img = document.createElement("img");
      img.alt = "";
      img.decoding = "async";
      img.draggable = false;
      if (d.w && d.h) { img.width = d.w; img.height = d.h; b.style.setProperty("--ar", d.w + " / " + d.h); }
      if (d.thumb) img.src = "data:image/jpeg;base64," + b64std(d.thumb);   // checked to be a JPEG, at most 4 KB
      let full = null;
      window.OrbitAttach.get(d.secret).then((r) => {
        if (!r.inline) throw new Error("type");
        full = r.url;
        img.src = r.url;
        b.classList.remove("loading");
      }, (err) => v_attError(b, err));
      b.appendChild(img);
      b.addEventListener("click", () => { if (full) openLightbox(full, what + " from " + e.data.name); });
      return [b];
    },
    video(e) {
      const d = e.data.data;
      if (!d.secret || !window.OrbitAttach) return [attError(ATT_FAIL)];
      const box = el("div", "att-video");
      const btn = el("button", "video-poster");
      btn.type = "button";
      if (d.w && d.h) box.style.setProperty("--ar", d.w + " / " + d.h);
      if (d.thumb) {
        const img = document.createElement("img");
        img.alt = "";
        img.src = "data:image/jpeg;base64," + b64std(d.thumb);
        btn.appendChild(img);
      }
      const info = el("span", "video-info", "\u25B6 Video \u00B7 " + (d.duration_ms ? mmss(d.duration_ms) + " \u00B7 " : "") + fmtBytes(d.size));
      btn.appendChild(info);
      btn.setAttribute("aria-label", "Video from " + e.data.name + ", " + fmtBytes(d.size) + ". Tap to play.");
      const play = (autoplay) => {
        btn.disabled = true;
        window.OrbitAttach.get(d.secret, (f) => { info.textContent = "Decrypting " + Math.floor(f * 100) + "%"; }).then((r) => {
          if (!r.inline) throw new Error("type");
          const vid = document.createElement("video");
          vid.className = "chat-video";
          vid.controls = true;
          vid.playsInline = true;
          vid.setAttribute("playsinline", "");
          vid.setAttribute("aria-label", "Video from " + e.data.name);
          vid.src = r.url;
          box.replaceChildren(vid);
          if (autoplay) vid.play().catch(() => {});
        }, (err) => v_attError(box, err));
      };
      btn.addEventListener("click", () => play(true));
      box.appendChild(btn);
      if (window.OrbitAttach.peek(d.att)) play(false);   // already decrypted (a re-render)
      return [box];
    },
    file(e) {
      const d = e.data.data;
      if (!d.secret || !window.OrbitAttach) return [attError(ATT_FAIL)];
      const a = el("button", "file-card");
      a.type = "button";
      const m = /\.([A-Za-z0-9]{1,5})$/.exec(d.name || "");
      const ext = el("span", "file-card-ext", m ? m[1].toUpperCase() : "FILE");
      const info = el("span", "file-card-info");
      const sub = el("span", "file-card-size", fmtBytes(d.size) + " \u00B7 Download");
      info.append(el("span", "file-card-name", d.name), sub);
      a.setAttribute("aria-label", "Download " + d.name + ", " + fmtBytes(d.size));
      a.append(ext, info, svgPath("M12 4v11M7 10l5 5 5-5M5 20h14", 20));
      a.addEventListener("click", () => {
        a.disabled = true;
        window.OrbitAttach.get(d.secret, (f) => { sub.textContent = "Decrypting " + Math.floor(f * 100) + "%"; }).then((r) => {
          a.disabled = false;
          sub.textContent = fmtBytes(d.size) + " \u00B7 Download";
          window.OrbitAttach.download(r, d.name);   // always a download, never opened in the page
        }, (err) => { a.disabled = false; sub.textContent = (err && err.userMessage) || ATT_FAIL; });
      });
      return [a];
    },
    poll(e, v) {
      const m = e.data, d = m.data;
      const out = [];
      const head = el("div", "card-kicker");
      head.append(svgPath("M5 20V10M12 20V4M19 20v-7", 14), el("span", "", d.multi ? "Poll \u00B7 pick any" : "Poll"));
      out.push(head, el("p", "card-title", d.question));
      const total = new Set();
      for (const uids of Object.values(m.votes || {})) for (const u of uids) total.add(u);
      const max = Math.max(1, ...d.options.map((_, i) => votersOf(m, String(i)).length));
      const list = el("div", "poll-options");
      list.setAttribute("role", "group");
      list.setAttribute("aria-label", d.question);
      d.options.forEach((label, i) => {
        const uids = votersOf(m, String(i));
        const mine = !!state.me && uids.includes(state.me.uid);
        const b = el("button", "poll-opt" + (mine ? " mine" : ""));
        b.type = "button";
        b.disabled = !!d.closed;
        b.setAttribute("aria-pressed", mine ? "true" : "false");
        const bar = el("span", "poll-bar");
        bar.style.setProperty("--pct", ((uids.length / max) * 100).toFixed(1) + "%");
        const top = el("span", "poll-top");
        top.append(el("span", "poll-label", label), el("span", "poll-count", String(uids.length)));
        b.append(bar, top);
        if (uids.length) b.appendChild(el("span", "poll-who", whoText(uids)));
        b.setAttribute("aria-label", label + ", " + uids.length + (uids.length === 1 ? " vote" : " votes")
          + (uids.length ? ": " + whoText(uids) : "") + (mine ? ". Your choice." : ""));
        b.addEventListener("click", () => v.vote(m.id, i));
        list.appendChild(b);
      });
      out.push(list);
      const foot = el("div", "card-foot");
      foot.appendChild(el("span", "", total.size + (total.size === 1 ? " person voted" : " people voted")
        + (d.closed ? " \u00B7 Closed" : "")));
      if (!d.closed && state.me && m.author === state.me.uid) {
        const close = el("button", "link-btn", "Close poll");
        close.type = "button";
        close.addEventListener("click", () => v.closePoll(m.id));
        foot.appendChild(close);
      }
      out.push(foot);
      return out;
    },
    plan(e, v) {
      const m = e.data, d = m.data;
      const out = [];
      const head = el("div", "card-kicker");
      head.append(svgPath("M4 6h16v14H4zM4 10h16M8 3v4M16 3v4", 14), el("span", "", "Plan"));
      out.push(head, el("p", "card-title", d.title));
      if (d.when) {
        const dt = new Date(d.when);   // "YYYY-MM-DDTHH:MM", local to whoever reads it
        const txt = isNaN(dt) ? d.when : dt.toLocaleString([], { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
        const row = el("p", "card-line");
        row.append(svgPath("M12 7v5l3 2M12 21a9 9 0 100-18 9 9 0 000 18z", 14), el("span", "", txt));
        out.push(row);
      }
      if (d.place) {
        const row = el("p", "card-line");
        row.append(svgPath("M12 21s-7-6.2-7-11.5a7 7 0 0114 0C19 14.8 12 21 12 21zM12 12a2.5 2.5 0 100-5 2.5 2.5 0 000 5z", 14), el("span", "", d.place));
        out.push(row);
      }
      const btns = el("div", "plan-btns");
      btns.setAttribute("role", "group");
      btns.setAttribute("aria-label", "Are you in?");
      const labels = { in: "In", maybe: "Maybe", out: "Out" };
      const names = [];
      for (const c of ["in", "maybe", "out"]) {
        const uids = votersOf(m, c);
        const mine = !!state.me && uids.includes(state.me.uid);
        const b = el("button", "plan-btn " + c + (mine ? " mine" : ""));
        b.type = "button";
        b.setAttribute("aria-pressed", mine ? "true" : "false");
        b.append(el("span", "", labels[c]), el("span", "plan-n", String(uids.length)));
        b.setAttribute("aria-label", labels[c] + ", " + uids.length + (mine ? ". Your answer." : ""));
        b.addEventListener("click", () => v.vote(m.id, c));
        btns.appendChild(b);
        if (uids.length) names.push(labels[c] + ": " + whoText(uids));
      }
      out.push(btns);
      if (names.length) {
        const who = el("div", "plan-who");
        for (const n of names) who.appendChild(el("p", "", n));
        out.push(who);
      }
      return out;
    },
    dice(e) {
      const d = e.data.data;
      const box = el("div", "dice-box");
      const faces = el("div", "dice-faces");
      faces.setAttribute("aria-hidden", "true");
      const D6 = ["\u2680", "\u2681", "\u2682", "\u2683", "\u2684", "\u2685"];
      for (const r of d.result) {
        let face;
        if (d.dice === "coin") face = el("span", "die coin", r === "heads" ? "H" : "T");
        else if (d.dice === "d20") face = el("span", "die d20", String(r));
        else face = el("span", "die d6", D6[r - 1] || String(r));
        faces.appendChild(face);
      }
      const label = el("p", "dice-label", e.data.body);   // the server's own summary, e.g. "Rolled 2 dice: 3 + 5 = 8"
      box.append(faces, label);
      return [box];
    },
  };

  // a quick roll when a new dice message arrives (CSS skips it for reduced motion)
  function rollIn(entry) {
    const faces = entry.rich.querySelector(".dice-faces");
    if (!faces) return;
    faces.classList.add("rolling");
    setTimeout(() => faces.classList.remove("rolling"), 700);
  }

  // ---------- photo lightbox ----------
  const lightbox = $("lightbox");
  const lightboxImg = $("lightbox-img");
  let lightboxReturn = null;
  function openLightbox(src, label) {
    lightboxReturn = document.activeElement;
    lightboxImg.src = src;
    lightboxImg.alt = label;
    lightbox.hidden = false;
    $("lightbox-close").focus({ preventScroll: true });
  }
  function closeLightbox() {
    if (lightbox.hidden) return false;
    lightbox.hidden = true;
    lightboxImg.removeAttribute("src");
    if (lightboxReturn && lightboxReturn.focus) lightboxReturn.focus({ preventScroll: true });
    return true;
  }
  $("lightbox-close").addEventListener("click", closeLightbox);
  lightbox.addEventListener("click", (ev) => { if (ev.target === lightbox) closeLightbox(); });

  // ---------- view-once viewer ----------
  // Full screen, one look: closing it ends the view (the image is dropped and
  // can't be fetched again). Screenshots can't be blocked, and it says so.
  const vo = $("viewonce-viewer");
  const voImg = $("viewonce-img");
  let voReturn = null;
  function openViewOnce(url, entry) {
    voReturn = document.activeElement;
    closeMenu();
    voImg.alt = "View-once photo from " + entry.data.name;
    voImg.src = url;
    vo.hidden = false;
    $("viewonce-close").focus({ preventScroll: true });
  }
  function closeViewOnce() {
    if (vo.hidden) return false;
    vo.hidden = true;
    const src = voImg.getAttribute("src") || "";
    voImg.removeAttribute("src");
    if (src.startsWith("blob:")) URL.revokeObjectURL(src);   // gone from memory: one look only
    voImg.alt = "";
    if (voReturn && voReturn.focus && document.contains(voReturn)) voReturn.focus({ preventScroll: true });
    return true;
  }
  $("viewonce-close").addEventListener("click", closeViewOnce);
  voImg.addEventListener("error", () => { if (!vo.hidden) { closeViewOnce(); showStatus("That photo isn't available any more.", 3000); } });
  // leaving the app ends the view too
  document.addEventListener("visibilitychange", () => { if (document.hidden) closeViewOnce(); });

  // ---------- sheets: focus the heading, never a text field ----------
  // Opening a sheet must not pop the iPhone keyboard. showModal() would focus
  // the first focusable element (often an input), so the heading (tabindex
  // -1) gets focus instead.
  function openSheet(dialog) {
    dialog.showModal();
    const h = dialog.querySelector("h2, h1");
    if (h) {
      h.tabIndex = -1;
      h.focus({ preventScroll: true });
    } else if (document.activeElement && isField(document.activeElement)) {
      document.activeElement.blur();
    }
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
      if (ev.touches.length !== 1 || !ev.target.closest(".row") || ev.target.closest(".tools, .reactions")) return;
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
      const uids = mine[b.dataset.emoji] || [];
      b.classList.toggle("active", !!state.me && uids.includes(state.me.uid));
    }
    const o = entry.view.o;
    // Report: only in DMs, only for the other person's messages
    els.menuReport.hidden = !(o.backend.report && state.me && entry.data.author !== state.me.uid);
    els.menuCopy.hidden = !entry.data.body;   // attachments have no text to copy
    els.menuExpiry.textContent = expiresText(entry.data.expires_at - now());
    entry.li.classList.add("focused");
    o.messages.classList.add("has-focus");
    els.menuBackdrop.hidden = false;
    els.menu.hidden = false;
    const r = entry.bubble.getBoundingClientRect();
    const mw = els.menu.offsetWidth, mh = els.menu.offsetHeight;
    const vw = window.innerWidth, vh = (window.visualViewport ? window.visualViewport.height : window.innerHeight);
    let top = r.top - mh - 8;
    const topbar = document.querySelector(".topbar");
    const minTop = topbar ? topbar.getBoundingClientRect().bottom + 6 : 70;
    if (top < minTop) top = r.bottom + 8;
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
  // The header pill: up to 3 overlapping avatars (then "+N"), "ONLINE"
  // over the count. Tapping it opens the online sheet.
  function renderPresence(p) {
    els.onlineCount.textContent = String(p.count);
    els.onlineBtn.setAttribute("aria-label", "Online: " + p.count + ". Show who's online");
    const people = (p.people || p.names.map((n) => ({ uid: null, name: n }))).slice();
    // me last in the pill, so the stack shows friends first
    const meFirst = (a, b) => (state.me && a.uid === state.me.uid) - (state.me && b.uid === state.me.uid);
    // the pill shows people: Orbit Bot isn't counted there (only in the sheet)
    const stack = people.filter((x) => !x.is_bot).sort(meFirst);
    els.onlineAvatars.replaceChildren(...stack.slice(0, 3).map((x) => avatarFor(x.uid, x.name)));
    els.onlineList.replaceChildren(...people.map((person) => {
      const li = el("li");
      const isMe = state.me && person.uid === state.me.uid;
      const av = avatarFor(person.uid, person.name, "avatar big");
      av.setAttribute("aria-hidden", "true");
      if (person.uid && !isMe && window.Tailgate.openDM) {
        // tap a name to start a DM
        const b = el("button", "person");
        b.type = "button";
        b.setAttribute("aria-label", "Message " + person.name);
        b.append(av, el("span", "person-name", person.name));
        if (person.is_bot) b.append(window.Tailgate.botBadge());
        b.append(el("span", "person-hint", "Message"));
        b.addEventListener("click", () => {
          els.onlineSheet.close();
          window.Tailgate.openDM(person.uid);
        });
        li.appendChild(b);
      } else {
        const d = el("div", "person");
        d.append(av, el("span", "person-name", isMe ? person.name + " (you)" : person.name));
        if (person.is_bot) d.append(window.Tailgate.botBadge());
        li.appendChild(d);
      }
      return li;
    }));
  }
  els.onlineBtn.addEventListener("click", () => { closeMenu(); openSheet(els.onlineSheet); });
  els.onlineClose.addEventListener("click", () => els.onlineSheet.close());
  // tap outside the sheet (on the backdrop) closes it
  els.onlineSheet.addEventListener("click", (ev) => { if (ev.target === els.onlineSheet) els.onlineSheet.close(); });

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

  // Small shared surface for dms.js / files.js / stories.js (loaded after this file).
  window.Tailgate = {
    socket, state, el, now, nameOf, showStatus, emberOf, applyEmber, initials, colorFor, avatarFor, ERRORS,
    rulesOk: () => state.rulesOk, showRules: () => showRules(true),
    createChatView, closeMenu, showPane: (id) => showPane(id), openDM: null,
    openSheet, activeView: () => activeView(), closeLightbox, views,
    // Orbit Bot: a test user the admin runs. Shown with a small "bot" badge.
    isBot: (uid) => !!uid && state.bots.has(uid),
    botBadge: () => {
      const b = el("span", "bot-badge", "bot");
      b.title = "Orbit Bot, a test account the admin runs";
      return b;
    },
  };

  socket.on("hello", (h) => {
    state.me = h.me;
    state.offset = h.server_now - Date.now();
    state.lifetime = h.lifetime_ms;
    state.maxLength = h.max_length;
    state.reactionSet = h.reactions;
    state.rulesOk = h.me.rules_ok;
    state.rulesVersion = h.rules_version;
    state.version = Number.isInteger(h.version) ? h.version : 0;   // the newest changelog entry (Phase E4)
    state.calls = h.calls === true;   // a flag only; TURN details arrive during a call
    state.blocked = false;
    state.users = new Map(Object.entries(h.users));
    state.bots = new Set(Array.isArray(h.bots) ? h.bots : []);
    document.dispatchEvent(new CustomEvent("tailgate:bots"));
    for (const v of views) v.o.input.maxLength = h.max_length;
    els.nickname.maxLength = h.max_nickname;
    buildEmojiMenu();
    renderPresence(h.presence);
    startTicking();
    hideStatus();
    if (!state.rulesOk) showRules(true);
    else if (!els.rulesAgree.hidden && !els.welcome.hidden) hideRules();
    for (const v of views) v.updateSendState();
  });

  socket.on("presence", renderPresence);
  socket.on("user_updated", (u) => {
    state.users.set(u.uid, u.name);
    for (const v of views) v.renameUser(u.uid, u.name);
    document.dispatchEvent(new CustomEvent("tailgate:user", { detail: u }));
  });
  socket.on("removed", () => {
    state.blocked = true;
    showStatus("You've been removed from Orbit.");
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
    else if (closeLightbox() || closeViewOnce()) { /* closed the photo */ }
    else if (!els.welcome.hidden && els.rulesAgree.hidden) hideRules();
    else if (v && v.replyTo != null) v.cancelReply();
    else document.dispatchEvent(new CustomEvent("tailgate:escape"));
  });

  // ---------- tabs ----------
  const TITLES = { "pane-chat": "Orbit", "pane-dms": "DMs", "pane-stories": "Stories", "pane-files": "Files" };
  function showPane(paneId) {
    els.title.textContent = TITLES[paneId] || "Orbit";
    for (const t of document.querySelectorAll(".tab")) {
      const active = t.dataset.pane === paneId;
      t.classList.toggle("active", active);
      if (active) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
      $(t.dataset.pane).hidden = !active;
    }
    closeMenu();
    document.dispatchEvent(new CustomEvent("tailgate:tab", { detail: { pane: paneId } }));
  }
  for (const tab of document.querySelectorAll(".tab")) {
    tab.addEventListener("click", () => showPane(tab.dataset.pane));
  }

  // ---------- menu sheet (ui.js draws its screens) ----------
  els.settingsBtn.addEventListener("click", () => {
    els.nickname.value = state.me ? state.me.nickname : "";
    els.settingsError.hidden = true;
    document.dispatchEvent(new CustomEvent("tailgate:settings"));
    openSheet(els.settings);
  });
  // Phase E4: the nickname is saved on Done or when the field loses focus.
  // -> Promise<boolean> (true: saved or nothing to save)
  window.Tailgate.saveNickname = () => new Promise((resolve) => {
    const v = els.nickname.value;
    if (!state.me || v.trim() === (state.me.nickname || "")) { resolve(true); return; }
    socket.timeout(8000).emit("set_nickname", { nickname: v }, (err, res) => {
      if (err || !res.ok) {
        els.settingsError.textContent = "Couldn't save your nickname. Try again.";
        els.settingsError.hidden = false;
        resolve(false);
        return;
      }
      els.settingsError.hidden = true;
      state.me.nickname = res.nickname;
      state.me.name = res.name;
      els.nickname.value = res.nickname;
      document.dispatchEvent(new CustomEvent("tailgate:me"));
      resolve(true);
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
