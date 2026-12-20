// Orbit DMs tab: conversation list, one open conversation (a chat
// view that shares the group view's bubbles, composer and long-press menu),
// new-message picker, block/unblock, report, and the unread badge.
// All user text goes through textContent; nothing user-supplied reaches innerHTML.
//
// Phases E1-E3: DM text, polls, plans, votes, reactions and attachments are
// end-to-end encrypted. Messages arrive as envelopes (kind "enc"); secure.js
// decrypts and checks them (keys from devices.js) before the chat view sees
// them, and sends envelopes; attach.js encrypts and decrypts attachment
// bytes. Dice are rolled by the server ("rolled by the server").
(() => {
  "use strict";
  const T = window.Tailgate;
  const E = window.OrbitE2EE;
  const S = window.OrbitSecure;
  const D = T && T.e2ee;
  if (!T || !E || !D || !S) return;
  const { socket, el, state } = T;
  const $ = (id) => document.getElementById(id);

  const ui = {
    pane: $("pane-dms"), home: $("dm-home"), list: $("dm-list"), empty: $("dm-empty"), newBtn: $("dm-new-btn"),
    convo: $("dm-convo"), back: $("dm-back"), avatar: $("dm-avatar"), name: $("dm-name"), botBadge: $("dm-bot"), sub: $("dm-sub"),
    more: $("dm-more"), call: $("dm-call"), banner: $("dm-banner"), composer: $("dm-composer"), input: $("dm-input"),
    badge: $("dm-badge"), welcome: $("welcome"),
    newDialog: $("dm-new"), contacts: $("dm-contacts"), contactsEmpty: $("dm-contacts-empty"), newClose: $("dm-new-close"),
    options: $("dm-options"), optionsTitle: $("dm-options-title"), optionsClose: $("dm-options-close"), blockBtn: $("dm-block-btn"),
    settings: $("settings"), blockedSection: $("blocked-section"), blockedList: $("blocked-list"),
    label: $("dm-e2ee-label"), keychange: $("dm-keychange"), headLock: $("dm-head-lock"),
    verifyBtn: $("dm-verify-btn"),
  };

  const convs = new Map();   // conversation id -> { data, li, label, preview, dot, sub }
  let current = null;        // header of the open conversation: { id, other, other_name, removed, can_send }
  const me = () => (state.me ? state.me.uid : null);

  const isOpen = (convId) => !!current && current.id === convId;
  const openAndVisible = (convId) => isOpen(convId) && !ui.pane.hidden && ui.welcome.hidden && !document.hidden;

  // ---------- the conversation view ----------
  const ctxOf = (h) => (h ? { scope: "dm", id: h.id, other: h.other } : null);
  const ctx = () => ctxOf(current);
  const reply = (p) => p.then((res) => res, () => ({ ok: false, error: "encrypt_failed" }));
  const view = T.createChatView({
    messages: $("dm-messages"), scroller: $("dm-scroller"), seenRow: $("dm-seen"), typing: $("dm-typing"),
    replyBar: $("dm-reply-bar"), replyName: $("dm-reply-name"), replySnippet: $("dm-reply-snippet"),
    replyCancel: $("dm-reply-cancel"), input: ui.input, send: $("dm-send"), composer: ui.composer,
    seenMode: "dm",
    hideAuthors: true,   // only two people; your bubbles are blue
    visible: () => !!current && !ui.pane.hidden && !ui.convo.hidden && ui.welcome.hidden,
    backend: {
      // text, polls, plans, votes and reactions are all end-to-end encrypted (secure.js)
      send: (payload, cb) => { reply(chat.sendText(ctx(), payload)).then((res) => cb(null, res)); },
      react: (id, emoji, cb) => { reply(chat.react(ctx(), id, emoji)).then((res) => cb(null, res)); },
      seen: (id) => { socket.emit("dm_seen", { conv: current.id, id }); setUnread(current.id, false); },
      typing: () => socket.emit("dm_typing", { conv: current.id }),
      report: (entry) => report(entry),
      // the "+" menu: every one of these is checked as a participant on the server
      post: (payload, cb) => { reply(chat.post(ctx(), payload)).then((res) => cb(null, res)); },
      vote: (id, choice, cb) => { reply(chat.vote(ctx(), id, choice)).then((res) => cb(null, res)); },
      closePoll: (id, cb) => socket.timeout(6000).emit("dm_poll_close", { conv: current.id, id }, cb),
      viewOnce: (id, cb) => socket.timeout(6000).emit("dm_viewonce_open", { conv: current.id, id }, cb),
      // E3: attachments are uploaded as ciphertext here, then sent as an envelope naming them
      attachWhere: () => ({ conv: current.id }),
      sendAttachment: (fields, size, up) => reply(chat.sendAttachment(ctx(), fields, size, up)),
      attachReady: () => chat.sendable(ctx()).catch(() => "encrypt_failed"),
    },
    plusBtn: $("dm-attach-btn"), uploads: $("dm-uploads"),
    onSendError: (err) => {
      if (err === "user_removed" || err === "cant_message" || err === "blocked") loadConversation(current.id);
      if (err === "no_keys" || err === "no_device" || err === "devices_changed") { D.invalidate(current.id); refreshE2EE(); }
    },
    decorate: (e) => S.decorate(e),
  });
  const chat = S.createChat({ scope: "dm", view, key: "conv",
    events: { send: "dm_send", post: "dm_post", vote: "dm_vote", react: "dm_react" } });
  const enqueue = chat.enqueue;

  // =====================================================================
  // End-to-end encryption (shared with groups: secure.js)
  // =====================================================================

  // Reply quotes of encrypted messages are built here from messages this
  // device has already decrypted (the server doesn't know the reply target).
  function quoteOf(target) {
    if (!target || target.undecryptable || target.pending) return null;
    const text = S.previewOf(target);
    const body = text.length > 120 ? text.slice(0, 120).trimEnd() + "\u2026" : text;
    return { id: target.id, expired: false, author: target.author, name: target.name, body };
  }
  function fillReply(d, batch) {
    if (!d.e2ee || d.reply_to == null) return d;
    const fromBatch = batch && batch.get(d.reply_to);
    const fromView = view.msgs.get(String(d.reply_to));
    d.reply = quoteOf(fromBatch || (fromView && fromView.data)) || { id: d.reply_to, expired: true };
    return d;
  }

  // ---- the label, the header lock, the banner, key changes ----
  let keysNow = null;   // keys of the open conversation, when known
  const e2eeActive = () => !!current && !!keysNow && keysNow.id === current.id && S.labelState(keysNow, view).active;

  function renderE2EE() {
    const on = e2eeActive();
    ui.label.hidden = !on;
    ui.headLock.hidden = !on;
    const lines = current && keysNow && keysNow.id === current.id ? S.changeNotices(keysNow, () => current.other_name) : [];
    ui.keychange.textContent = lines.join("\n");
    ui.keychange.hidden = !lines.length;
    setHeader(current, true);
  }

  // Both people's active device keys, compared per PERSON with what this
  // device saw last time (keywatch.js, shared with every group): a new
  // phone, a reinstall or a removed device. The notice shows and "verified"
  // is dropped; chatting goes on.
  function checkKeyChange(c, keys) {
    const changed = S.checkKeys(c, keys);
    if (changed.length && isOpen(c.id)) {
      T.showStatus((changed.includes(me()) ? "Your security code changed." : current.other_name + "'s security code changed.")
        + " You can verify it in the conversation options.", 4000);
    }
  }

  async function refreshE2EE() {
    if (!current) return;
    const c = ctx();
    const ks = await chat.keysOf(c);
    if (!isOpen(c.id)) return;
    keysNow = ks;
    if (ks) checkKeyChange(c, ks);
    renderE2EE();
  }

  // ---- verify sheet: the same safety code as in every group you share ----
  function openVerify() {
    if (!current) return;
    S.openVerify(ctx(), current.other, current.other_name);
  }
  ui.label.addEventListener("click", openVerify);
  ui.verifyBtn.addEventListener("click", () => { ui.options.close(); openVerify(); });
  document.addEventListener("orbit:verify", () => { if (current) renderE2EE(); });

  document.addEventListener("orbit:e2ee", () => {
    if (current) loadConversation(current.id);
    refreshList();
  });
  document.addEventListener("orbit:keys", (ev) => {
    const conv = ev.detail.conv;
    if (current && !ev.detail.group && (!conv || conv === current.id)) refreshE2EE();
  });

  // ---------- list ----------
  function renderBadge() {
    let n = 0;
    for (const c of convs.values()) if (c.data.unread) n++;
    ui.badge.hidden = n === 0;
    ui.badge.textContent = n > 9 ? "9+" : String(n);
    if (T.setAppBadge) T.setAppBadge(n);
    $("tab-dms").setAttribute("aria-label", n ? "DMs, " + n + " unread" : "DMs");
  }

  function setUnread(convId, unread) {
    const c = convs.get(convId);
    if (!c || c.data.unread === unread) return;
    c.data.unread = unread;
    c.li.classList.toggle("unread", unread);
    c.dot.hidden = !unread;
    renderBadge();
  }

  function buildRow(d) {
    const li = el("li", "dm-row");
    li.dataset.id = d.id;
    const b = el("button", "dm-row-btn");
    b.type = "button";
    const av = el("span", "avatar big", T.initials(d.other_name));
    av.style.setProperty("background", T.colorFor(d.other));
    const mid = el("span", "dm-row-mid");
    const top = el("span", "dm-row-top");
    const nm = el("span", "dm-row-name", d.other_name);
    const sub = el("span", "dm-row-removed", "user removed");
    sub.hidden = !d.removed;
    top.append(nm);
    if (d.other_is_bot || T.isBot(d.other)) top.append(T.botBadge());
    top.append(sub);
    const preview = el("span", "dm-row-preview");
    mid.append(top, preview);
    const right = el("span", "dm-row-right");
    const label = el("span", "dm-row-left");
    const dot = el("span", "dot-unread");
    dot.setAttribute("aria-label", "unread");
    right.append(label, dot);
    b.append(av, mid, right);
    li.appendChild(b);
    b.addEventListener("click", () => openConversation({ id: d.id, other: d.other, other_name: d.other_name, removed: d.removed, can_send: !d.removed }));
    const entry = { data: d, li, label, preview, dot, sub, nm };
    fillRow(entry);
    return entry;
  }

  function fillRow(c) {
    const d = c.data;
    c.nm.textContent = d.other_name;
    c.sub.hidden = !d.removed;
    let body = d.last.body;
    if (d.last.kind === "enc") {
      const got = chat.cached({ id: d.id }, d.last.id);
      body = got ? S.previewOf(got) : "Encrypted message";
      if (!got && d.last.envelope) previewDecrypt(c);
    }
    c.preview.textContent = (d.last.author === me() && d.last.kind !== "system" ? "You: " : "") + body.replace(/\s+/g, " ");
    c.dot.hidden = !d.unread;
    c.li.classList.toggle("unread", !!d.unread);
    T.applyEmber(c.li, c.label, d.last.created_at, d.last.expires_at, T.now());
  }

  function previewDecrypt(c) {
    const d = c.data, last = d.last;
    if (!D.ready() || last.pending) return;
    last.pending = true;
    const c2 = { scope: "dm", id: d.id, other: d.other };
    enqueue(async () => chat.prepare(c2, { id: last.id, conv: d.id, author: last.author, kind: "enc", envelope: last.envelope,
      data: last.data, created_at: last.created_at, expires_at: last.expires_at }, await chat.keysOf(c2))).then(() => {
      if (convs.get(d.id) === c && c.data.last === last) fillRow(c);
    });
  }

  function renderList(list) {
    const seen = new Set();
    for (const d of list) {
      seen.add(d.id);
      const c = convs.get(d.id);
      if (c) { c.data = d; fillRow(c); }
      else convs.set(d.id, buildRow(d));
    }
    for (const id of [...convs.keys()]) {
      if (!seen.has(id)) { convs.get(id).li.remove(); convs.delete(id); }
    }
    // newest first (server order)
    ui.list.replaceChildren(...list.map((d) => convs.get(d.id).li));
    ui.empty.hidden = convs.size > 0;
    if (current && convs.has(current.id) && openAndVisible(current.id)) setUnread(current.id, false);
    renderBadge();
  }

  let listTimer = null;
  function refreshList() {
    clearTimeout(listTimer);
    listTimer = setTimeout(() => {
      socket.emit("dm_list", (res) => { if (res && res.ok) renderList(res.conversations); });
    }, 50);
  }

  // ---------- opening a conversation ----------
  function setHeader(h, fromE2EE) {
    if (!h) return;
    if (!current || current.id !== h.id) { view.setFuse(null); keysNow = null; }   // a short fuse belongs to one conversation
    current = h;
    ui.name.textContent = h.other_name;
    ui.botBadge.hidden = !(h.other_is_bot || T.isBot(h.other));
    ui.avatar.textContent = T.initials(h.other_name);
    ui.avatar.style.setProperty("background", T.colorFor(h.other));
    let banner = "";
    if (h.removed) banner = h.other_name + " was removed from Orbit. You can still read this conversation, but you can't reply.";
    else if (!h.can_send) banner = "You can't message " + h.other_name + " right now.";
    ui.sub.textContent = h.removed ? "user removed" : "";
    // encryption notes don't hide the composer ("+" items still work)
    let note = "";
    if (!banner) {
      if (D.status === "too_many") note = "This device can't send encrypted messages: you already have " + D.max + " devices. Remove one in the menu, under Encryption devices.";
      else if (D.status === "error") note = "Encryption keys aren't set up on this device. Reopen Orbit to try again.";
      else if (keysNow && keysNow.id === h.id && S.labelState(keysNow, view).missing.includes(h.other)) note = h.other_name + " hasn't set up encryption yet; messages can't be sent until they open the latest Orbit.";
      // all their devices are out of daily keys (Phase E3.5): sending still
      // works, they just won't get it; the label stays
      else if (keysNow && keysNow.id === h.id && S.staleUsers(keysNow).includes(h.other)) note = h.other_name + " hasn't opened Orbit in a while, so they won't see new messages until they do.";
    }
    view.keepBottom(() => { ui.banner.textContent = banner || note; ui.banner.hidden = !(banner || note); });
    ui.composer.hidden = !!banner;
    view.canSend = !banner;
    // the phone button: only where you could message them (never across a
    // block). It stays visible when calls are switched off on the server;
    // tapping it then says so (calls.js).
    ui.call.hidden = !!banner || !T.startCall || !ui.botBadge.hidden;   // Orbit Bot takes no calls
    if (banner) view.setFuse(null);
    view.updateSendState();
    if (!fromE2EE) { ui.label.hidden = !e2eeActive(); ui.headLock.hidden = ui.label.hidden; }
  }

  function showConvo(on) {
    ui.convo.hidden = !on;
    ui.home.hidden = on;
  }

  function openConversation(h) {
    if (!current || current.id !== h.id) {
      view.cancelReply();
      view.clearTypers();
      view.clearInput();
      view.replaceAll([]);
      view.seenUpto = null;
      view.lastSeenSent = null;
    }
    setHeader(h);
    showConvo(true);
    loadConversation(h.id);
  }

  function loadConversation(convId) {
    socket.timeout(8000).emit("dm_history", { conv: convId }, (err, res) => {
      if (!current || current.id !== convId) return;
      if (err) { T.showStatus("Couldn't load the conversation. Check your connection.", 3000); return; }
      if (!res.ok) {
        T.showStatus(T.ERRORS[res.error] || "That conversation isn't available.", 3000);
        closeConversation();
        return;
      }
      setHeader(res.conversation);
      enqueue(async () => {
        const c = ctxOf(res.conversation);
        const keys = await chat.keysOf(c);
        const shown = [];
        for (const m of res.messages) shown.push(await chat.prepare(c, m, keys));
        if (!current || current.id !== convId) return;
        const batch = new Map(shown.map((d) => [d.id, d]));
        for (const d of shown) fillReply(d, batch);
        view.seenUpto = res.seen_upto;
        view.replaceAll(shown);
        view.maybeMarkSeen();
        requestAnimationFrame(view.maybeMarkSeen);
        await refreshE2EE();
      });
    });
  }

  function closeConversation() {
    T.closeMenu();
    current = null;
    keysNow = null;
    ui.label.hidden = true;
    ui.headLock.hidden = true;
    ui.keychange.hidden = true;
    view.cancelReply();
    view.clearTypers();
    view.replaceAll([]);
    showConvo(false);
    refreshList();
  }

  // Start (or reopen) a DM with someone: from the picker or the online list.
  function openDM(uid) {
    if (!T.rulesOk()) { T.showRules(); return; }
    T.showPane("pane-dms");
    socket.timeout(8000).emit("dm_open", { uid }, (err, res) => {
      if (err) { T.showStatus("Couldn't start that conversation. Check your connection.", 3000); return; }
      if (!res.ok) {
        const msg = {
          you_blocked: "You've blocked " + T.nameOf(uid) + ". Unblock them in the menu first.",
          not_allowed: "That person isn't on the guest list.",
          self: "That's you!",
        }[res.error] || "Couldn't start that conversation.";
        T.showStatus(msg, 3500);
        return;
      }
      openConversation(res.conversation);
    });
  }
  T.openDM = openDM;
  T.currentDM = () => current;
  ui.call.addEventListener("click", () => { if (current && T.startCall) T.startCall(current); });

  // ---------- new message picker ----------
  ui.newBtn.addEventListener("click", () => {
    if (!T.rulesOk()) { T.showRules(); return; }
    ui.contacts.replaceChildren(el("li", "muted small", "Loading…"));
    ui.contactsEmpty.hidden = true;
    T.openSheet(ui.newDialog);
    socket.timeout(8000).emit("dm_contacts", (err, res) => {
      ui.contacts.replaceChildren();
      if (err || !res.ok) { ui.contacts.appendChild(el("li", "muted small", "Couldn't load the guest list.")); return; }
      ui.contactsEmpty.hidden = res.users.length > 0;
      for (const u of res.users) {
        const li = el("li");
        const b = el("button", "contact");
        b.type = "button";
        const av = el("span", "avatar big", T.initials(u.name));
        av.style.setProperty("background", T.colorFor(u.uid));
        const txt = el("span", "contact-text");
        txt.append(el("span", "contact-name", u.name));
        if (u.is_bot) txt.append(T.botBadge());
        b.append(av, txt);
        if (u.online) b.appendChild(el("span", "contact-online", "online"));
        b.addEventListener("click", () => { ui.newDialog.close(); openDM(u.uid); });
        li.appendChild(b);
        ui.contacts.appendChild(li);
      }
    });
  });
  ui.newClose.addEventListener("click", () => ui.newDialog.close());

  // ---------- block / unblock ----------
  ui.more.addEventListener("click", () => {
    if (!current) return;
    ui.optionsTitle.textContent = current.other_name;
    ui.blockBtn.textContent = "Block " + current.other_name;
    T.openSheet(ui.options);
  });
  ui.optionsClose.addEventListener("click", () => ui.options.close());
  ui.blockBtn.addEventListener("click", () => {
    if (!current) return;
    const h = current;
    socket.timeout(8000).emit("dm_block", { uid: h.other }, (err, res) => {
      ui.options.close();
      if (err || !res.ok) { T.showStatus("Couldn't block. Try again.", 3000); return; }
      hideConversation(h.id);
      T.showStatus("Blocked " + h.other_name + ".", 2500);
    });
  });

  function hideConversation(convId) {
    const c = convs.get(convId);
    if (c) { c.li.remove(); convs.delete(convId); }
    ui.empty.hidden = convs.size > 0;
    renderBadge();
    if (isOpen(convId)) closeConversation();
  }

  document.addEventListener("tailgate:settings", () => {
    socket.emit("dm_blocks", (res) => {
      if (!res || !res.ok) return;
      ui.blockedSection.hidden = res.users.length === 0;
      ui.blockedList.replaceChildren(...res.users.map((u) => {
        const li = el("li");
        const b = el("button", "btn ghost small-btn", "Unblock");
        b.type = "button";
        b.addEventListener("click", () => {
          b.disabled = true;
          socket.emit("dm_unblock", { uid: u.uid }, (r) => {
            if (r && r.ok) {
              li.remove();
              ui.blockedSection.hidden = ui.blockedList.children.length === 0;
              refreshList();
            } else {
              b.disabled = false;
            }
          });
        });
        li.append(el("span", "", u.name), b);
        return li;
      }));
    });
  });

  // ---------- report ----------
  function report(entry) {
    if (!current) return;
    if (entry.data.undecryptable) { T.showStatus("A message that couldn't be decrypted can't be reported.", 3000); return; }
    const enc = !!entry.data.e2ee;
    const key = S.reportKey(entry.data);
    const ok = window.confirm(key
      ? "Report this attachment to the admin? It's end-to-end encrypted, so your phone gives the admin the key to THIS ONE attachment (nothing else), so they can open it, marked as provided by you, with who sent it and when. Nothing else from this conversation."
      : enc
      ? "Report this message to the admin? It's end-to-end encrypted, so your phone sends them a decrypted copy of this one message, marked as provided by you, with who sent it and when. Nothing else from this conversation."
      : "Report this message to the admin? They'll see this one message, who sent it and when. Nothing else from this conversation.");
    if (!ok) return;
    const data = { conv: current.id, id: entry.data.id };
    if (enc) data.copy = S.reportCopy(entry.data);
    if (key) data.att_key = key;
    socket.timeout(8000).emit("dm_report", data, (err, res) => {
      if (err || !res.ok) T.showStatus(res && T.ERRORS[res.error] ? T.ERRORS[res.error] : "Couldn't report that.", 3000);
      else T.showStatus("Reported to the admin.", 2500);
    });
  }

  // ---------- navigation ----------
  ui.back.addEventListener("click", closeConversation);
  document.addEventListener("tailgate:escape", () => { if (current && !ui.pane.hidden) closeConversation(); });
  document.addEventListener("tailgate:tab", (ev) => {
    if (ev.detail.pane !== "pane-dms") return;
    refreshList();
    if (current) { view.scrollToBottom(); view.maybeMarkSeen(); }
  });

  // ---------- live events (only ever sent to this conversation's room) ----------
  socket.on("hello", () => {
    refreshList();
    if (current) loadConversation(current.id);   // reconnect: catch up
  });

  socket.on("dm_message", (raw) => enqueue(async () => {
    const c0 = isOpen(raw.conv) ? ctx() : { scope: "dm", id: raw.conv, other: raw.author === me() ? null : raw.author };
    const m = fillReply(await chat.prepare(c0, raw, await chat.keysOf(c0)));
    const mine = m.author === me();
    if (isOpen(m.conv)) {
      view.clearTyper(m.author);
      view.add(m, { forceScroll: mine, live: true });
      renderE2EE();
    }
    const c = convs.get(m.conv);
    if (!c) { refreshList(); return; }
    c.data.last = { id: m.id, author: m.author, body: S.previewOf(m).slice(0, 120), kind: raw.kind === "enc" ? "text" : m.kind, created_at: m.created_at, expires_at: m.expires_at };
    // a call log line is only "unread" when it's a missed call
    const counts = m.kind !== "system" || (m.data && m.data.call === "missed");
    c.data.unread = c.data.unread || (!mine && counts && !openAndVisible(m.conv));
    fillRow(c);
    ui.list.prepend(c.li);
    renderBadge();
  }));
  socket.on("dm_removed", (p) => enqueue(() => {
    if (isOpen(p.conv)) { view.remove(p.ids, true); renderE2EE(); }
    chat.forget({ id: p.conv }, p.ids);
    refreshList();
  }));
  // one person's new encrypted vote or reaction: decrypted and re-tallied here
  socket.on("dm_extra", (p) => { if (isOpen(p.conv)) chat.onExtra(ctx(), p); });
  // a poll was closed (a server flag): keep what was decrypted, mark it closed
  socket.on("dm_message_data", (p) => enqueue(() => {
    if (!isOpen(p.conv)) return;
    const e = view.msgs.get(String(p.id));
    if (e && e.data.e2ee) view.setData(p.id, Object.assign({}, e.data.data, { closed: !!(p.data && p.data.closed) }));
    else view.setData(p.id, p.data);
  }));
  socket.on("dm_viewonce_opened", (p) => { if (isOpen(p.conv)) view.setOpened(p.id, p.opened); });
  socket.on("dm_typing", (t) => { if (isOpen(t.conv)) view.setTyper(t.uid, t.name); });
  socket.on("dm_seen", (s) => {
    if (s.uid === me()) { setUnread(s.conv, false); return; }   // read on another of my devices
    if (isOpen(s.conv)) { view.seenUpto = s.id; view.renderSeen(); }
  });
  socket.on("dm_user_removed", (p) => {
    if (isOpen(p.conv)) loadConversation(p.conv);
    refreshList();
  });
  socket.on("dm_hidden", (p) => hideConversation(p.conv));
  socket.on("dm_conv_removed", (p) => {
    if (isOpen(p.conv) && view.msgs.size === 0) {
      closeConversation();
    } else {
      refreshList();
    }
  });

  document.addEventListener("tailgate:user", (ev) => {
    const u = ev.detail;
    for (const c of convs.values()) if (c.data.other === u.uid) { c.data.other_name = u.name; fillRow(c); }
    if (current && current.other === u.uid) setHeader(Object.assign({}, current, { other_name: u.name }));
  });

  document.addEventListener("tailgate:tick", (ev) => {
    const t = ev.detail.now;
    let stale = false;
    for (const c of convs.values()) {
      if (c.data.last.expires_at <= t) stale = true;
      else T.applyEmber(c.li, c.label, c.data.last.created_at, c.data.last.expires_at, t);
    }
    if (stale) refreshList();
  });
})();
