// Orbit DMs tab: conversation list, one open conversation (a chat
// view that shares the group view's bubbles, composer and long-press menu),
// new-message picker, block/unblock, report, and the unread badge.
// All user text goes through textContent; nothing user-supplied reaches innerHTML.
(() => {
  "use strict";
  const T = window.Tailgate;
  if (!T) return;
  const { socket, el, state } = T;
  const $ = (id) => document.getElementById(id);

  const ui = {
    pane: $("pane-dms"), home: $("dm-home"), list: $("dm-list"), empty: $("dm-empty"), newBtn: $("dm-new-btn"),
    convo: $("dm-convo"), back: $("dm-back"), avatar: $("dm-avatar"), name: $("dm-name"), sub: $("dm-sub"),
    more: $("dm-more"), call: $("dm-call"), banner: $("dm-banner"), composer: $("dm-composer"), input: $("dm-input"),
    badge: $("dm-badge"), welcome: $("welcome"),
    newDialog: $("dm-new"), contacts: $("dm-contacts"), contactsEmpty: $("dm-contacts-empty"), newClose: $("dm-new-close"),
    options: $("dm-options"), optionsTitle: $("dm-options-title"), optionsClose: $("dm-options-close"), blockBtn: $("dm-block-btn"),
    settings: $("settings"), blockedSection: $("blocked-section"), blockedList: $("blocked-list"),
  };

  const convs = new Map();   // conversation id -> { data, li, label, preview, dot, sub }
  let current = null;        // header of the open conversation: { id, other, other_name, removed, can_send }
  const me = () => (state.me ? state.me.uid : null);

  const isOpen = (convId) => !!current && current.id === convId;
  const openAndVisible = (convId) => isOpen(convId) && !ui.pane.hidden && ui.welcome.hidden && !document.hidden;

  // ---------- the conversation view ----------
  const view = T.createChatView({
    messages: $("dm-messages"), scroller: $("dm-scroller"), seenRow: $("dm-seen"), typing: $("dm-typing"),
    replyBar: $("dm-reply-bar"), replyName: $("dm-reply-name"), replySnippet: $("dm-reply-snippet"),
    replyCancel: $("dm-reply-cancel"), input: ui.input, send: $("dm-send"), composer: ui.composer,
    seenMode: "dm",
    hideAuthors: true,   // only two people; your bubbles are blue
    visible: () => !!current && !ui.pane.hidden && !ui.convo.hidden && ui.welcome.hidden,
    backend: {
      send: (payload, cb) => socket.timeout(8000).emit("dm_send", Object.assign({ conv: current.id }, payload), cb),
      react: (id, emoji, cb) => socket.timeout(6000).emit("dm_react", { conv: current.id, id, emoji }, cb),
      seen: (id) => { socket.emit("dm_seen", { conv: current.id, id }); setUnread(current.id, false); },
      typing: () => socket.emit("dm_typing", { conv: current.id }),
      report: (entry) => report(entry),
      // the "+" menu: every one of these is checked as a participant on the server
      post: (payload, cb) => socket.timeout(8000).emit("dm_post", Object.assign({ conv: current.id }, payload), cb),
      vote: (id, choice, cb) => socket.timeout(6000).emit("dm_vote", { conv: current.id, id, choice }, cb),
      closePoll: (id, cb) => socket.timeout(6000).emit("dm_poll_close", { conv: current.id, id }, cb),
      viewOnce: (id, cb) => socket.timeout(6000).emit("dm_viewonce_open", { conv: current.id, id }, cb),
      attachHeaders: () => ({ "X-Conv": current.id }),
    },
    plusBtn: $("dm-attach-btn"), uploads: $("dm-uploads"),
    onSendError: (err) => {
      if (err === "user_removed" || err === "cant_message" || err === "blocked") loadConversation(current.id);
    },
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
    top.append(nm, sub);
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
    c.preview.textContent = (d.last.author === me() && d.last.kind !== "system" ? "You: " : "") + d.last.body.replace(/\s+/g, " ");
    c.dot.hidden = !d.unread;
    c.li.classList.toggle("unread", !!d.unread);
    T.applyEmber(c.li, c.label, d.last.created_at, d.last.expires_at, T.now());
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
  function setHeader(h) {
    if (!current || current.id !== h.id) view.setFuse(null);   // a short fuse belongs to one conversation
    current = h;
    ui.name.textContent = h.other_name;
    ui.avatar.textContent = T.initials(h.other_name);
    ui.avatar.style.setProperty("background", T.colorFor(h.other));
    let banner = "";
    if (h.removed) banner = h.other_name + " was removed from Orbit. You can still read this conversation, but you can't reply.";
    else if (!h.can_send) banner = "You can't message " + h.other_name + " right now.";
    ui.sub.textContent = h.removed ? "user removed" : "";
    ui.banner.textContent = banner;
    ui.banner.hidden = !banner;
    ui.composer.hidden = !!banner;
    view.canSend = !banner;
    // the phone button: only where you could message them (never across a block)
    ui.call.hidden = !!banner || !state.calls || !T.startCall;
    if (banner) view.setFuse(null);
    view.updateSendState();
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
      view.seenUpto = res.seen_upto;
      view.replaceAll(res.messages);
      view.maybeMarkSeen();
      requestAnimationFrame(view.maybeMarkSeen);
    });
  }

  function closeConversation() {
    T.closeMenu();
    current = null;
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
    const ok = window.confirm("Report this message to the admin? They'll see this one message, who sent it and when. Nothing else from this conversation.");
    if (!ok) return;
    socket.timeout(8000).emit("dm_report", { conv: current.id, id: entry.data.id }, (err, res) => {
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

  socket.on("dm_message", (m) => {
    const mine = m.author === me();
    if (isOpen(m.conv)) {
      view.clearTyper(m.author);
      view.add(m, { forceScroll: mine, live: true });
    }
    const c = convs.get(m.conv);
    if (!c) { refreshList(); return; }
    c.data.last = { id: m.id, author: m.author, body: m.body.slice(0, 120), kind: m.kind, created_at: m.created_at, expires_at: m.expires_at };
    // a call log line is only "unread" when it's a missed call
    const counts = m.kind !== "system" || (m.data && m.data.call === "missed");
    c.data.unread = c.data.unread || (!mine && counts && !openAndVisible(m.conv));
    fillRow(c);
    ui.list.prepend(c.li);
    renderBadge();
  });
  socket.on("dm_removed", (p) => {
    if (isOpen(p.conv)) view.remove(p.ids, true);
    refreshList();
  });
  socket.on("dm_reactions", (p) => { if (isOpen(p.conv)) view.setReactions(p.id, p.reactions); });
  socket.on("dm_votes", (p) => { if (isOpen(p.conv)) view.setVotes(p.id, p.votes); });
  socket.on("dm_message_data", (p) => { if (isOpen(p.conv)) view.setData(p.id, p.data); });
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
