/* Tailgate admin page. User text is rendered with textContent only. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const statusEl = $("admin-status");
  const allowEl = $("allowlist");
  const addForm = $("add-form");
  const addInput = $("add-login");

  let statusTimer = null;
  function status(text, ms) {
    clearTimeout(statusTimer);
    statusEl.textContent = text;
    statusEl.hidden = false;
    if (ms) statusTimer = setTimeout(() => { statusEl.hidden = true; }, ms);
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function empty(listEl, text) {
    listEl.replaceChildren(el("li", "empty", text));
  }

  function renderAllowlist(state) {
    $("admin-login").textContent = state.admin;
    if (!state.allowlist.length) return empty(allowEl, "Nobody yet. Add a login below.");
    allowEl.replaceChildren(...state.allowlist.map((u) => {
      const li = el("li");
      const dot = el("span", "dot" + (u.online ? " on" : ""));
      dot.title = u.online ? "online" : "offline";
      const name = el("div", "grow");
      name.append(el("code", "", u.login));
      const btn = el("button", "btn danger", "Remove");
      btn.type = "button";
      btn.addEventListener("click", () => {
        if (!confirm("Remove " + u.login + " from Orbit? They'll be disconnected now.")) return;
        btn.disabled = true;
        call("admin_remove_user", { login: u.login }, "Removed " + u.login);
      });
      li.append(dot, name, btn);
      return li;
    }));
  }

  function fmtTime(ms) {
    return new Date(ms).toLocaleString([], { weekday: "short", hour: "numeric", minute: "2-digit" });
  }

  // E3: the reporter's phone gave the key to this ONE attachment; the server
  // decrypts it only for this page.
  function attachmentLink(a) {
    const wrap = el("div", "sub provided");
    const link = el("a", "", "Open the reported " + a.kind + " (" + fmtSize(a.size) + ")");
    link.href = a.url;
    link.target = "_blank";
    link.rel = "noopener";
    wrap.append(link, document.createTextNode(" · key provided by the reporter"));
    return wrap;
  }

  function renderReports(state) {
    const listEl = $("admin-reports");
    const reports = state.reports || [];
    if (!reports.length) return empty(listEl, "No reports.");
    listEl.replaceChildren(...reports.map((r) => {
      const li = el("li");
      const body = el("div", "grow");
      body.append(
        el("div", "sub", (r.source === "group" ? "Group message" : "DM") + " from " + r.sender_name + " (" + r.sender + ") · sent " + fmtTime(r.message_created_at)),
        ...(r.reporter_provided ? [el("div", "sub provided", "Provided by the reporter: this DM is end-to-end encrypted, so the server can't confirm this text")] : []),
        el("div", "text", r.body),
        ...(r.attachment ? [attachmentLink(r.attachment)] : []),
        el("div", "sub", "Reported by " + r.reporter_name + " · " + fmtTime(r.created_at) + (r.message_alive ? "" : " · message already gone")),
      );
      const actions = el("div", "stack");
      if (r.message_alive) {
        const del = el("button", "btn danger", "Delete message");
        del.type = "button";
        del.addEventListener("click", () => {
          if (!confirm(r.source === "group" ? "Delete this message from the group for everyone?" : "Delete this message from the DM for both people?")) return;
          del.disabled = true;
          call("admin_report_delete_message", { id: r.id }, "Message deleted");
        });
        actions.appendChild(del);
      }
      const dismiss = el("button", "btn ghost", "Dismiss");
      dismiss.type = "button";
      dismiss.addEventListener("click", () => { dismiss.disabled = true; call("admin_report_dismiss", { id: r.id }, "Report dismissed"); });
      actions.appendChild(dismiss);
      li.append(body, actions);
      return li;
    }));
  }

  function fmtSize(n) {
    const MB = 1024 * 1024, GB = MB * 1024;
    if (n >= GB) return (n / GB).toFixed(1).replace(/\.0$/, "") + " GB";
    if (n >= MB) return (n / MB).toFixed(1).replace(/\.0$/, "") + " MB";
    return Math.max(1, Math.round(n / 1024)) + " KB";
  }

  function renderUploads(state) {
    const errEl = $("uploads-error");
    errEl.hidden = state.uploads_enabled;
    errEl.textContent = state.uploads_enabled ? "" : "Uploads are off: " + (state.uploads_error || "upload folder unavailable");

    const people = (n) => (n === 1 ? "1 person" : n + " people");
    const filesEl = $("admin-files");
    if (!state.files.length) empty(filesEl, "No live files.");
    else filesEl.replaceChildren(...state.files.map((f) => {
      const li = el("li");
      const body = el("div", "grow");
      // end-to-end encrypted: the name and contents aren't visible here
      body.append(el("div", "sub", f.owner_name + " · " + fmtTime(f.created_at) + " · " + fmtSize(f.size)),
        el("div", "text", "Encrypted file · shared with " + people(f.audience)));
      const btn = el("button", "btn danger", "Delete");
      btn.type = "button";
      btn.addEventListener("click", () => {
        if (!confirm("Delete this file for everyone?")) return;
        btn.disabled = true;
        call("file_delete", { id: f.id }, "File deleted");
      });
      li.append(body, btn);
      return li;
    }));

    const storiesEl = $("admin-stories");
    if (!state.stories.length) empty(storiesEl, "No live stories.");
    else storiesEl.replaceChildren(...state.stories.slice().reverse().map((s) => {
      const li = el("li");
      const body = el("div", "grow");
      const kind = (s.kind === "video" ? "Encrypted video" : "Encrypted photo") + " · shared with " + people(s.audience);
      body.append(el("div", "sub", s.owner_name + " · " + fmtTime(s.created_at) + " · " + fmtSize(s.size)), el("div", "text", kind));
      const btn = el("button", "btn danger", "Delete");
      btn.type = "button";
      btn.addEventListener("click", () => {
        if (!confirm("Delete this story?")) return;
        btn.disabled = true;
        call("story_delete", { id: s.id }, "Story deleted");
      });
      li.append(body, btn);
      return li;
    }));
  }

  const socket = io({ reconnectionDelayMax: 10000 });

  function refresh() {
    socket.timeout(8000).emit("admin_state", (err, res) => {
      if (err || !res.ok) return status("Couldn't load admin data.");
      renderAllowlist(res);
      renderUploads(res);
      renderReports(res);
    });
  }

  function call(event, payload, okText) {
    socket.timeout(8000).emit(event, payload, (err, res) => {
      if (err) status("No response. Check the connection.", 4000);
      else if (!res.ok) status("Failed: " + res.error, 4000);
      else status(okText, 2500);
      refresh();
    });
  }

  addForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const login = addInput.value.trim();
    if (!login) return;
    call("admin_add_user", { login }, "Added " + login);
    addInput.value = "";
  });

  socket.on("hello", () => { statusEl.hidden = true; refresh(); });
  socket.on("message", refresh);
  socket.on("presence", refresh);
  socket.on("reports_changed", refresh);
  for (const ev of ["file_added", "files_removed", "story_added", "stories_removed"]) socket.on(ev, refresh);
  socket.on("connect_error", (e) => status("Connection problem: " + (e && e.message)));
  socket.on("disconnect", () => status("Disconnected. Reconnecting…"));
})();
