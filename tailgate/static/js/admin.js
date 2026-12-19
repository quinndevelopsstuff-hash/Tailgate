/* Tailgate admin page. User text is rendered with textContent only. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const statusEl = $("admin-status");
  const allowEl = $("allowlist");
  const msgsEl = $("admin-messages");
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
        if (!confirm("Remove " + u.login + " from Tailgate? They'll be disconnected now.")) return;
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

  function renderMessages(state) {
    if (!state.messages.length) return empty(msgsEl, "No live messages.");
    const rows = state.messages.slice().reverse();  // newest first
    msgsEl.replaceChildren(...rows.map((m) => {
      const li = el("li");
      const body = el("div", "grow");
      body.append(el("div", "sub", m.name + " · " + fmtTime(m.created_at)), el("div", "text", m.body));
      const btn = el("button", "btn danger", "Delete");
      btn.type = "button";
      btn.addEventListener("click", () => {
        btn.disabled = true;
        call("admin_delete", { id: m.id }, "Message deleted");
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
      renderMessages(res);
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
  socket.on("messages_removed", refresh);
  socket.on("presence", refresh);
  socket.on("connect_error", (e) => status("Connection problem: " + (e && e.message)));
  socket.on("disconnect", () => status("Disconnected. Reconnecting…"));
})();
