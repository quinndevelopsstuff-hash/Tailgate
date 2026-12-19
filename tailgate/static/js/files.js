// Tailgate Files tab. All user text (file names, display names) goes through
// textContent; nothing user-supplied is ever put into innerHTML.
(() => {
  "use strict";
  const T = window.Tailgate;
  if (!T) return;
  const { socket, el } = T;
  const $ = (id) => document.getElementById(id);

  const GB = 1024 * 1024 * 1024;
  const MB = 1024 * 1024;

  const ui = {
    list: $("files-list"), empty: $("files-empty"), uploads: $("files-uploads"),
    input: $("files-input"), button: $("files-upload-btn"),
    quotaText: $("files-quota-text"), quotaBar: $("files-quota-bar"), meter: $("files-meter"),
  };

  const files = new Map();     // id -> { data, li, label }
  let limits = null;
  const queue = [];            // files waiting to upload (one at a time: kind to the Pi)
  let busy = false;

  function fmtSize(n) {
    if (n >= GB) return trim((n / GB).toFixed(n >= 10 * GB ? 0 : 1)) + " GB";
    if (n >= MB) return trim((n / MB).toFixed(n >= 10 * MB ? 0 : 1)) + " MB";
    if (n >= 1024) return Math.max(1, Math.round(n / 1024)) + " KB";
    return n + " B";
  }
  const trim = (s) => s.replace(/\.0$/, "");
  // "0.4" (GB); small amounts read better in MB: "12 MB"
  const gb = (n) => trim((n / GB).toFixed(1));
  const used = (n, quota) => (n > 0 && n < 0.1 * GB ? fmtSize(n) + " / " + gb(quota) + " GB" : gb(n) + " / " + gb(quota) + " GB");
  T.usedText = used;
  T.fmtSize = fmtSize;
  T.gb = gb;

  // ---------- quota meter ----------
  function renderQuota() {
    if (!limits) return;
    const used = limits.files_used, quota = limits.files_quota;
    ui.quotaText.textContent = T.usedText(used, quota) + " used";
    const pct = quota ? Math.min(100, (used / quota) * 100) : 0;
    ui.quotaBar.style.setProperty("width", pct.toFixed(1) + "%");
    ui.meter.setAttribute("aria-valuenow", String(Math.round(pct)));
    ui.meter.classList.toggle("full", pct >= 90);
    ui.button.disabled = !limits.enabled;
    ui.button.title = limits.enabled ? "" : "Uploads are off on the server";
  }

  // ---------- list ----------
  const canDelete = (f) => !!T.state.me && (f.owner === T.state.me.login || T.state.me.is_admin);

  function buildRow(f) {
    const li = el("li", "file-row");
    li.dataset.id = String(f.id);

    const thumb = el("div", "file-thumb");
    if (f.preview) {
      const img = document.createElement("img");
      img.loading = "lazy";
      img.decoding = "async";
      img.alt = "";
      img.src = "/files/" + f.id + "/preview";
      img.draggable = false;
      thumb.appendChild(img);
    } else {
      thumb.appendChild(el("span", "file-ext", extOf(f.name)));
    }

    const info = el("div", "file-info");
    info.appendChild(el("div", "file-name", f.name));
    const meta = el("div", "file-meta");
    meta.appendChild(el("span", "", fmtSize(f.size)));
    meta.appendChild(el("span", "sep", "·"));
    meta.appendChild(el("span", "", T.state.me && f.owner === T.state.me.login ? "You" : f.owner_name));
    meta.appendChild(el("span", "sep", "·"));
    const label = el("span", "file-left");
    meta.appendChild(label);
    info.appendChild(meta);

    const actions = el("div", "file-actions");
    const dl = el("a", "icon-btn");
    dl.href = "/files/" + f.id + "/download";
    dl.setAttribute("download", "");
    dl.setAttribute("aria-label", "Download");
    dl.appendChild(icon("M12 4v11M7 10l5 5 5-5M5 20h14"));
    actions.appendChild(dl);
    if (canDelete(f)) {
      const del = el("button", "icon-btn danger");
      del.type = "button";
      del.setAttribute("aria-label", "Delete");
      del.appendChild(icon("M5 7h14M10 7V5h4v2M7 7l1 13h8l1-13"));
      del.addEventListener("click", () => removeFile(f));
      actions.appendChild(del);
    }

    li.append(thumb, info, actions);
    return { data: f, li, label };
  }

  function extOf(name) {
    const m = /\.([A-Za-z0-9]{1,5})$/.exec(name || "");
    return m ? m[1].toUpperCase() : "FILE";
  }

  function icon(d) {
    // static path data only; never user text
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "20"); svg.setAttribute("height", "20");
    svg.setAttribute("aria-hidden", "true");
    const p = document.createElementNS(ns, "path");
    p.setAttribute("d", d);
    p.setAttribute("fill", "none"); p.setAttribute("stroke", "currentColor");
    p.setAttribute("stroke-width", "2"); p.setAttribute("stroke-linecap", "round"); p.setAttribute("stroke-linejoin", "round");
    svg.appendChild(p);
    return svg;
  }

  function addFile(f) {
    if (files.has(f.id)) return;
    const entry = buildRow(f);
    files.set(f.id, entry);
    // newest first
    let before = null;
    for (const node of ui.list.children) {
      const other = files.get(Number(node.dataset.id));
      if (other && other.data.created_at < f.created_at) { before = node; break; }
    }
    ui.list.insertBefore(entry.li, before);
    T.applyEmber(entry.li, entry.label, f.created_at, f.expires_at, T.now());
    renderEmpty();
  }

  function dropFiles(ids) {
    for (const id of ids) {
      const e = files.get(id);
      if (!e) continue;
      e.li.remove();
      files.delete(id);
    }
    renderEmpty();
  }

  function renderEmpty() { ui.empty.hidden = files.size > 0; }

  function removeFile(f) {
    if (!window.confirm("Delete \u201C" + f.name + "\u201D for everyone?")) return;
    socket.emit("file_delete", { id: f.id }, (res) => {
      if (!res || !res.ok) T.showStatus("Couldn't delete that file.", 3000);
      else refreshLimits();
    });
  }

  function load() {
    socket.emit("files_state", (res) => {
      if (!res || !res.ok) return;
      dropFiles([...files.keys()]);
      for (const f of res.files) addFile(f);
      limits = res.limits;
      renderQuota();
      document.dispatchEvent(new CustomEvent("tailgate:limits", { detail: limits }));
    });
  }
  function refreshLimits() { load(); }

  // ---------- uploads ----------
  ui.button.addEventListener("click", () => {
    if (!T.rulesOk()) { T.showRules(); return; }
    ui.input.click();
  });
  ui.input.addEventListener("change", () => {
    for (const file of ui.input.files) enqueue(file);
    ui.input.value = "";
  });

  function enqueue(file) {
    const row = uploadRow(file.name, file.size);
    queue.push({ file, row });
    pump();
  }

  function uploadRow(name, size) {
    const box = el("div", "upload");
    const top = el("div", "upload-top");
    const nm = el("span", "upload-name", name);
    const pct = el("span", "upload-pct", "Waiting…");
    const cancel = el("button", "upload-cancel", "Cancel");
    cancel.type = "button";
    top.append(nm, pct, cancel);
    const bar = el("div", "meter small");
    const fill = el("div", "meter-fill");
    bar.appendChild(fill);
    box.append(top, bar);
    ui.uploads.appendChild(box);
    const row = {
      box, pct, fill, cancel, xhr: null, cancelled: false,
      progress(frac, text) {
        fill.style.setProperty("width", (Math.min(1, frac) * 100).toFixed(1) + "%");
        pct.textContent = text;
      },
      fail(msg) {
        box.classList.add("failed");
        fill.style.setProperty("width", "100%");
        pct.textContent = "";
        nm.textContent = name + " \u2014 " + msg;
        cancel.textContent = "Dismiss";
      },
      done() { box.remove(); },
    };
    cancel.addEventListener("click", () => {
      if (box.classList.contains("failed")) { box.remove(); return; }
      row.cancelled = true;
      if (row.xhr) row.xhr.abort();
      box.remove();
    });
    void size;
    return row;
  }

  function pump() {
    if (busy) return;
    const job = queue.shift();
    if (!job) return;
    if (job.row.cancelled) { pump(); return; }
    busy = true;
    upload(job).finally(() => { busy = false; pump(); });
  }

  // Shared by stories.js: precheck over the socket, then stream the raw body.
  function precheck(kind, size, video) {
    return new Promise((resolve) => {
      socket.timeout(8000).emit("upload_check", { kind, size, video }, (err, res) => {
        if (err) resolve({ ok: true });            // server will check again anyway
        else resolve(res || { ok: false, message: "Upload check failed." });
      });
    });
  }

  function send(url, file, headers, row, onSent) {
    return new Promise((resolve) => {
      const xhr = new XMLHttpRequest();
      row.xhr = xhr;
      xhr.open("POST", url);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.setRequestHeader("X-Tailgate", "1");
      for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
      xhr.responseType = "json";
      xhr.upload.onprogress = (ev) => {
        if (!ev.lengthComputable) return;
        const frac = ev.loaded / ev.total;
        row.progress(frac, Math.floor(frac * 100) + "% \u00B7 " + fmtSize(ev.loaded) + " / " + fmtSize(ev.total));
      };
      xhr.upload.onload = () => { if (onSent) onSent(); };
      xhr.onload = () => {
        const body = xhr.response || {};
        if (xhr.status === 200 && body.ok) resolve({ ok: true, body });
        else resolve({ ok: false, message: body.message || errorText(xhr.status) });
      };
      xhr.onerror = () => resolve({ ok: false, message: "Upload failed. Check your connection." });
      xhr.onabort = () => resolve({ ok: false, aborted: true });
      xhr.send(file);
    });
  }

  function errorText(status) {
    if (status === 413) return "Too big, or over your storage limit.";
    if (status === 429) return "Too many uploads right now. Try again later.";
    if (status === 0) return "Upload failed. Check your connection.";
    return "Upload failed (" + status + ").";
  }

  async function upload({ file, row }) {
    if (limits && file.size > limits.max_file) {
      row.fail("too big (max " + gb(limits.max_file) + " GB)");
      return;
    }
    row.progress(0, "Checking…");
    const pre = await precheck("file", file.size, false);
    if (row.cancelled) return;
    if (!pre.ok) { row.fail(pre.message); return; }
    const res = await send("/api/files", file, { "X-Filename": encodeURIComponent(file.name || "file") }, row,
      () => row.progress(1, "Saving…"));
    if (res.aborted) return;
    if (!res.ok) { row.fail(res.message); return; }
    row.done();
    addFile(res.body.file);
    limits = res.body.limits;
    renderQuota();
  }

  T.uploads = { precheck, send, uploadRow: (host, name, size) => {
    // stories.js puts its rows in its own container
    const r = uploadRow(name, size);
    host.appendChild(r.box);
    return r;
  } };

  // ---------- live updates ----------
  socket.on("hello", load);
  socket.on("file_added", (f) => {
    addFile(f);
    if (T.state.me && f.owner === T.state.me.login) refreshLimits();
  });
  socket.on("files_removed", (d) => {
    const mine = d.ids.some((id) => { const e = files.get(id); return e && T.state.me && e.data.owner === T.state.me.login; });
    dropFiles(d.ids);
    if (mine) refreshLimits();
  });

  document.addEventListener("tailgate:tick", (ev) => {
    const t = ev.detail.now;
    const gone = [];
    for (const [id, e] of files) {
      if (e.data.expires_at <= t) gone.push(id);
      else T.applyEmber(e.li, e.label, e.data.created_at, e.data.expires_at, t);
    }
    if (gone.length) {
      dropFiles(gone);
      refreshLimits();
    }
  });
  document.addEventListener("tailgate:tab", (ev) => { if (ev.detail.pane === "pane-files" && socket.connected) load(); });
})();
