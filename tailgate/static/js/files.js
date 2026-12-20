// Tailgate Files tab. Phase E4: files are end-to-end encrypted and shared
// with an audience the sender picks (shared.js). The name, size and type
// travel inside the envelope; the phone decrypts them for the row, previews
// only bytes that really are JPEG/PNG/GIF/WebP, and decrypts the file itself
// on download. All user text (file names, display names) goes through
// textContent; nothing user-supplied is ever put into innerHTML.
(() => {
  "use strict";
  const T = window.Tailgate, S = window.OrbitShared, A = window.OrbitAttach;
  if (!T || !S || !A) return;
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
  const canDelete = (f) => !!T.state.me && (f.owner === T.state.me.uid || T.state.me.is_admin);

  function buildRow(f) {
    const li = el("li", "file-row");
    li.dataset.id = String(f.id);
    const entry = { data: f, li, label: null, plain: null };

    const thumb = el("div", "file-thumb");
    const ext = el("span", "file-ext", "\u2026");
    thumb.appendChild(ext);

    const info = el("div", "file-info");
    const nameEl = el("div", "file-name", "Decrypting\u2026");
    info.appendChild(nameEl);
    const meta = el("div", "file-meta");
    const sizeEl = el("span", "", "");
    meta.appendChild(sizeEl);
    meta.appendChild(el("span", "sep", "\u00B7"));
    meta.appendChild(el("span", "", T.state.me && f.owner === T.state.me.uid ? "You" : f.owner_name));
    meta.appendChild(el("span", "sep", "\u00B7"));
    const label = el("span", "file-left");
    meta.appendChild(label);
    info.appendChild(meta);
    entry.label = label;

    const actions = el("div", "file-actions");
    const dl = el("button", "icon-btn");
    dl.type = "button";
    dl.disabled = true;
    dl.setAttribute("aria-label", "Download");
    dl.appendChild(icon("M12 4v11M7 10l5 5 5-5M5 20h14"));
    dl.addEventListener("click", () => download(entry, dl));
    actions.appendChild(dl);
    if (canDelete(f)) {
      const del = el("button", "icon-btn danger");
      del.type = "button";
      del.setAttribute("aria-label", "Delete");
      del.appendChild(icon("M5 7h14M10 7V5h4v2M7 7l1 13h8l1-13"));
      del.addEventListener("click", () => removeFile(entry));
      actions.appendChild(del);
    }

    li.append(thumb, info, actions);

    // the details are inside the envelope: decrypt them on this phone
    S.openItem("file", f, limits).then((o) => {
      if (!files.has(f.id) || files.get(f.id) !== entry) return;
      if (!o.ok) {
        nameEl.textContent = S.failText(o.reason);
        li.classList.add("undecryptable");
        ext.textContent = "?";
        return;
      }
      const p = o.plain;
      entry.plain = p;
      nameEl.textContent = p.name;
      sizeEl.textContent = fmtSize(p.size);
      ext.textContent = extOf(p.name);
      dl.disabled = false;
      dl.setAttribute("aria-label", "Download " + p.name);
      S.previewUrl(f, p).then((url) => {
        if (!url || files.get(f.id) !== entry) return;
        const img = document.createElement("img");
        img.alt = "";
        img.decoding = "async";
        img.draggable = false;
        img.src = url;
        thumb.replaceChildren(img);
      });
    });
    return entry;
  }

  async function download(entry, btn) {
    if (!entry.plain) return;
    btn.disabled = true;
    const old = btn.getAttribute("aria-label");
    btn.setAttribute("aria-label", "Decrypting\u2026");
    btn.classList.add("busy");
    try {
      const r = await S.fetchItem("file", entry.data, entry.plain);
      A.download(r, entry.plain.name);
    } catch (e) {
      T.showStatus((e && e.userMessage) || A.FAIL, 3500);
    } finally {
      btn.disabled = false;
      btn.classList.remove("busy");
      btn.setAttribute("aria-label", old);
    }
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
    const entry = buildRow(f);   // its details decrypt asynchronously, after this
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
      S.release("file", e.data);
    }
    renderEmpty();
  }

  function renderEmpty() { ui.empty.hidden = files.size > 0; }

  function removeFile(entry) {
    const f = entry.data;
    const what = entry.plain ? "\u201C" + entry.plain.name + "\u201D" : "this file";
    if (!window.confirm("Delete " + what + " for everyone who has it?")) return;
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
  ui.input.addEventListener("change", async () => {
    const picked = [...ui.input.files];
    ui.input.value = "";
    if (!picked.length || !limits) return;
    // who gets them: the sender must pick (nothing preselected the first time)
    const audience = await S.pickAudience("file");
    if (!audience) return;
    for (const file of picked) enqueue(file, audience);
  });

  function enqueue(file, audience) {
    const row = uploadRow(file.name, file.size);
    queue.push({ file, row, audience });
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

  async function upload({ file, row, audience }) {
    if (limits && file.size > limits.max_file) {
      row.fail("too big (max " + gb(limits.max_file) + " GB)");
      return;
    }
    row.progress(0, "Preparing\u2026");
    let prep;
    // sent as it is (never redrawn or converted), typed by its bytes
    try { prep = await A.prepare("file", file); }
    catch (e) { row.fail((e && e.userMessage) || "couldn't read it"); return; }
    if (row.cancelled) return;
    const res = await S.post("file", prep, audience, row, limits);
    if (res.cancelled) return;
    if (!res.ok) { row.fail(res.message); return; }
    row.done();
    if (res.item) addFile(res.item);
    if (res.limits) { limits = res.limits; renderQuota(); }
    if (res.stale && res.stale.length) {
      T.showStatus(res.stale.length === 1 ? "One person won't get it until their phone is back online."
        : res.stale.length + " people won't get it until their phones are back online.", 4000);
    }
  }

  // stories.js puts its upload rows in its own container
  T.uploads = { uploadRow: (host, name, size) => {
    const r = uploadRow(name, size);
    host.appendChild(r.box);
    return r;
  } };

  // ---------- live updates ----------
  socket.on("hello", load);
  socket.on("file_added", (f) => {
    addFile(f);
    if (T.state.me && f.owner === T.state.me.uid) refreshLimits();
  });
  socket.on("files_removed", (d) => {
    const mine = d.ids.some((id) => { const e = files.get(id); return e && T.state.me && e.data.owner === T.state.me.uid; });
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
