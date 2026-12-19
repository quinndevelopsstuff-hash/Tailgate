/* Tailgate: Home Screen app gate + debug panel.
 *
 * IMPORTANT: this is a UX gate, NOT a security boundary. Anyone can fake
 * standalone mode (devtools, a custom user agent, a modified page). Access
 * control is Tailscale identity + the allowlist on the server; this file
 * only makes sure friends use the installed app, where the layout works.
 * Don't add server-side "standalone checks" pretending otherwise.
 *
 * The chat scripts (Socket.IO client, app.js, ...) are only loaded once we
 * know we're allowed in, so a plain browser tab never opens the socket and
 * never receives chat data.
 */
(function () {
  "use strict";

  const body = document.body;
  const flag = (name) => body.dataset[name] === "true";

  // Capture Android/desktop Chrome's install prompt as early as possible.
  let deferredPrompt = null;
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    deferredPrompt = e;
    showInstallButtons();
  });

  function isStandalone() {
    return window.matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
  }

  function platform() {
    const ua = navigator.userAgent || "";
    const iOS = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    if (iOS) {
      // Chrome, Firefox, Edge, Opera, Google app and in-app browsers on iOS
      // can't add to the Home Screen as a web app the way Safari does.
      return /CriOS|FxiOS|EdgiOS|OPiOS|OPT\/|GSA\/|FBAN|FBAV|Instagram|Line\/|Snapchat|DuckDuckGo/.test(ua) ? "ios-other" : "ios-safari";
    }
    if (/Android/.test(ua)) return "android";
    return "desktop";
  }

  function loadScripts() {
    const gate = document.currentScript || document.querySelector("script[data-scripts]");
    const list = (gate && gate.dataset.scripts || "").split(/\s+/).filter(Boolean);
    for (const src of list) {
      const s = document.createElement("script");
      s.src = src;
      s.async = false; // run in document order
      document.body.appendChild(s);
    }
  }

  function showInstallButtons() {
    for (const id of ["install-btn", "install-btn-desktop"]) {
      const b = document.getElementById(id);
      if (b) b.hidden = !deferredPrompt;
    }
  }

  function showInstallPage() {
    body.classList.remove("app");
    body.classList.add("install-mode");
    const page = document.getElementById("install");
    page.hidden = false;
    const p = platform();
    for (const el of page.querySelectorAll("[data-platform]")) el.hidden = el.dataset.platform !== p;

    const prompt = async () => {
      if (!deferredPrompt) return;
      const ev = deferredPrompt;
      deferredPrompt = null;
      showInstallButtons();
      ev.prompt();
      try { await ev.userChoice; } catch (_) { /* ignore */ }
    };
    for (const id of ["install-btn", "install-btn-desktop"]) {
      const b = document.getElementById(id);
      if (b) b.addEventListener("click", prompt);
    }
    showInstallButtons();

    const copyBtn = document.getElementById("install-copy");
    if (copyBtn) {
      const url = location.origin + "/";
      const input = document.getElementById("install-url");
      const done = document.getElementById("install-copied");
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(url);
          done.hidden = false;
        } catch (_) {
          // Clipboard blocked: show the link so it can be copied by hand.
          input.value = url;
          input.hidden = false;
          input.focus();
          input.select();
        }
      });
    }
  }

  // If the app gets installed while this tab is open, tell them to switch.
  window.addEventListener("appinstalled", () => {
    const lead = document.querySelector(".install-lead");
    if (lead) lead.textContent = "Installed. Open Orbit from your Home Screen or app list.";
  });

  // No exemptions (not even the admin): in a browser tab it's the install
  // page. Only /admin itself works in a tab, and it doesn't load this file.
  const allowed = isStandalone() || !flag("requireStandalone");

  // End-to-end encryption needs X25519 and Ed25519 in WebCrypto (iOS 17+
  // Safari). Feature-detect by actually using them; if either is missing the
  // app doesn't start at all: there is no weaker fallback.
  async function cryptoSupported() {
    try {
      const subtle = window.crypto && window.crypto.subtle;
      if (!subtle) return false;
      const x = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      const y = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      await subtle.deriveBits({ name: "X25519", public: y.publicKey }, x.privateKey, 256);
      const e = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
      const data = new Uint8Array([1, 2, 3]);
      const sig = await subtle.sign({ name: "Ed25519" }, e.privateKey, data);
      return await subtle.verify({ name: "Ed25519" }, e.publicKey, sig, data);
    } catch (_e) {
      return false;
    }
  }

  function showUpdatePage() {
    body.classList.remove("app");
    body.classList.add("install-mode");
    document.getElementById("update-ios").hidden = false;
  }

  window.TailgateInstallPage = showInstallPage;   // app.js's own standalone check uses it
  if (allowed) {
    cryptoSupported().then((ok) => {
      body.classList.remove("gating");
      if (ok) loadScripts();
      else showUpdatePage();
    });
  } else {
    body.classList.remove("gating");
    showInstallPage();
  }

  /* ---------- Hidden debug panel: tap the "Orbit" wordmark 5 times ---------- */

  const panel = document.getElementById("debug-panel");
  const list = document.getElementById("debug-list");

  function measure(css) {
    const probe = document.createElement("div");
    probe.style.cssText = "position:fixed;left:0;top:0;width:0;visibility:hidden;pointer-events:none;" + css;
    document.body.appendChild(probe);
    const cs = getComputedStyle(probe);
    const out = {
      height: probe.getBoundingClientRect().height,
      top: cs.paddingTop, right: cs.paddingRight, bottom: cs.paddingBottom, left: cs.paddingLeft,
    };
    probe.remove();
    return out;
  }

  function fillDebug() {
    const vv = window.visualViewport;
    const vh = measure("height:100vh;");
    const safe = measure("padding:env(safe-area-inset-top) env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left);");
    const rows = [
      ["standalone", isStandalone() ? "yes" : "no"],
      ["window.innerHeight", window.innerHeight + "px"],
      ["visualViewport.height", vv ? Math.round(vv.height * 100) / 100 + "px" : "n/a"],
      ["screen.height", screen.height + "px"],
      ["100vh", Math.round(vh.height * 100) / 100 + "px"],
      ["safe-area top", safe.top],
      ["safe-area right", safe.right],
      ["safe-area bottom", safe.bottom],
      ["safe-area left", safe.left],
      ["platform", platform()],
    ];
    list.replaceChildren();
    for (const [k, v] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = String(v);
      list.append(dt, dd);
    }
  }

  let taps = 0;
  let tapTimer = 0;
  document.addEventListener("click", (e) => {
    if (!e.target.closest || !e.target.closest(".brand")) return;
    taps += 1;
    clearTimeout(tapTimer);
    tapTimer = setTimeout(() => { taps = 0; }, 1500);
    if (taps >= 5) {
      taps = 0;
      fillDebug();
      panel.hidden = false;
    }
  });
  document.getElementById("debug-refresh").addEventListener("click", fillDebug);
  document.getElementById("debug-close").addEventListener("click", () => { panel.hidden = true; });
})();
