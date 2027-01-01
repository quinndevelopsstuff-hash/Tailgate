// Orbit 1:1 voice calls (audio only), in DMs.
//
// Signaling rides Orbit's Socket.IO connection; the server is the referee
// (see tailgate/calls.py). Audio is WebRTC, relay-only through coturn on
// fivepi's Tailscale IP (iceTransportPolicy "relay"), so it never goes
// peer-to-peer and nobody learns anyone's home IP.
//
// iOS notes: remote audio plays through an <audio autoplay playsinline>
// element (never an AudioContext: Home Screen Web Audio bugs). iOS only
// lets play() start inside a tap, and ontrack fires long after it, so the
// tap on Call / Accept gives the element ONE empty MediaStream and calls
// play() right there; incoming tracks are added to that same stream. If
// play() is still refused once audio arrives, a "Tap to hear" button starts
// it in its own tap. The element lives outside the call dialog (no hidden
// ancestor), unmuted, volume 1.
// getUserMedia is only called inside the tap on Call or Accept; every way
// a call ends stops all tracks and closes the RTCPeerConnection.
// All user text goes through textContent.
//
// Phase E5: every signal (offer, answer, ICE candidate, restart request) is
// a signed v3 envelope with scope "call" (e2ee.js), encrypted to both
// people's current devices; the server only relays it. This phone checks
// each one before use: the signature, from a device of the OTHER person;
// this call and this DM; the signal type against its contents; the device
// bound by the first valid signal; no replayed seq. Each SDP must carry
// exactly one SHA-256 DTLS fingerprint and audio only. Once connected, the
// remote certificate's fingerprint (getStats) must equal the signed one.
// Only then does the screen say "end-to-end encrypted" and show the 4-word
// call code. Anything that fails the checks is dropped (and logged without
// its contents); a bad SDP or certificate ends the call.
(() => {
  "use strict";
  const T = window.Tailgate;
  const E = window.OrbitE2EE;
  const S = window.OrbitSecure;
  const D = T && T.e2ee;
  if (!T || !E || !S || !D) return;
  const { socket, state } = T;
  const $ = (id) => document.getElementById(id);

  const ui = {
    screen: $("call-screen"), avatar: $("call-avatar"), name: $("call-name"), status: $("call-status"),
    muteWrap: $("call-mute-wrap"), mute: $("call-mute"),
    speakerWrap: $("call-speaker-wrap"), speaker: $("call-speaker"), speakerLabel: $("call-speaker-label"),
    declineWrap: $("call-decline-wrap"), decline: $("call-decline"),
    acceptWrap: $("call-accept-wrap"), accept: $("call-accept"),
    endWrap: $("call-end-wrap"), end: $("call-end"), endLabel: $("call-end-label"),
    remote: $("call-remote"), ring: $("call-ring"), banner: $("call-banner"), bannerClose: $("call-banner-close"),
    secure: $("call-secure"), lock: $("call-lock"), code: $("call-code"), codeHelp: $("call-code-help"),
    hear: $("call-hear"), diag: $("call-diag"),
  };
  if (!ui.screen) return;

  const CONNECT_TIMEOUT_MS = 20000;   // accepted, but no audio path by then: "Call couldn't connect"
  const MIC = { audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true }, video: false };
  const RESUME_KEY = "orbit-call";
  const UNVERIFIED = "Call ended: the connection couldn't be verified";
  const RETRY = new Set(["devices_changed", "unknown_device", "no_keys", "prekeys_changed"]);

  // The one call this device is part of (or null). States:
  // outgoing (ringing them) | incoming (ringing me) | connecting | active | ended
  let call = null;

  const ENDED_TEXT = {
    declined: "Declined", missed: "No answer", cancelled: "Missed call", ended: "Call ended",
    failed: "Call couldn't connect", blocked: "Call ended", removed: "Call ended",
  };
  // The server's [calls] enabled switch is off (or coturn isn't configured):
  // the button stays, the call doesn't.
  const UNAVAILABLE = "Calls are temporarily unavailable due to a server issue.";
  const START_ERRORS = {
    busy: (n) => n + " is on another call.",
    already_in_call: () => "You're already in a call.",
    cant_message: (n) => "You can't call " + n + " right now.",
    blocked: (n) => "You can't call " + n + " right now.",
    user_removed: (n) => n + " was removed from Orbit.",
    calls_off: () => UNAVAILABLE,
    calls_disabled: () => UNAVAILABLE,
    rate_limited: () => "Too many calls. Wait a minute and try again.",
    rules: () => "Agree to the house rules first.",
  };

  // ---------- the screen ----------
  function show(peer) {
    ui.name.textContent = peer.name;
    ui.avatar.textContent = T.initials(peer.name);
    ui.avatar.style.setProperty("background", T.colorFor(peer.uid));
    if (!ui.screen.open) {
      try { ui.screen.showModal(); } catch (_e) { ui.screen.setAttribute("open", ""); }
    }
  }
  function hide() {
    if (ui.screen.open) { try { ui.screen.close(); } catch (_e) { ui.screen.removeAttribute("open"); } }
  }
  // Escape must not silently hide a call
  ui.screen.addEventListener("cancel", (ev) => ev.preventDefault());

  function layout(mode) {
    // mode: outgoing | incoming | live | ended
    ui.declineWrap.hidden = ui.acceptWrap.hidden = mode !== "incoming";
    ui.endWrap.hidden = mode === "incoming" || mode === "ended";
    ui.endLabel.textContent = mode === "outgoing" ? "Cancel" : "End";
    ui.end.setAttribute("aria-label", mode === "outgoing" ? "Cancel call" : "End call");
    ui.muteWrap.hidden = mode !== "live";
    ui.speakerWrap.hidden = mode !== "live" || !speakerSupported;
    if (mode !== "live") hideSecure();
    for (const b of [ui.accept, ui.decline, ui.end]) b.disabled = false;
  }
  const setStatus = (text) => { ui.status.textContent = text; };

  // ---------- ringtone + vibration ----------
  let vibrateTimer = null;
  function startRinging() {
    try { ui.ring.currentTime = 0; } catch (_e) { /* not loaded yet */ }
    // plays as the browser allows (iPhone: as it treats any page audio and the
    // silent switch); a refused autoplay just means no sound
    const p = ui.ring.play();
    if (p && p.catch) p.catch(() => {});
    if (navigator.vibrate) {
      navigator.vibrate([400, 200, 400]);
      vibrateTimer = setInterval(() => navigator.vibrate([400, 200, 400]), 2000);
    }
  }
  function stopRinging() {
    ui.ring.pause();
    clearInterval(vibrateTimer);
    vibrateTimer = null;
    if (navigator.vibrate) navigator.vibrate(0);
  }

  // ---------- timer ----------
  let timerId = null;
  const fmt = (ms) => {
    const s = Math.max(0, Math.floor(ms / 1000));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
    return (h ? h + ":" + String(m).padStart(2, "0") : String(m)) + ":" + String(sec).padStart(2, "0");
  };
  function startTimer() {
    clearInterval(timerId);
    const tick = () => { if (call && call.state === "active" && !call.away) setStatus(fmt(Date.now() - call.connectedAt)); };
    tick();
    timerId = setInterval(tick, 1000);
  }

  // ---------- screen wake lock ----------
  let wakeLock = null;
  async function keepAwake() {
    if (!("wakeLock" in navigator) || wakeLock || document.hidden) return;
    try {
      wakeLock = await navigator.wakeLock.request("screen");
      wakeLock.addEventListener("release", () => { wakeLock = null; });
    } catch (_e) { wakeLock = null; }
  }
  function letSleep() {
    if (wakeLock) { wakeLock.release().catch(() => {}); wakeLock = null; }
  }

  // ---------- speaker (only where audio output selection really exists) ----------
  const speakerSupported = typeof HTMLMediaElement !== "undefined" && "setSinkId" in HTMLMediaElement.prototype
    && !!(navigator.mediaDevices && (navigator.mediaDevices.selectAudioOutput || navigator.mediaDevices.enumerateDevices));
  let outputs = [];
  async function refreshOutputs() {
    if (!speakerSupported || !navigator.mediaDevices.enumerateDevices) return;
    try {
      outputs = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === "audiooutput");
    } catch (_e) { outputs = []; }
    // nothing to choose between: hide it rather than fake it
    if (!navigator.mediaDevices.selectAudioOutput && outputs.length < 2) ui.speakerWrap.hidden = true;
  }
  ui.speaker.addEventListener("click", async () => {
    try {
      let dev = null;
      if (navigator.mediaDevices.selectAudioOutput) {
        dev = await navigator.mediaDevices.selectAudioOutput();
      } else if (outputs.length > 1) {
        const i = outputs.findIndex((d) => d.deviceId === (ui.remote.sinkId || "default"));
        dev = outputs[(i + 1) % outputs.length];
      }
      if (!dev) return;
      await ui.remote.setSinkId(dev.deviceId);
      ui.speakerLabel.textContent = dev.label ? dev.label.slice(0, 24) : "Speaker";
    } catch (_e) { /* the person dismissed the picker */ }
  });

  // ---------- media + peer connection ----------
  async function getMic() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || !window.RTCPeerConnection) {
      T.showStatus("Calls need a newer iOS.", 3500);
      return null;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia(MIC);
      watchMic(stream);
      return stream;
    } catch (_e) {
      T.showStatus("Orbit needs the microphone for calls. Allow it in Settings, then try again.", 4500);
      return null;
    }
  }

  // Microphone capture: say so in the console when it isn't live, or iOS
  // mutes it mid-call (another app took the mic, the page was hidden...).
  function watchMic(stream) {
    for (const t of stream.getAudioTracks()) {
      if (t.readyState !== "live") console.warn("[calls] microphone track isn't live:", t.readyState);
      if (t.muted) console.warn("[calls] microphone track started muted");
      t.addEventListener("mute", () => console.warn("[calls] microphone track muted (capture paused)"));
      t.addEventListener("unmute", () => console.info("[calls] microphone track unmuted"));
      t.addEventListener("ended", () => console.warn("[calls] microphone track ended"));
    }
  }

  // ---------- remote audio ----------
  let remoteStream = null;
  // Inside the tap on Call / Accept, before anything is awaited.
  function primeRemote() {
    remoteStream = new MediaStream();
    ui.remote.muted = false;
    ui.remote.volume = 1;
    ui.remote.srcObject = remoteStream;
    const p = ui.remote.play();
    // an empty stream may not start yet; checked again when a track arrives
    if (p && p.catch) p.catch((e) => console.info("[calls] priming remote audio:", (e && e.name) || e));
  }
  function showHear(show) { ui.hear.hidden = !show; }
  function ensurePlaying() {
    if (!call || !remoteStream || !remoteStream.getAudioTracks().length) return;
    ui.remote.muted = false;
    ui.remote.volume = 1;
    if (!ui.remote.paused) { showHear(false); return; }
    const p = ui.remote.play();
    if (p && p.then) {
      p.then(() => showHear(false), (e) => {
        if (!ui.remote.paused) return;   // started meanwhile (autoplay)
        console.warn("[calls] remote audio play() was refused:", (e && e.name) || e, "- showing Tap to hear");
        showHear(true);
      });
    }
  }
  ui.hear.addEventListener("click", () => {
    ui.remote.muted = false;
    ui.remote.volume = 1;
    const p = ui.remote.play();   // its own tap
    if (!ui.remote.paused) showHear(false);   // allowed (it may wait for data before "playing")
    if (p && p.then) p.then(() => showHear(false), (e) => console.warn("[calls] Tap to hear: play() refused again:", (e && e.name) || e));
  });
  // playback allowed (a refused play() leaves it paused and fires no "play")
  ui.remote.addEventListener("play", () => showHear(false));
  ui.remote.addEventListener("pause", () => { if (call && call.state === "active") ensurePlaying(); });

  function iceServers(turn) {
    return [{ urls: turn.urls, username: turn.username, credential: turn.credential }];
  }

  function makePeer(turn) {
    const pc = new RTCPeerConnection({ iceServers: iceServers(turn), iceTransportPolicy: "relay" });
    for (const track of call.stream.getTracks()) pc.addTrack(track, call.stream);
    pc.onicecandidate = (e) => signal("candidate", { kind: "call_ice", candidate: E.callCandidate(e.candidate ? e.candidate.toJSON() : null) });
    pc.ontrack = (e) => {
      // into the stream the tap already started playing: no new play() needed
      if (!remoteStream) { remoteStream = new MediaStream(); ui.remote.srcObject = remoteStream; }
      if (ui.remote.srcObject !== remoteStream) ui.remote.srcObject = remoteStream;
      if (e.track.kind === "audio" && !remoteStream.getTracks().includes(e.track)) {
        for (const old of remoteStream.getAudioTracks()) if (old.readyState === "ended") remoteStream.removeTrack(old);
        remoteStream.addTrack(e.track);
      }
      ensurePlaying();
    };
    pc.onconnectionstatechange = () => {
      if (!call || call.pc !== pc) return;
      const s = pc.connectionState;
      if (s === "connected") onConnected();
      else if (s === "failed") {
        if (!call.connectedAt) fail();
        else restartIce();           // it worked before: try a new path once
      } else if (s === "disconnected" && call.state === "active") {
        setStatus("Reconnecting\u2026");
      }
    };
    call.pc = pc;
    // signals that arrived before the peer connection existed
    for (const env of call.early.splice(0)) receive(env);
    call.connectTimer = setTimeout(() => { if (call && call.pc === pc && !call.connectedAt) fail(); }, CONNECT_TIMEOUT_MS);
    return pc;
  }

  function onConnected() {
    if (!call) return;
    clearTimeout(call.connectTimer);
    if (!call.connectedAt) call.connectedAt = Date.now();
    call.state = "active";
    call.away = false;
    layout("live");
    startTimer();
    keepAwake();
    refreshOutputs();
    verifyConnection();
    ensurePlaying();
    if (call.stream) for (const t of call.stream.getAudioTracks()) {
      if (t.readyState !== "live" || t.muted) console.warn("[calls] microphone at connect:", t.readyState, t.muted ? "muted" : "not muted");
    }
  }

  // ---------- the call code and the "end-to-end encrypted" label ----------
  function hideSecure() {
    ui.secure.hidden = true;
    ui.codeHelp.hidden = true;
    ui.lock.setAttribute("aria-expanded", "false");
    ui.code.replaceChildren();
  }
  // Long-press the lock: live numbers for testing, refreshed every second.
  let pressTimer = null, longPressed = false, diagTimer = null;
  ui.lock.addEventListener("pointerdown", () => {
    longPressed = false;
    clearTimeout(pressTimer);
    pressTimer = setTimeout(() => { longPressed = true; toggleDiag(); }, 600);
  });
  for (const ev of ["pointerup", "pointerleave", "pointercancel"]) ui.lock.addEventListener(ev, () => clearTimeout(pressTimer));
  ui.lock.addEventListener("contextmenu", (e) => e.preventDefault());
  function stopDiag() {
    clearInterval(diagTimer);
    diagTimer = null;
    ui.diag.hidden = true;
    ui.diag.textContent = "";
  }
  function toggleDiag() {
    if (diagTimer) { stopDiag(); return; }
    ui.diag.hidden = false;
    refreshDiag();
    diagTimer = setInterval(refreshDiag, 1000);
  }
  async function refreshDiag() {
    const c = call;
    if (!c || !c.pc) { stopDiag(); return; }
    let sent = "?", recv = "?", level = "?";
    try {
      const st = await c.pc.getStats();
      st.forEach((r) => {
        if (r.type === "outbound-rtp" && (r.kind || r.mediaType) === "audio") sent = r.packetsSent;
        if (r.type === "inbound-rtp" && (r.kind || r.mediaType) === "audio") {
          recv = r.packetsReceived;
          if (typeof r.audioLevel === "number") level = r.audioLevel.toFixed(3);
        }
        // older WebKit reports the level on track stats
        if (level === "?" && r.type === "track" && r.remoteSource && typeof r.audioLevel === "number") level = r.audioLevel.toFixed(3);
      });
    } catch (_e) { /* the connection closed */ }
    if (call !== c) return;
    const mic = c.stream && c.stream.getAudioTracks()[0];
    ui.diag.textContent = [
      "sent packets: " + sent,
      "received packets: " + recv,
      "incoming level: " + level,
      "mic: " + (mic ? mic.readyState + ", " + (mic.enabled ? "enabled" : "disabled") + ", " + (mic.muted ? "muted" : "not muted") : "none"),
      "speaker element: " + (ui.remote.paused ? "paused" : "playing") + (ui.remote.muted ? ", muted" : "") + ", volume " + ui.remote.volume,
      "remote tracks: " + (remoteStream ? remoteStream.getAudioTracks().map((t) => t.readyState).join(", ") || "none" : "none"),
    ].join("\n");
  }
  ui.lock.addEventListener("click", () => {
    if (longPressed) { longPressed = false; return; }   // that was the long-press
    const open = ui.codeHelp.hidden;
    ui.codeHelp.hidden = !open;
    ui.lock.setAttribute("aria-expanded", String(open));
  });
  async function showSecure(c) {
    const local = c.pc && c.pc.localDescription ? E.checkCallSdp(c.pc.localDescription.sdp) : null;
    if (!local || !local.ok || !c.remoteFp) return;
    let words;
    try { words = await E.callCode(local.fingerprint, c.remoteFp); } catch (_e) { return; }
    if (call !== c || c.state !== "active") return;
    ui.code.replaceChildren(...words.map((w) => { const sp = document.createElement("span"); sp.textContent = w; return sp; }));
    ui.secure.hidden = false;
  }

  // After connecting: the certificate the other phone actually used for
  // DTLS must be the one whose fingerprint came in the SIGNED SDP.
  // getStats: transport.remoteCertificateId -> certificate stats
  // {fingerprint, fingerprintAlgorithm}. Where the browser doesn't expose
  // it, WebRTC's own DTLS handshake already refuses any certificate that
  // doesn't match the a=fingerprint we set with setRemoteDescription, and
  // that SDP passed the signature and SDP checks above, so we rely on that.
  async function remoteCertFingerprint(pc) {
    const stats = await pc.getStats();
    let found = null;
    stats.forEach((r) => {
      if (r.type !== "transport" || !r.remoteCertificateId) return;
      const cert = stats.get(r.remoteCertificateId);
      if (cert && cert.fingerprint) found = { alg: String(cert.fingerprintAlgorithm || "").toLowerCase(), fp: cert.fingerprint };
    });
    return found;
  }
  async function verifyConnection() {
    const c = call;
    if (!c || !c.pc || c.verified) return;
    let found = null;
    for (let i = 0; i < 3 && !found; i++) {
      try { found = await remoteCertFingerprint(c.pc); } catch (_e) { found = null; }
      if (!found) await new Promise((r) => setTimeout(r, 400));
      if (call !== c) return;
    }
    if (found && (found.alg !== "sha-256" || E.normFingerprint(found.fp) !== c.remoteFp)) {
      console.warn("[calls] the DTLS certificate doesn't match the signed fingerprint");
      unverified();
      return;
    }
    c.verified = true;
    c.certChecked = !!found;
    showSecure(c);
  }

  function unverified() {
    if (!call) return;
    if (call.id) socket.emit("call_hangup", { call: call.id, failed: true });
    finish(UNVERIFIED);
  }

  // ---------- signals: sealed, signed, in order ----------
  // One at a time (the per-call seq must reach the other phone in order),
  // with one retry when someone's devices or daily keys changed.
  function signal(sigType, plain) {
    const c = call;
    if (!c || !c.id) return;
    c.sendChain = c.sendChain.then(() => sendSealed(c, sigType, plain)).catch(() => {});
  }
  async function sendSealed(c, sigType, plain) {
    for (let attempt = 0; attempt < 2; attempt++) {
      if (call !== c || !c.id) return;
      const keys = await S.keysOf({ scope: "dm", id: c.conv, other: c.peer.uid });
      if (!keys || !D.device) { console.warn("[calls] no keys to encrypt a call signal"); return; }
      const all = [];
      for (const u of keys.members) all.push(...(keys.byUid.get(u) || []).filter((b) => !b.removed));
      const { recipients } = await E.recipientsV3(all, D.serverNow());
      if (!recipients.length) return;
      const env = await E.encryptV3("call", { conv: c.conv, call: c.id }, D.device, recipients, plain,
        { sigType, seq: ++c.seq });
      if (call !== c) return;
      const res = await new Promise((resolve) => socket.timeout(8000).emit("call_signal", { call: c.id, envelope: env },
        (err, r) => resolve(err ? { ok: false, error: "network" } : r || { ok: false })));
      if (res.ok || !RETRY.has(res.error)) {
        if (!res.ok) console.warn("[calls] a call signal was refused:", res.error);
        return;
      }
      D.invalidate(c.conv);   // devices or daily keys changed: refetch and seal again (no plaintext, ever)
    }
  }

  // Incoming: one at a time too (replay checks depend on order).
  function receive(env) {
    const c = call;
    if (!c) return;
    c.recvChain = c.recvChain.then(() => handle(c, env)).catch(() => {});
  }
  async function peerKeys(c, refetch) {
    if (refetch) D.invalidate(c.conv);
    const keys = await S.keysOf({ scope: "dm", id: c.conv, other: c.peer.uid });
    const m = new Map();
    // the OTHER person's active devices only: never mine, never anyone else's
    for (const b of (keys && keys.byUid.get(c.peer.uid)) || []) if (!b.removed) m.set(b.device_id, b.ed25519_pub);
    return m;
  }
  async function handle(c, env) {
    if (call !== c || !c.pc) return;
    if (!c.sigState) c.sigState = E.newCallState(c.id, c.conv);
    let r = await E.openCallSignal(env, c.sigState, D.device, await peerKeys(c, false));
    if (!r.ok && r.reason === "unknown_sender") r = await E.openCallSignal(env, c.sigState, D.device, await peerKeys(c, true));
    if (call !== c) return;
    if (!r.ok) { console.warn("[calls] dropped a call signal:", r.reason); return; }   // metadata only
    const pc = c.pc, t = r.sigType, p = r.plain;
    try {
      if ((t === "offer" && c.role === "callee") || (t === "answer" && c.role === "caller")) {
        const chk = E.checkCallSdp(p.sdp);
        // one certificate per call: an ICE-restart offer must carry the same one
        if (!chk.ok || (c.remoteFp && chk.fingerprint !== c.remoteFp)) {
          console.warn("[calls] the SDP failed its checks:", chk.ok ? "fingerprint_changed" : chk.reason);
          unverified();
          return;
        }
        c.remoteFp = chk.fingerprint;
        await pc.setRemoteDescription({ type: t, sdp: p.sdp });
        await flushCandidates();
        if (t === "offer") {
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          signal("answer", { kind: "call_sdp", sdp: pc.localDescription.sdp });
        }
      } else if (t === "candidate") {
        if (!p.candidate) return;
        if (pc.remoteDescription) await pc.addIceCandidate(p.candidate);
        else c.pending.push(p.candidate);
      } else if (t === "restart" && c.role === "caller") {
        restartIce();
      }
    } catch (_e) {
      if (call === c && !c.connectedAt) fail();
    }
  }

  async function sendOffer(iceRestart) {
    const pc = call && call.pc;
    if (!pc) return;
    try {
      const offer = await pc.createOffer(iceRestart ? { iceRestart: true } : {});
      await pc.setLocalDescription(offer);
      signal("offer", { kind: "call_sdp", sdp: pc.localDescription.sdp });
    } catch (_e) {
      if (!call.connectedAt) fail();
    }
  }

  async function flushCandidates() {
    const pc = call && call.pc;
    if (!pc || !pc.remoteDescription) return;
    const queued = call.pending.splice(0);
    for (const c of queued) {
      try { await pc.addIceCandidate(c); } catch (_e) { /* stale candidate */ }
    }
  }

  // Back from the background, a network change or a reconnect: the caller
  // makes an ICE-restart offer, the callee asks the caller for one.
  function restartIce() {
    if (!call || !call.pc || call.state === "ended") return;
    if (call.role === "caller") {
      if (call.pc.restartIce) call.pc.restartIce();
      sendOffer(true);
    } else {
      signal("restart", { kind: "call_restart" });
    }
  }

  function remember() {
    try { sessionStorage.setItem(RESUME_KEY, JSON.stringify({ call: call.id, token: call.token })); } catch (_e) { /* private mode */ }
  }

  // Stop everything. Every way a call ends comes through here.
  function cleanup() {
    stopRinging();
    clearInterval(timerId);
    timerId = null;
    letSleep();
    if (call) {
      clearTimeout(call.connectTimer);
      if (call.pc) {
        call.pc.onicecandidate = call.pc.ontrack = call.pc.onconnectionstatechange = null;
        try { call.pc.close(); } catch (_e) { /* already closed */ }
      }
      if (call.stream) for (const t of call.stream.getTracks()) t.stop();
      call.state = "ended";
    }
    ui.remote.pause();
    ui.remote.srcObject = null;
    remoteStream = null;
    showHear(false);
    stopDiag();
    ui.banner.hidden = true;
    ui.mute.setAttribute("aria-pressed", "false");
    ui.speakerLabel.textContent = "Speaker";
    try { sessionStorage.removeItem(RESUME_KEY); } catch (_e) { /* private mode */ }
  }

  function finish(text) {
    const c = call;
    cleanup();
    call = null;
    if (!text) { hide(); return; }
    layout("ended");
    setStatus(text);
    setTimeout(() => { if (!call) hide(); }, 1800);
    return c;
  }

  function fail() {
    if (!call) return;
    if (call.id) socket.emit("call_hangup", { call: call.id, failed: true });
    finish("Call couldn't connect");
  }

  function newCall(o) {
    return Object.assign({ pending: [], early: [], stream: null, pc: null, seq: 0, sendChain: Promise.resolve(),
      recvChain: Promise.resolve(), sigState: null, remoteFp: null, verified: false }, o);
  }

  // ---------- outgoing ----------
  T.startCall = async function startCall(h) {
    if (call) { T.showStatus("You're already in a call.", 2500); return; }
    if (!state.calls) { T.showStatus(UNAVAILABLE, 4000); return; }   // no mic prompt, no call screen
    if (!T.rulesOk()) { T.showRules(); return; }
    const peer = { uid: h.other, name: h.other_name };
    // claim the slot before the await, so a double tap can't start two calls
    call = newCall({ state: "starting", role: "caller", conv: h.id, peer });
    const mine = call;
    primeRemote();                   // inside the tap, before any await (iOS)
    const stream = await getMic();   // inside the tap on Call
    if (call !== mine) { if (stream) stream.getTracks().forEach((t) => t.stop()); return; }
    if (!stream) { call = null; ui.remote.srcObject = null; remoteStream = null; return; }
    call.stream = stream;
    show(peer);
    layout("outgoing");
    setStatus("Calling\u2026");
    socket.timeout(8000).emit("call_start", { conv: h.id }, (err, res) => {
      if (call !== mine) return;
      if (!err && res && (res.error === "calls_disabled" || res.error === "calls_off")) {
        state.calls = false;
        finish(null);
        T.showStatus(UNAVAILABLE, 4000);
        return;
      }
      if (err || !res || !res.ok) {
        const msg = err ? "Couldn't reach Orbit. Check your connection." :
          (START_ERRORS[res && res.error] || (() => "Couldn't start the call."))(peer.name);
        finish(msg);
        return;
      }
      call.id = res.call;
      call.token = res.token;
      call.state = "outgoing";
      remember();
      keepAwake();
    });
  };

  socket.on("call_accepted", (p) => {
    if (!call || call.id !== p.call || call.role !== "caller") return;
    call.state = "connecting";
    setStatus("Connecting\u2026");
    makePeer(p.turn);
    sendOffer(false);
  });

  // ---------- incoming ----------
  const loadedAt = Date.now();
  socket.on("call_ringing", (p) => {
    if (call && call.id === p.call) return;   // already showing it
    if (call) return;                          // busy on this device; the server only lets one call per person anyway
    call = newCall({ id: p.call, state: "incoming", role: "callee", conv: p.conv, peer: { uid: p.uid, name: p.name } });
    show(call.peer);
    layout("incoming");
    setStatus("Incoming call\u2026");
    startRinging();
    // opened from the "Incoming call" notification: show that DM behind the card
    if ((document.hidden || Date.now() - loadedAt < 15000) && T.openDM) T.openDM(p.uid);
  });

  ui.accept.addEventListener("click", async () => {
    if (!call || call.state !== "incoming") return;
    const mine = call;
    ui.accept.disabled = ui.decline.disabled = true;
    stopRinging();
    primeRemote();                   // inside the tap, before any await (iOS)
    const stream = await getMic();   // inside the tap on Accept
    if (call !== mine) { if (stream) stream.getTracks().forEach((t) => t.stop()); return; }
    if (!stream) {
      socket.emit("call_decline", { call: mine.id });
      finish(null);
      return;
    }
    call.stream = stream;
    setStatus("Connecting\u2026");
    socket.timeout(8000).emit("call_accept", { call: call.id }, (err, res) => {
      if (call !== mine) return;
      if (err || !res || !res.ok) { finish(err ? "Couldn't reach Orbit." : "Call ended"); return; }
      call.token = res.token;
      call.state = "connecting";
      remember();
      layout("live");
      ui.muteWrap.hidden = true;
      makePeer(res.turn);   // the caller sends the offer
      keepAwake();
      if (T.openDM) T.openDM(call.peer.uid);
    });
  });

  ui.decline.addEventListener("click", () => {
    if (!call || call.state !== "incoming") return;
    socket.emit("call_decline", { call: call.id });
    finish(null);
  });

  // ---------- end / cancel ----------
  ui.end.addEventListener("click", () => {
    if (!call) { hide(); return; }
    ui.end.disabled = true;
    if (call.id) socket.emit(call.state === "outgoing" ? "call_cancel" : "call_hangup", { call: call.id });
    finish(call.state === "outgoing" || call.state === "starting" ? null : "Call ended");
  });

  ui.mute.addEventListener("click", () => {
    if (!call || !call.stream) return;
    const muted = ui.mute.getAttribute("aria-pressed") !== "true";
    for (const t of call.stream.getAudioTracks()) t.enabled = !muted;
    ui.mute.setAttribute("aria-pressed", String(muted));
    ui.mute.setAttribute("aria-label", muted ? "Unmute" : "Mute");
  });

  // ---------- signals from the other phone (relayed by the server) ----------
  socket.on("call_signal", (p) => {
    // a device of mine that didn't take this call has no call here: ignored
    if (!call || !p || call.id !== p.call || !p.envelope) return;
    if (!call.pc) { if (call.early.length < 64) call.early.push(p.envelope); return; }
    receive(p.envelope);
  });

  socket.on("call_ended", (p) => {
    if (!call || call.id !== p.call) return;
    if (p.reason === "answered_elsewhere" || p.reason === "moved") { finish(null); return; }
    if (call.role === "callee" && call.state === "incoming") {
      finish(p.reason === "declined" ? null : "Missed call");
      return;
    }
    finish(ENDED_TEXT[p.reason] || "Call ended");
  });

  socket.on("call_peer_away", (p) => {
    if (call && call.id === p.call && call.state === "active") { call.away = true; setStatus("Reconnecting\u2026"); }
  });
  socket.on("call_peer_back", (p) => {
    if (!call || call.id !== p.call) return;
    call.away = false;
    restartIce();
  });

  // ---------- reconnects and the background ----------
  socket.on("hello", () => {
    let saved = null;
    try { saved = JSON.parse(sessionStorage.getItem(RESUME_KEY) || "null"); } catch (_e) { saved = null; }
    if (!call || !call.id || !saved || saved.call !== call.id) return;
    socket.timeout(8000).emit("call_resume", { call: saved.call, token: saved.token }, (err, res) => {
      if (!call || call.id !== saved.call) return;
      if (err || !res || !res.ok) { finish("Call ended"); return; }
      if (res.state === "active" && call.pc) {
        if (res.turn && call.pc.setConfiguration) {
          try { call.pc.setConfiguration({ iceServers: iceServers(res.turn), iceTransportPolicy: "relay" }); } catch (_e) { /* keep the old ones */ }
        }
        restartIce();
      }
    });
  });
  socket.on("disconnect", () => {
    if (call && call.state === "active") setStatus("Reconnecting\u2026");
  });

  let wentAway = false;
  document.addEventListener("visibilitychange", () => {
    if (!call || !call.id) return;
    if (document.hidden) {
      if (call.state === "active" || call.state === "connecting") wentAway = true;
      return;
    }
    keepAwake();   // the lock is dropped whenever the page is hidden
    if (call.state === "active") ensurePlaying();
    if (wentAway && call.pc) {
      wentAway = false;
      ui.banner.hidden = false;
      restartIce();
    }
    if (call.state === "incoming") {
      startRinging();
      if (T.openDM) T.openDM(call.peer.uid);   // back from the "Incoming call" notification
    }
  });
  ui.bannerClose.addEventListener("click", () => { ui.banner.hidden = true; });
})();
