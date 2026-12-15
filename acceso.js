// Pantalla de acceso de la version publicada (la usa cifrar.mjs).
// Descifra la pagina y las fotos en el navegador con el usuario y la contrasena.
// Carga progresiva para que no se trabe en celular.
(() => {
  const CONFIG = __CONFIG__;
  const KEY_STORE = "km_key";

  const form = document.getElementById("login-form");
  const userInput = document.getElementById("login-user");
  const passInput = document.getElementById("login-pass");
  const errorEl = document.getElementById("login-error");
  const progressEl = document.getElementById("login-progress");
  const submitBtn = form.querySelector('button[type="submit"]');

  const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const bytesToB64 = (bytes) => {
    let s = "";
    bytes.forEach((b) => (s += String.fromCharCode(b)));
    return btoa(s);
  };

  async function deriveKey(user, pass) {
    const secret = String(user || "").trim().toUpperCase() + "\n" + String(pass || "").trim();
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt: b64ToBytes(CONFIG.salt), iterations: CONFIG.iterations },
      base,
      { name: "AES-GCM", length: 256 },
      true,
      ["decrypt"]
    );
  }

  async function fetchDecrypt(key, url) {
    const bust = url.includes("?") ? "&" : "?";
    // cache default: si ya descifraste esta version, no vuelve a bajar todo
    const res = await fetch(url + bust + "v=" + encodeURIComponent(CONFIG.v || "1"), { cache: "default" });
    if (!res.ok) throw new Error("network");
    const buf = new Uint8Array(await res.arrayBuffer());
    return crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, key, buf.slice(12));
  }

  function setBusy(busy, text) {
    submitBtn.disabled = busy;
    userInput.disabled = busy;
    passInput.disabled = busy;
    progressEl.hidden = !text;
    progressEl.textContent = text || "";
  }

  function showResumeScreen(text) {
    document.body.classList.add("is-resuming");
    form.querySelectorAll(".gate__field").forEach((el) => {
      el.hidden = true;
    });
    submitBtn.hidden = true;
    errorEl.hidden = true;
    const hint = document.querySelector(".gate__hint");
    const title = document.querySelector(".gate__title");
    if (hint) hint.textContent = "Un momento…";
    if (title) title.textContent = "Entrando";
    setBusy(true, text || "Entrando…");
  }

  function showError(text) {
    document.body.classList.remove("is-resuming");
    form.querySelectorAll(".gate__field").forEach((el) => {
      el.hidden = false;
    });
    submitBtn.hidden = false;
    setBusy(false, "");
    errorEl.textContent = text;
    errorEl.hidden = false;
  }

  function isVideo(path, type) {
    return (type || "").startsWith("video/") || /\.(mp4|m4v|mov|webm)$/i.test(path);
  }

  function isAudio(path, type) {
    return (type || "").startsWith("audio/") || /\.(mp3|m4a|ogg|wav)$/i.test(path);
  }

  function isPriority(path) {
    return /IMG_3580|IMG_3522|IMG_3523|WhatsApp Image 2026-12-12/i.test(path);
  }

  function swapText(text, urls) {
    for (const [path, url] of Object.entries(urls)) {
      text = text.split(path).join(url);
      const enc = encodeURI(path);
      if (enc !== path) text = text.split(enc).join(url);
    }
    return text;
  }

  async function decryptMany(key, entries, onProgress) {
    const urls = {};
    const queue = entries.slice();
    let done = 0;
    const total = entries.reduce((n, [, m]) => n + m.s, 0) || 1;

    async function worker() {
      while (queue.length) {
        const [path, m] = queue.shift();
        const data = await fetchDecrypt(key, "d/" + m.f);
        urls[path] = URL.createObjectURL(new Blob([data], { type: m.t }));
        done += m.s;
        if (onProgress) onProgress(done, total);
      }
    }

    // Pocos workers = menos trabado en celular
    const workers = Math.min(3, Math.max(1, entries.length));
    await Promise.all(Array.from({ length: workers }, () => worker()));
    return urls;
  }

  function applyMediaUrls(urls) {
    document.querySelectorAll("[data-enc-src]").forEach((el) => {
      const path = el.dataset.encSrc;
      const url = urls[path];
      if (!url) return;
      if (el.tagName === "VIDEO") {
        el.src = url;
      } else if (el.matches("button.shot")) {
        el.setAttribute("data-src", url);
        const img = el.querySelector("img");
        if (img) img.src = url;
      } else if (el.tagName === "IMG") {
        el.src = url;
      }
      delete el.dataset.encSrc;
    });
  }

  function markPendingMedia(root, readyUrls) {
    const placeholder =
      "data:image/svg+xml," +
      encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="9" height="12"><rect width="100%" height="100%" fill="#161012"/></svg>');

    root.querySelectorAll("img[src], video[src], button.shot[data-src]").forEach((el) => {
      const attrs = el.tagName === "VIDEO" || el.tagName === "IMG" ? ["src"] : ["data-src", "src"];
      attrs.forEach((attr) => {
        const val = el.getAttribute(attr);
        if (!val || !val.startsWith("FOTOS/")) return;
        if (readyUrls[val]) {
          el.setAttribute(attr, readyUrls[val]);
          return;
        }
        el.dataset.encSrc = val;
        if (attr === "src" && el.tagName === "IMG") el.setAttribute("src", placeholder);
        if (attr === "src" && el.tagName === "VIDEO") {
          el.removeAttribute("src");
          el.setAttribute("preload", "none");
          el.load();
        }
        if (attr === "data-src") el.setAttribute("data-src", "");
      });
    });

    root.querySelectorAll("video").forEach((video) => {
      if (!video.dataset.encSrc) return;
      const wrap = video.closest("figure") || video.parentElement;
      if (wrap && !wrap.querySelector(".film-loading")) {
        const tip = document.createElement("p");
        tip.className = "film-loading";
        tip.textContent = "Cargando video…";
        tip.style.cssText = "margin:.55rem 0 0;color:rgba(244,235,224,.55);font-size:.85rem;font-style:italic;";
        wrap.appendChild(tip);
      }
    });
  }

  function applyVideos(urls) {
    applyMediaUrls(urls);
    document.querySelectorAll(".film-loading").forEach((el) => {
      const video = el.parentElement?.querySelector("video");
      if (video && !video.dataset.encSrc) el.remove();
    });
  }

  async function open(key) {
    errorEl.hidden = true;
    setBusy(true, "Abriendo…");

    let payload;
    try {
      payload = JSON.parse(new TextDecoder().decode(await fetchDecrypt(key, CONFIG.payload)));
    } catch (err) {
      sessionStorage.removeItem(KEY_STORE);
      if (err && err.message === "network") return showError("No se pudo cargar. Revisa tu conexión.");
      passInput.value = "";
      passInput.focus();
      return showError("Usuario o contraseña incorrectos");
    }

    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
    sessionStorage.setItem(KEY_STORE, bytesToB64(raw));

    const allEntries = Object.entries(payload.media);
    const priority = allEntries.filter(([path, m]) => !isVideo(path, m.t) && !isAudio(path, m.t) && isPriority(path));
    const audioFiles = allEntries.filter(([path, m]) => isAudio(path, m.t));
    const restImages = allEntries.filter(([path, m]) => !isVideo(path, m.t) && !isAudio(path, m.t) && !isPriority(path));
    const videos = allEntries.filter(([path, m]) => isVideo(path, m.t));

    let urls = {};
    try {
      setBusy(true, "Abriendo… 15%");
      // Fotos del inicio + canciones ANTES de abrir (si no, sale "Sin audio")
      Object.assign(
        urls,
        await decryptMany(key, priority.concat(audioFiles), (done, total) => {
          setBusy(true, "Abriendo… " + Math.max(15, Math.round((done / total) * 55)) + "%");
        })
      );
    } catch {
      return showError("No se pudo cargar. Revisa tu conexión.");
    }

    const style = document.createElement("style");
    style.textContent = swapText(payload.css, urls);
    document.head.appendChild(style);

    const doc = new DOMParser().parseFromString(swapText(payload.html, urls), "text/html");
    const site = doc.getElementById("site");
    if (!site) return showError("No se pudo abrir la página.");

    markPendingMedia(site, urls);

    const imported = document.importNode(site, true);
    document.body.appendChild(imported);

    setBusy(false, "");
    sessionStorage.setItem("km_unlocked", "1");
    document.body.classList.remove("is-locked");
    document.body.classList.add("is-unlocked");
    const gate = document.getElementById("gate");
    if (gate) gate.hidden = true;

    const script = document.createElement("script");
    script.src = URL.createObjectURL(new Blob([swapText(payload.js, urls)], { type: "text/javascript" }));
    document.body.appendChild(script);

    // Resto de fotos en segundo plano (suave)
    decryptMany(key, restImages, null)
      .then((more) => {
        Object.assign(urls, more);
        applyMediaUrls(more);
      })
      .catch(() => {});

    // Videos al final
    decryptMany(key, videos, null)
      .then((more) => applyVideos(more))
      .catch(() => {
        document.querySelectorAll(".film-loading").forEach((el) => {
          el.textContent = "No se pudo cargar el video";
        });
      });
  }

  function unlockAudio() {
    if (window.__kmAudio) return;
    try {
      const n = 800;
      const wav = new Uint8Array(44 + n);
      const v = new DataView(wav.buffer);
      const str = (o, s) => [...s].forEach((c, i) => v.setUint8(o + i, c.charCodeAt(0)));
      str(0, "RIFF"); v.setUint32(4, 36 + n, true); str(8, "WAVE"); str(12, "fmt ");
      v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true);
      v.setUint32(24, 8000, true); v.setUint32(28, 8000, true); v.setUint16(32, 1, true);
      v.setUint16(34, 8, true); str(36, "data"); v.setUint32(40, n, true); wav.fill(128, 44);

      const audio = new Audio();
      audio.setAttribute("playsinline", "");
      audio.preload = "auto";
      audio.src = URL.createObjectURL(new Blob([wav], { type: "audio/wav" }));
      const p = audio.play();
      if (p && p.catch) p.catch(() => {});
      window.__kmAudio = audio;
    } catch {
      // sin audio
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submitBtn.disabled) return;
    unlockAudio();
    errorEl.hidden = true;
    setBusy(true, "Verificando…");
    try {
      const key = await deriveKey(userInput.value, passInput.value);
      await open(key);
    } catch {
      showError("Tu navegador no es compatible. Prueba con otro.");
    }
  }, true);

  const saved = sessionStorage.getItem(KEY_STORE);
  if (saved && window.crypto && crypto.subtle) {
    showResumeScreen("Entrando…");
    crypto.subtle
      .importKey("raw", b64ToBytes(saved), { name: "AES-GCM" }, true, ["decrypt"])
      .then(open)
      .catch(() => {
        sessionStorage.removeItem(KEY_STORE);
        document.body.classList.remove("is-resuming");
        form.querySelectorAll(".gate__field").forEach((el) => {
          el.hidden = false;
        });
        submitBtn.hidden = false;
        const hint = document.querySelector(".gate__hint");
        const title = document.querySelector(".gate__title");
        if (hint) hint.textContent = "Solo para nosotros dos";
        if (title) title.textContent = "Entrar a nuestro mundo";
        setBusy(false, "");
      });
  } else {
    sessionStorage.removeItem("km_unlocked");
    setTimeout(() => userInput.focus(), 150);
  }
})();
