// Pantalla de acceso de la version publicada (la usa cifrar.mjs).
// Descifra la pagina y las fotos en el navegador con el usuario y la contrasena.
(() => {
  const CONFIG = __CONFIG__;
  const KEY_STORE = "km_key";
  const BOOT_MS = 3000;

  const form = document.getElementById("login-form");
  const userInput = document.getElementById("login-user");
  const passInput = document.getElementById("login-pass");
  const errorEl = document.getElementById("login-error");
  const progressEl = document.getElementById("login-progress");
  const submitBtn = form.querySelector('button[type="submit"]');

  window.__kmMedia = window.__kmMedia || {};

  const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const bytesToB64 = (bytes) => {
    let s = "";
    bytes.forEach((b) => (s += String.fromCharCode(b)));
    return btoa(s);
  };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

  function isHero(path) {
    return /IMG_3580/i.test(path);
  }

  function swapText(text, urls) {
    for (const [path, url] of Object.entries(urls)) {
      text = text.split(path).join(url);
      const enc = encodeURI(path);
      if (enc !== path) text = text.split(enc).join(url);
    }
    return text;
  }

  async function decryptMany(key, entries, onProgress, target) {
    const urls = target || {};
    const queue = entries.slice();
    let done = 0;
    const total = entries.reduce((n, [, m]) => n + m.s, 0) || 1;

    async function worker() {
      while (queue.length) {
        const [path, m] = queue.shift();
        const data = await fetchDecrypt(key, "d/" + m.f);
        const blobUrl = URL.createObjectURL(new Blob([data], { type: m.t }));
        urls[path] = blobUrl;
        window.__kmMedia[path] = blobUrl;
        if (isAudio(path, m.t)) {
          window.dispatchEvent(new CustomEvent("km-media", { detail: { [path]: blobUrl } }));
        }
        done += m.s;
        if (onProgress) onProgress(done, total);
      }
    }

    const workers = Math.min(3, Math.max(1, entries.length));
    await Promise.all(Array.from({ length: workers }, () => worker()));
    return urls;
  }

  // En iPhone/Android el <video> suele verse negro hasta play.
  // Sacamos un frame y lo usamos de poster (como en web/desktop).
  function primeVideoFrame(video) {
    if (!video || video.dataset.primed === "1") return;
    video.dataset.primed = "1";
    video.setAttribute("preload", "metadata");
    video.setAttribute("playsinline", "");
    video.setAttribute("webkit-playsinline", "");
    video.playsInline = true;

    const paintPoster = () => {
      try {
        if (!video.videoWidth || !video.videoHeight) return false;
        const max = 720;
        const scale = Math.min(1, max / Math.max(video.videoWidth, video.videoHeight));
        const canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.round(video.videoWidth * scale));
        canvas.height = Math.max(1, Math.round(video.videoHeight * scale));
        canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);
        video.poster = canvas.toDataURL("image/jpeg", 0.72);
        return true;
      } catch {
        return false;
      }
    };

    const revealFrame = () => {
      if (paintPoster()) return;
      const wasMuted = video.muted;
      video.dataset.priming = "1";
      video.muted = true;
      const p = video.play();
      const done = () => {
        video.pause();
        try {
          video.currentTime = 0;
        } catch {}
        paintPoster();
        video.muted = wasMuted;
        delete video.dataset.priming;
      };
      if (p && typeof p.then === "function") {
        p.then(done).catch(() => {
          video.muted = wasMuted;
          delete video.dataset.priming;
        });
      } else {
        video.muted = wasMuted;
        delete video.dataset.priming;
      }
    };

    if (video.readyState >= 2) {
      revealFrame();
      return;
    }
    video.addEventListener("loadeddata", revealFrame, { once: true });
    try {
      video.load();
    } catch {}
  }

  function applyMediaUrls(urls) {
    Object.assign(window.__kmMedia, urls);
    document.querySelectorAll("[data-enc-src]").forEach((el) => {
      const path = el.dataset.encSrc;
      const url = urls[path];
      if (!url) return;
      if (el.tagName === "VIDEO") {
        el.setAttribute("preload", "metadata");
        el.src = url;
        primeVideoFrame(el);
      } else if (el.matches("button.shot")) {
        el.setAttribute("data-src", url);
        const img = el.querySelector("img");
        if (img) img.src = url;
      } else if (el.tagName === "IMG") {
        el.src = url;
      } else if (el.tagName === "AUDIO" || el.id === "bg-music") {
        el.src = url;
      }
      delete el.dataset.encSrc;
    });

    // Actualizar playlist de audio si ya cargo
    const audio = document.getElementById("bg-music");
    if (audio) {
      for (const [path, url] of Object.entries(urls)) {
        if (isAudio(path) && (!audio.src || audio.src.startsWith(location.origin) === false || /music\//.test(audio.getAttribute("src") || ""))) {
          if (/gone-gone-gone|o-children/i.test(path)) {
            // lo maneja script via __kmMedia
          }
        }
      }
    }
    window.dispatchEvent(new CustomEvent("km-media", { detail: urls }));
  }

  function markPendingMedia(root, readyUrls) {
    const placeholder =
      "data:image/svg+xml," +
      encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="3" height="4"><rect width="100%" height="100%" fill="#161012"/></svg>');

    root.querySelectorAll("img[src], video[src], audio[src], button.shot[data-src]").forEach((el) => {
      const attrs = el.matches("button.shot") ? ["data-src", "src"] : ["src"];
      attrs.forEach((attr) => {
        const val = el.getAttribute(attr);
        if (!val || !(val.startsWith("FOTOS/") || val.startsWith("music/") || val.startsWith("musica/"))) return;
        if (readyUrls[val]) {
          el.setAttribute(attr, readyUrls[val]);
          if (el.tagName === "VIDEO") {
            el.setAttribute("preload", "metadata");
            primeVideoFrame(el);
          }
          return;
        }
        el.dataset.encSrc = val;
        if (attr === "src" && el.tagName === "IMG") el.setAttribute("src", placeholder);
        if (attr === "src" && (el.tagName === "VIDEO" || el.tagName === "AUDIO")) {
          el.removeAttribute("src");
          if (el.tagName === "VIDEO") {
            el.setAttribute("preload", "metadata");
            el.load();
          }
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
    const hero = allEntries.filter(([path, m]) => !isVideo(path, m.t) && !isAudio(path, m.t) && isHero(path));
    // O Children primero (mas liviana) para que la musica arranque ya
    const audioFiles = allEntries
      .filter(([path, m]) => isAudio(path, m.t))
      .sort(([a], [b]) => Number(/o-children/i.test(b)) - Number(/o-children/i.test(a)));
    const restImages = allEntries.filter(([path, m]) => !isVideo(path, m.t) && !isAudio(path, m.t) && !isHero(path));
    const videos = allEntries.filter(([path, m]) => isVideo(path, m.t));

    const urls = {};
    setBusy(true, "Abriendo…");

    // Hero + musica en paralelo (max 3s). La musica comprimida debe llegar rapido.
    const heroTask = decryptMany(key, hero, null, urls);
    const audioTask = decryptMany(key, audioFiles, null, urls);
    await Promise.race([Promise.all([heroTask, audioTask]), sleep(BOOT_MS)]);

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
    script.src = URL.createObjectURL(new Blob([payload.js], { type: "text/javascript" }));
    document.body.appendChild(script);

    // Si la musica no alcanzo en 3s, termina en cuanto pueda
    audioTask
      .then((more) => applyMediaUrls(more))
      .catch(() => {});

    heroTask
      .catch(() => {})
      .then(() => decryptMany(key, restImages, null, urls))
      .then((more) => applyMediaUrls(more))
      .catch(() => {});

    decryptMany(key, videos, null, urls)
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
