// Pantalla de acceso de la version publicada (la usa cifrar.mjs).
// Descifra la pagina y las fotos en el navegador con el usuario y la contrasena.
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
    // Evita que el navegador reutilice una version vieja cifrada
    const bust = url.includes("?") ? "&" : "?";
    const res = await fetch(url + bust + "v=" + encodeURIComponent(CONFIG.v || "1"), { cache: "no-store" });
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
    // Si ya hay sesion, no mostrar el formulario otra vez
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

    const workers = Math.min(8, Math.max(3, entries.length));
    await Promise.all(Array.from({ length: workers }, () => worker()));
    return urls;
  }

  function markVideosPending(root) {
    root.querySelectorAll("video").forEach((video) => {
      const src = video.getAttribute("src") || "";
      if (!src.startsWith("FOTOS/")) return;
      video.dataset.encSrc = src;
      video.removeAttribute("src");
      video.setAttribute("preload", "none");
      video.load();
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
    document.querySelectorAll("video[data-enc-src]").forEach((video) => {
      const path = video.dataset.encSrc;
      if (!urls[path]) return;
      video.src = urls[path];
      delete video.dataset.encSrc;
      const tip = video.parentElement?.querySelector(".film-loading");
      if (tip) tip.remove();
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
    const images = allEntries.filter(([path, m]) => !isVideo(path, m.t));
    const videos = allEntries.filter(([path, m]) => isVideo(path, m.t));

    let urls = {};
    try {
      // Todas las fotos antes de abrir, para que la galeria se vea completa
      urls = await decryptMany(key, images, (done, total) => {
        const pct = Math.max(5, Math.round((done / total) * 90));
        setBusy(true, "Cargando fotos… " + pct + "%");
      });
    } catch {
      return showError("No se pudo cargar. Revisa tu conexión.");
    }

    setBusy(true, "Casi listo…");

    const style = document.createElement("style");
    style.textContent = swapText(payload.css, urls);
    document.head.appendChild(style);

    const doc = new DOMParser().parseFromString(swapText(payload.html, urls), "text/html");
    const site = doc.getElementById("site");
    if (!site) return showError("No se pudo abrir la página.");

    markVideosPending(site);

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

    // Videos en segundo plano (ya no bloquean la entrada)
    decryptMany(key, videos, null)
      .then((more) => applyVideos(more))
      .catch(() => {
        document.querySelectorAll(".film-loading").forEach((el) => {
          el.textContent = "No se pudo cargar el video";
        });
      });
  }

  // Los navegadores (sobre todo iPhone) solo dejan sonar audio si empieza con un toque.
  // Al tocar "Entrar" se reproduce un silencio corto en este reproductor, y la pagina
  // lo reutiliza despues para que la musica empiece sola al abrirse.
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
      // sin audio: la musica empezara con el primer toque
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
    // Recarga con sesion guardada: no pedir login otra vez, solo cargar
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
