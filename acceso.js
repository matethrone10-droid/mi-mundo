// Pantalla de acceso de la version publicada (la usa cifrar.mjs).
// Descifra la pagina y las fotos en el navegador con el usuario y la contrasena.
// Optimizado para celular: abre rapido con lo esencial y descarga el resto despues.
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
    const res = await fetch(url);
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

  function showError(text) {
    setBusy(false, "");
    errorEl.textContent = text;
    errorEl.hidden = false;
  }

  function isVideo(path, type) {
    return (type || "").startsWith("video/") || /\.(mp4|m4v|mov|webm)$/i.test(path);
  }

  function isPriority(path) {
    // Primero lo que se ve al abrir (hero + cierre)
    return /IMG_3580|IMG_3522|IMG_3523/i.test(path);
  }

  function applyMediaUrls(root, urls) {
    root.querySelectorAll("[data-enc-src]").forEach((el) => {
      const path = el.dataset.encSrc;
      const url = urls[path];
      if (!url) return;
      if (el.tagName === "VIDEO") {
        el.src = url;
      } else if (el.hasAttribute("data-src") || el.matches("button.shot")) {
        el.setAttribute("data-src", url);
        const img = el.tagName === "IMG" ? el : el.querySelector("img");
        if (img) img.src = url;
      } else if (el.tagName === "IMG") {
        el.src = url;
      }
      delete el.dataset.encSrc;
    });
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

    const workers = Math.min(6, Math.max(2, entries.length));
    await Promise.all(Array.from({ length: workers }, () => worker()));
    return urls;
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
    const priority = allEntries.filter(([path]) => isPriority(path));
    const images = allEntries.filter(([path, m]) => !isVideo(path, m.t) && !isPriority(path));
    const videos = allEntries.filter(([path, m]) => isVideo(path, m.t));

    // 1) Descifrar solo lo esencial para abrir ya
    let urls = {};
    try {
      setBusy(true, "Abriendo… 10%");
      const first = await decryptMany(key, priority, (done, total) => {
        setBusy(true, "Abriendo… " + Math.max(10, Math.round((done / total) * 35)) + "%");
      });
      Object.assign(urls, first);
    } catch {
      return showError("No se pudo cargar. Revisa tu conexión.");
    }

    // 2) Pintar la pagina ya (videos/fotos restantes se llenan despues)
    const placeholder =
      "data:image/svg+xml," +
      encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="8" height="10"><rect width="100%" height="100%" fill="#161012"/></svg>');

    const style = document.createElement("style");
    style.textContent = swapText(payload.css, urls);
    document.head.appendChild(style);

    const doc = new DOMParser().parseFromString(swapText(payload.html, urls), "text/html");
    const site = doc.getElementById("site");
    if (!site) return showError("No se pudo abrir la página.");

    // Fotos/videos que aun no estan: placeholder + marca para rellenar despues
    site.querySelectorAll("img[src], video[src], [data-src]").forEach((el) => {
      ["src", "data-src"].forEach((attr) => {
        const val = el.getAttribute(attr);
        if (!val || !val.startsWith("FOTOS/")) return;
        el.dataset.encSrc = val;
        if (attr === "src" && el.tagName === "IMG") el.setAttribute("src", placeholder);
        if (attr === "src" && el.tagName === "VIDEO") {
          el.removeAttribute("src");
          el.load();
        }
        if (attr === "data-src") el.setAttribute("data-src", "");
      });
    });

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

    // 3) Resto de fotos en segundo plano
    decryptMany(key, images, null)
      .then((more) => {
        Object.assign(urls, more);
        applyMediaUrls(document, more);
      })
      .catch(() => {});

    // 4) Videos al final (lo mas pesado)
    decryptMany(key, videos, null)
      .then((more) => {
        Object.assign(urls, more);
        document.querySelectorAll("video[data-enc-src]").forEach((video) => {
          const path = video.dataset.encSrc;
          if (more[path]) {
            video.src = more[path];
            video.removeAttribute("data-enc-src");
          }
        });
        applyMediaUrls(document, more);
      })
      .catch(() => {});
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (submitBtn.disabled) return;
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
    crypto.subtle
      .importKey("raw", b64ToBytes(saved), { name: "AES-GCM" }, true, ["decrypt"])
      .then(open)
      .catch(() => sessionStorage.removeItem(KEY_STORE));
  } else {
    sessionStorage.removeItem("km_unlocked");
    setTimeout(() => userInput.focus(), 150);
  }
})();
