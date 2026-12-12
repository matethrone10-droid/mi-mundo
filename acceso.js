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
    const res = await fetch(url, { cache: "no-cache" });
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

    // Guardar la clave solo en esta pestana (se borra al cerrarla)
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
    sessionStorage.setItem(KEY_STORE, bytesToB64(raw));

    // Descifrar fotos y videos
    const entries = Object.entries(payload.media);
    const total = entries.reduce((n, [, m]) => n + m.s, 0) || 1;
    let done = 0;
    const urls = {};
    const queue = entries.slice();
    async function worker() {
      while (queue.length) {
        const [path, m] = queue.shift();
        const data = await fetchDecrypt(key, "d/" + m.f);
        urls[path] = URL.createObjectURL(new Blob([data], { type: m.t }));
        done += m.s;
        setBusy(true, "Abriendo… " + Math.round((done / total) * 100) + "%");
      }
    }
    try {
      await Promise.all([worker(), worker(), worker(), worker()]);
    } catch {
      return showError("No se pudo cargar. Revisa tu conexión.");
    }

    const swap = (text) => {
      for (const [path, url] of Object.entries(urls)) {
        text = text.split(path).join(url);
        const enc = encodeURI(path);
        if (enc !== path) text = text.split(enc).join(url);
      }
      return text;
    };

    // Insertar la pagina descifrada
    const doc = new DOMParser().parseFromString(swap(payload.html), "text/html");
    const site = doc.getElementById("site");
    if (!site) return showError("No se pudo abrir la página.");

    const style = document.createElement("style");
    style.textContent = swap(payload.css);
    document.head.appendChild(style);
    document.body.appendChild(document.importNode(site, true));

    setBusy(false, "");
    sessionStorage.setItem("km_unlocked", "1");
    const script = document.createElement("script");
    script.src = URL.createObjectURL(new Blob([swap(payload.js)], { type: "text/javascript" }));
    document.body.appendChild(script);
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

  // Si ya entraste en esta pestana, abrir directo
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
