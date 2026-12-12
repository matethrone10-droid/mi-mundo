// Cifra la pagina y sus fotos/videos para publicarla de forma privada.
//
// Lee index.html, script.js, styles.css y las fotos/videos que usa la pagina,
// y escribe en la carpeta docs/ una version cifrada (AES-256-GCM, clave derivada
// del usuario + contrasena con PBKDF2-SHA256). Solo docs/ se sube a GitHub.
//
// El usuario y la contrasena se leen de las constantes USER y PASS de script.js,
// asi que para cambiarlos basta con editarlas ahi y volver a publicar.
//
// Uso:  node cifrar.mjs

import { createCipheriv, createHash, pbkdf2Sync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(fileURLToPath(import.meta.url));
const OUT = join(ROOT, "docs");
const STATE_FILE = join(ROOT, ".cifrado.json"); // local, nunca se sube
// 150k: mucho mas rapido en celular y sigue siendo seguro para esta pagina privada.
const ITERATIONS = 150000;

const MIME = {
  ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif",
  ".webp": "image/webp", ".svg": "image/svg+xml", ".heic": "image/heic", ".avif": "image/avif",
  ".mp4": "video/mp4", ".m4v": "video/mp4", ".mov": "video/quicktime", ".webm": "video/webm",
  ".mp3": "audio/mpeg", ".m4a": "audio/mp4", ".wav": "audio/wav", ".ogg": "audio/ogg",
};

function fail(msg) {
  console.error("\nERROR: " + msg + "\n");
  process.exit(1);
}

const read = (name) => {
  const p = join(ROOT, name);
  if (!existsSync(p)) fail(`No encuentro ${name}`);
  return readFileSync(p, "utf8");
};

const html = read("index.html");
const js = read("script.js");
const css = read("styles.css");

// --- Usuario y contrasena (de script.js) ---
const user = js.match(/const\s+USER\s*=\s*["'`]([^"'`]*)["'`]/)?.[1];
const pass = js.match(/const\s+PASS\s*=\s*["'`]([^"'`]*)["'`]/)?.[1];
if (!user || !pass) fail("No encuentro const USER y const PASS en script.js");
const secret = user.trim().toUpperCase() + "\n" + pass.trim();

// --- Partes publicas de index.html: <head> y la pantalla de acceso ---
const head = html.match(/<head>([\s\S]*?)<\/head>/i)?.[1];
const gate = html.match(/<section class="gate"[\s\S]*?<\/section>/i)?.[0];
if (!head || !gate) fail('No encuentro <head> o <section class="gate"> en index.html');
if (!/id="site"/.test(html)) fail('No encuentro el contenedor id="site" en index.html');

// --- Fotos/videos que usa la pagina ---
const refs = new Set();
for (const text of [html, js, css]) {
  for (const m of text.matchAll(/["'(]\s*((?:\.\/)?FOTOS\/[^"'()<>]+?)\s*["')]/g)) {
    refs.add(m[1].replace(/^\.\//, ""));
  }
}
const media = [...refs].sort();
for (const ref of media) {
  const ext = extname(ref).toLowerCase();
  if (!MIME[ext]) fail(`Tipo de archivo no soportado: ${ref}`);
  if (!existsSync(join(ROOT, decodeURI(ref)))) fail(`La pagina usa ${ref} pero el archivo no existe`);
}

// --- Estado local: sal fija y cache de archivos ya cifrados ---
let state = existsSync(STATE_FILE) ? JSON.parse(readFileSync(STATE_FILE, "utf8")) : null;
const secretTag = createHash("sha256").update("km-check\n" + secret).digest("hex");
if (!state || state.secretTag !== secretTag || state.iterations !== ITERATIONS) {
  // Contrasena nueva (o primera vez): nueva sal y se vuelve a cifrar todo.
  state = { salt: randomBytes(16).toString("base64"), iterations: ITERATIONS, secretTag, files: {} };
}
const key = pbkdf2Sync(secret, Buffer.from(state.salt, "base64"), ITERATIONS, 32, "sha256");

function encrypt(buf) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, c.update(buf), c.final(), c.getAuthTag()]);
}

mkdirSync(join(OUT, "d"), { recursive: true });

const manifest = {};
const keep = new Set();
let reused = 0;
for (const ref of media) {
  const data = readFileSync(join(ROOT, decodeURI(ref)));
  const hash = createHash("sha256").update(data).digest("hex");
  let entry = state.files[ref];
  if (!entry || entry.hash !== hash || !existsSync(join(OUT, "d", entry.file))) {
    entry = { hash, file: randomBytes(12).toString("hex") + ".bin" };
    writeFileSync(join(OUT, "d", entry.file), encrypt(data));
  } else {
    reused++;
  }
  state.files[ref] = entry;
  keep.add(entry.file);
  manifest[ref] = { f: entry.file, t: MIME[extname(ref).toLowerCase()], s: data.length };
}
for (const ref of Object.keys(state.files)) if (!media.includes(ref)) delete state.files[ref];

// Contenido de la pagina (siempre se vuelve a cifrar)
const payloadFile = "p.bin";
writeFileSync(join(OUT, "d", payloadFile), encrypt(Buffer.from(JSON.stringify({ v: 1, html, js, css, media: manifest }))));
keep.add(payloadFile);

// Borrar archivos cifrados viejos
for (const f of readdirSync(join(OUT, "d"))) if (!keep.has(f)) rmSync(join(OUT, "d", f));

// --- Pagina publica (solo la pantalla de acceso) ---
// styles.css solo tiene el diseno (sin fotos ni textos), asi que puede ir sin cifrar.
writeFileSync(join(OUT, "styles.css"), css);

const publicHead = head
  .replace(/<link[^>]+href="styles\.css"[^>]*>/i, "")
  .trim();
const loader = readFileSync(join(ROOT, "acceso.js"), "utf8")
  .replace("__CONFIG__", JSON.stringify({ salt: state.salt, iterations: ITERATIONS, payload: "d/" + payloadFile }));

const page = `<!DOCTYPE html>
<html lang="es">
<head>
  ${publicHead}
  <meta name="robots" content="noindex, nofollow, noarchive, noimageindex" />
  <meta name="referrer" content="no-referrer" />
  <link rel="stylesheet" href="styles.css" />
  <style>
    .gate__submit[disabled] { opacity: .6; cursor: progress; }
    .gate__progress { margin: .25rem 0 0; text-align: center; color: var(--cream-dim); font-size: .9rem; }
  </style>
</head>
<body class="is-locked">
  <div class="lights" aria-hidden="true"></div>

  ${gate.replace(/<p class="gate__error"/, '<p class="gate__progress" id="login-progress" hidden></p>\n        <p class="gate__error"')}

  <script>
${loader}
  </script>
</body>
</html>
`;
writeFileSync(join(OUT, "index.html"), page);
writeFileSync(join(OUT, ".nojekyll"), "");
writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));

console.log(`Listo: pagina cifrada en docs/ (${media.length} fotos/videos, ${media.length - reused} cifrados de nuevo).`);
