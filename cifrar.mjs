// Cifra la pagina y sus fotos/videos para publicarla de forma privada.
//
// Lee index.html, script.js, styles.css y las fotos/videos que usa la pagina,
// comprime medios para web y escribe en docs/ una version cifrada.
//
// Uso:  node cifrar.mjs

import { createCipheriv, createHash, pbkdf2Sync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import sharp from "sharp";

const execFileAsync = promisify(execFile);
const ROOT = dirname(fileURLToPath(import.meta.url));
const OUT = join(ROOT, "docs");
const STATE_FILE = join(ROOT, ".cifrado.json");
const ITERATIONS = 150000;
// Si cambias esto, se vuelven a comprimir/cifrar todos los medios.
const OPT_TAG = "web-v5-webp-1000-q72-mp3-96k";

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

function findFfmpeg() {
  const candidates = [
    "ffmpeg",
    "C:\\Users\\DanyelSG\\AppData\\Local\\Microsoft\\WinGet\\Packages\\Gyan.FFmpeg_Microsoft.Winget.Source_8wekyb3d8bbwe\\ffmpeg-9.0.1-full_build\\bin\\ffmpeg.exe",
  ];
  return candidates[0];
}

const read = (name) => {
  const p = join(ROOT, name);
  if (!existsSync(p)) fail(`No encuentro ${name}`);
  return readFileSync(p, "utf8");
};

const html = read("index.html");
const js = read("script.js");
const css = read("styles.css");

const user = js.match(/const\s+USER\s*=\s*["'`]([^"'`]*)["'`]/)?.[1];
const pass = js.match(/const\s+PASS\s*=\s*["'`]([^"'`]*)["'`]/)?.[1];
if (!user || !pass) fail("No encuentro const USER y const PASS en script.js");
const secret = user.trim().toUpperCase() + "\n" + pass.trim();

const head = html.match(/<head>([\s\S]*?)<\/head>/i)?.[1];
const gate = html.match(/<section class="gate"[\s\S]*?<\/section>/i)?.[0];
if (!head || !gate) fail('No encuentro <head> o <section class="gate"> en index.html');
if (!/id="site"/.test(html)) fail('No encuentro el contenedor id="site" en index.html');

const refs = new Set();
for (const text of [html, js, css]) {
  // Permite espacios y parentesis en nombres (ej. "foto (1).jpeg")
  for (const m of text.matchAll(/["']\s*((?:\.\/)?(?:FOTOS|musica|music)\/[^"']+?)\s*["']/g)) {
    refs.add(m[1].replace(/^\.\//, ""));
  }
}
let media = [...refs].sort();
const skipped = [];
media = media.filter((ref) => {
  const ext = extname(ref).toLowerCase();
  if (!MIME[ext]) fail(`Tipo de archivo no soportado: ${ref}`);
  const full = join(ROOT, decodeURI(ref));
  if (existsSync(full)) return true;
  if (ref.startsWith("musica/") || ref.startsWith("music/")) {
    skipped.push(ref);
    console.warn(`Aviso: falta ${ref}. La musica no se publicara hasta que la agregues.`);
    return false;
  }
  fail(`La pagina usa ${ref} pero el archivo no existe`);
  return false;
});

let htmlForPayload = html;
let jsForPayload = js;
for (const ref of skipped) {
  // Quitar referencias al audio faltante para que la pagina cifrada no se rompa
  htmlForPayload = htmlForPayload.split(ref).join("");
  jsForPayload = jsForPayload.split(ref).join("");
}

let state = existsSync(STATE_FILE) ? JSON.parse(readFileSync(STATE_FILE, "utf8")) : null;
const secretTag = createHash("sha256").update("km-check\n" + secret).digest("hex");
if (!state || state.secretTag !== secretTag || state.iterations !== ITERATIONS || state.optTag !== OPT_TAG) {
  state = {
    salt: state?.salt && state.secretTag === secretTag && state.iterations === ITERATIONS
      ? state.salt
      : randomBytes(16).toString("base64"),
    iterations: ITERATIONS,
    secretTag,
    optTag: OPT_TAG,
    files: {},
  };
}
const key = pbkdf2Sync(secret, Buffer.from(state.salt, "base64"), ITERATIONS, 32, "sha256");

function encrypt(buf) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, c.update(buf), c.final(), c.getAuthTag()]);
}

function isVideoExt(ext) {
  return [".mp4", ".m4v", ".mov", ".webm"].includes(ext);
}

function isAudioExt(ext) {
  return [".mp3", ".m4a", ".wav", ".ogg"].includes(ext);
}

async function optimizeForWeb(ref, raw) {
  const ext = extname(ref).toLowerCase();

  if (isAudioExt(ext)) {
    // Comprimir mp3 para que la musica arranque rapido en celular
    const dir = mkdtempSync(join(tmpdir(), "km-aud-"));
    const input = join(dir, "in" + ext);
    const output = join(dir, "out.mp3");
    writeFileSync(input, raw);
    try {
      await execFileAsync(
        findFfmpeg(),
        ["-y", "-i", input, "-vn", "-c:a", "libmp3lame", "-b:a", "96k", "-ac", "2", "-ar", "44100", output],
        { windowsHide: true, maxBuffer: 20 * 1024 * 1024 }
      );
      const out = readFileSync(output);
      rmSync(dir, { recursive: true, force: true });
      if (out.length > 0 && out.length < raw.length) {
        return { data: out, mime: "audio/mpeg" };
      }
    } catch (err) {
      rmSync(dir, { recursive: true, force: true });
      console.warn(`Aviso: no pude comprimir audio ${ref}, uso original. (${err.message || err})`);
    }
    return { data: raw, mime: MIME[ext] || "audio/mpeg" };
  }

  if (isVideoExt(ext)) {
    const dir = mkdtempSync(join(tmpdir(), "km-vid-"));
    const input = join(dir, "in" + ext);
    const output = join(dir, "out.mp4");
    writeFileSync(input, raw);
    try {
      await execFileAsync(
        findFfmpeg(),
        [
          "-y", "-i", input,
          "-vf", "scale='min(720,iw)':-2",
          "-c:v", "libx264", "-crf", "30", "-preset", "veryfast",
          "-c:a", "aac", "-b:a", "96k",
          "-movflags", "+faststart",
          output,
        ],
        { windowsHide: true, maxBuffer: 20 * 1024 * 1024 }
      );
      const out = readFileSync(output);
      rmSync(dir, { recursive: true, force: true });
      return { data: out, mime: "video/mp4" };
    } catch (err) {
      rmSync(dir, { recursive: true, force: true });
      console.warn(`Aviso: no pude comprimir video ${ref}, uso original. (${err.message || err})`);
      return { data: raw, mime: MIME[ext] };
    }
  }

  // Imagenes: WebP liviano (los originales en FOTOS/ no se tocan)
  try {
    const data = await sharp(raw)
      .rotate()
      .resize({ width: 1000, height: 1000, fit: "inside", withoutEnlargement: true })
      .webp({ quality: 72 })
      .toBuffer();
    return { data, mime: "image/webp" };
  } catch (err) {
    console.warn(`Aviso: no pude comprimir imagen ${ref}, uso original. (${err.message || err})`);
    return { data: raw, mime: MIME[ext] };
  }
}

mkdirSync(join(OUT, "d"), { recursive: true });

const manifest = {};
const keep = new Set();
let reused = 0;
let savedBytes = 0;

for (const ref of media) {
  const raw = readFileSync(join(ROOT, decodeURI(ref)));
  const hash = createHash("sha256").update(OPT_TAG).update(raw).digest("hex");
  let entry = state.files[ref];

  if (!entry || entry.hash !== hash || !existsSync(join(OUT, "d", entry.file))) {
    process.stdout.write(`Comprimiendo ${ref}... `);
    const optimized = await optimizeForWeb(ref, raw);
    entry = {
      hash,
      file: randomBytes(12).toString("hex") + ".bin",
      mime: optimized.mime,
      size: optimized.data.length,
    };
    writeFileSync(join(OUT, "d", entry.file), encrypt(optimized.data));
    savedBytes += Math.max(0, raw.length - optimized.data.length);
    console.log(`${(raw.length / 1024).toFixed(0)}KB -> ${(optimized.data.length / 1024).toFixed(0)}KB`);
  } else {
    reused++;
  }

  state.files[ref] = entry;
  keep.add(entry.file);
  manifest[ref] = {
    f: entry.file,
    t: entry.mime || MIME[extname(ref).toLowerCase()],
    s: entry.size || raw.length,
  };
}

for (const ref of Object.keys(state.files)) if (!media.includes(ref)) delete state.files[ref];

// Nombre unico por publicacion para romper cache del navegador
const payloadFile = "p-" + Date.now().toString(36) + ".bin";
writeFileSync(
  join(OUT, "d", payloadFile),
  encrypt(Buffer.from(JSON.stringify({ v: 1, html: htmlForPayload, js: jsForPayload, css, media: manifest })))
);
keep.add(payloadFile);
// limpiar payloads viejos
for (const f of readdirSync(join(OUT, "d"))) {
  if (/^p([.-].*)?\.bin$/i.test(f) && f !== payloadFile) {
    rmSync(join(OUT, "d", f), { force: true });
  }
}

for (const f of readdirSync(join(OUT, "d"))) if (!keep.has(f)) rmSync(join(OUT, "d", f));

writeFileSync(join(OUT, "styles.css"), css);

const publicHead = head
  .replace(/<link[^>]+href="styles\.css"[^>]*>/i, "")
  .trim();
const buildId = Date.now().toString(36);
const loader = readFileSync(join(ROOT, "acceso.js"), "utf8")
  .replace("__CONFIG__", JSON.stringify({
    salt: state.salt,
    iterations: ITERATIONS,
    payload: "d/" + payloadFile,
    v: buildId,
  }));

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

const totalOut = Object.values(manifest).reduce((n, m) => n + m.s, 0);
console.log(`Listo: docs/ (${media.length} medios, ${media.length - reused} nuevos). Peso web ~${(totalOut / 1024 / 1024).toFixed(1)} MB. Ahorrados ~${(savedBytes / 1024 / 1024).toFixed(1)} MB.`);
