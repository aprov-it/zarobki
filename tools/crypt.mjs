#!/usr/bin/env node
// Szyfrowanie strony: Argon2id (losowa sól) -> klucz AES-256-GCM, treść gzip.
//   node tools/crypt.mjs encrypt private/index.src.html [index.html]
//   node tools/crypt.mjs decrypt [index.html] private/index.src.html
// Hasło: zmienna ZAROBKI_PASSWORD albo pytanie w terminalu. Normalizacja: trim + lowercase.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { gzipSync, gunzipSync } from 'node:zlib';
import { webcrypto as crypto } from 'node:crypto';
import { createInterface } from 'node:readline';
import { argon2id } from 'hash-wasm';

const KDF = { t: 3, m: 65536, p: 1 }; // 3 iteracje, 64 MiB, 1 wątek
const AAD = `zarobki:v1:argon2id:t=${KDF.t}:m=${KDF.m}:p=${KDF.p}`;
const HASH_WASM = { src: 'https://cdn.jsdelivr.net/npm/hash-wasm@4.11.0/dist/argon2.umd.min.js', sri: 'sha384-6mJke07CAj4K6ugAGS0QPHLljuO28/vFpEliPzBQS50ap5NYTFLfJCsgTZs8CvUB' };
// Wczytywany z wyprzedzeniem, żeby document.write odszyfrowanej strony trafił w cache
const CHART_JS = { src: 'https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.js', sri: 'sha384-dug+JxfBvklEQdJ4AYuBBAIScUz0bVN73xpy273gcAwHjb3qI0fXmuYNaNfdyYJG' };
const HINT ="((imie) => `P050L0Ny 4RG0N ${imie}`)('imie').toLowerCase()";
const CSP = [
  "default-src 'none'",
  "script-src 'unsafe-inline' 'wasm-unsafe-eval' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com",
  "style-src 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "img-src data:",
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join('; ');

const b64 = u8 => Buffer.from(u8).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

async function askPassword() {
  if (process.env.ZAROBKI_PASSWORD) return process.env.ZAROBKI_PASSWORD;
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
  let muted = false; // pokazuje tylko prompt, ukrywa wpisywane znaki
  rl._writeToOutput = s => { if (!muted) process.stdout.write(s); };
  const pw = await new Promise(r => { rl.question('Hasło: ', r); muted = true; });
  rl.close(); process.stdout.write('\n');
  return pw;
}

async function deriveKey(password, salt) {
  const raw = await argon2id({
    password: password.trim().toLowerCase(), salt,
    iterations: KDF.t, memorySize: KDF.m, parallelism: KDF.p,
    hashLength: 32, outputType: 'binary',
  });
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

function gate(payload) {
  return `<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow, noarchive">
<title>Zarobki miesięczne</title>
<link rel="preload" as="script" href="${CHART_JS.src}" integrity="${CHART_JS.sri}" crossorigin="anonymous">
<style>
  @import url('https://fonts.googleapis.com/css2?family=Sora:wght@400;600;700&display=swap');
  *{box-sizing:border-box;margin:0;padding:0;}
  body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;font-family:'Sora',sans-serif;background:linear-gradient(135deg,#0a0f1e 0%,#111827 60%,#0d1a2e 100%);color:#d8e6ff;}
  .gate{width:100%;max-width:420px;background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.10);border-radius:20px;padding:2rem 1.5rem;box-shadow:0 20px 60px rgba(0,0,0,0.5);}
  h1{font-size:20px;font-weight:700;margin-bottom:6px;}
  p{font-size:12.5px;color:rgba(180,200,240,0.6);line-height:1.6;}
  form{display:flex;gap:8px;margin:1.25rem 0 0.75rem;}
  input{flex:1;min-width:0;font:inherit;font-size:14px;padding:10px 14px;border-radius:12px;border:1px solid rgba(255,255,255,0.18);background:rgba(0,0,0,0.25);color:#fff;outline:none;}
  input:focus{border-color:#6aaeff;}
  button{font:inherit;font-size:13px;font-weight:600;padding:10px 16px;border-radius:12px;border:none;background:#2a5bba;color:#fff;cursor:pointer;}
  button:disabled{opacity:0.5;cursor:wait;}
  .msg{min-height:18px;font-size:12px;color:rgba(180,200,240,0.7);}
  .msg.err{color:#ff8a8a;}
  .hint{margin-top:1rem;font-size:11.5px;color:rgba(180,200,240,0.55);}
  .hint code{display:block;margin-top:5px;padding:8px 10px;border-radius:8px;background:rgba(0,0,0,0.3);color:#93c5fd;font-size:12px;white-space:normal;word-break:break-word;line-height:1.5;}
  .meta{margin-top:1rem;font-size:10px;color:rgba(180,200,240,0.35);}
</style>
</head>
<body>
<main class="gate">
  <h1>&#128274; Zarobki miesięczne</h1>
  <p>Treść strony jest zaszyfrowana. Wpisz hasło, aby ją odszyfrować w przeglądarce.</p>
  <form id="f" autocomplete="off">
    <input type="password" id="pw" placeholder="Hasło" aria-label="Hasło" autofocus required>
    <button id="b">Odblokuj</button>
  </form>
  <div class="msg" id="m" role="status" aria-live="polite"></div>
  <div class="hint">Podpowiedź &mdash; hasło to:<code>${esc(HINT)}</code></div>
  <div class="meta">Argon2id (t=${KDF.t}, m=${KDF.m / 1024} MiB, p=${KDF.p}, losowa sól) &rarr; AES-256-GCM</div>
</main>
<script id="payload" type="application/json">${JSON.stringify(payload)}</script>
<script src="${HASH_WASM.src}" integrity="${HASH_WASM.sri}" crossorigin="anonymous"></script>
<script>
(()=>{
  const P=JSON.parse(document.getElementById('payload').textContent);
  const u8=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const f=document.getElementById('f'),pw=document.getElementById('pw'),b=document.getElementById('b'),m=document.getElementById('m');
  const say=(t,err)=>{m.textContent=t;m.className='msg'+(err?' err':'');};
  f.addEventListener('submit',async e=>{
    e.preventDefault();
    if(!window.hashwasm){say('Nie udało się wczytać biblioteki Argon2.',true);return;}
    b.disabled=true;say('Wyprowadzanie klucza (Argon2id)…');
    try{
      const raw=await hashwasm.argon2id({password:pw.value.trim().toLowerCase(),salt:u8(P.salt),iterations:P.t,memorySize:P.m,parallelism:P.p,hashLength:32,outputType:'binary'});
      const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
      const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:u8(P.iv),additionalData:new TextEncoder().encode(P.aad)},key,u8(P.ct));
      const html=await new Response(new Blob([pt]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
      document.open();document.write(html);document.close();
    }catch(err){
      b.disabled=false;say('Nieprawidłowe hasło.',true);pw.select();
    }
  });
})();
</script>
</body>
</html>
`;
}

async function encrypt(src, out = 'index.html') {
  const password = await askPassword();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const data = gzipSync(readFileSync(src), { level: 9 });
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(AAD) }, key, data));
  writeFileSync(out, gate({ v: 1, kdf: 'argon2id', ...KDF, aad: AAD, salt: b64(salt), iv: b64(iv), ct: b64(ct) }));
  console.log(`Zaszyfrowano ${src} -> ${out}`);
}

async function decrypt(inp = 'index.html', out) {
  if (!out) throw new Error('Podaj plik wyjściowy, np. private/index.src.html');
  const html = readFileSync(inp, 'utf8');
  const P = JSON.parse(html.match(/<script id="payload" type="application\/json">([^<]*)<\/script>/)[1]);
  if (P.kdf !== 'argon2id' || P.t !== KDF.t || P.m !== KDF.m || P.p !== KDF.p) console.warn('Uwaga: inne parametry KDF w pliku niż w skrypcie');
  const raw = await argon2id({
    password: (await askPassword()).trim().toLowerCase(), salt: unb64(P.salt),
    iterations: P.t, memorySize: P.m, parallelism: P.p, hashLength: 32, outputType: 'binary',
  });
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64(P.iv), additionalData: new TextEncoder().encode(P.aad) }, key, unb64(P.ct));
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, gunzipSync(Buffer.from(pt)));
  console.log(`Odszyfrowano ${inp} -> ${out}`);
}

const [cmd, a, b] = process.argv.slice(2);
if (cmd === 'encrypt' && a) await encrypt(a, b);
else if (cmd === 'decrypt') await decrypt(a, b);
else { console.error('Użycie: node tools/crypt.mjs encrypt <źródło.html> [index.html] | decrypt [index.html] <źródło.html>'); process.exit(1); }
