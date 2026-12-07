/* ===== Translations & Ciphers Definition ===== */
const I18N = {
  en: {
    lblOldest: "historical · classical",
    lblNewest: "modern · quantum-safe",
    pause: "Pause",
    resume: "Resume",
    lblSpeed: "Speed",
    lblCustomMsg: "Custom msg",
    customPlaceholder: "Type custom...",
    lblPlainLab: "◂ plaintext",
    lblCipherLab: "ciphertext ▸",
    lblHowItWorks: "How it works",
    lblWhyBreak: "Why it breaks (or not)",
    lblParams: "Parameters",
    secLevel: "Security level",
    wheelPlain: "plain",
    wheelCipher: "cipher",
    ariaCiphers: "Ciphers",
    ariaPrev: "Previous",
    ariaNext: "Next",
    lblInsideGate: "Inside the gate right now",
    listBtn: "☰ List",
    listClose: "✕ Close",
    allCiphers: "ALL CIPHERS",
    waiting: "waiting for first character…",
    rotatorsPos: "Rotors position",
    dhActive: "Diffie-Hellman key exchange active",
    kyberActive: "ML-KEM (Kyber) lattice encapsulation active",
    strLevels: ['', 'Breaks in seconds', 'Breaks with pencil & paper', 'Breaks in hours or days', 'Historical masterpiece, broken', 'Obsolete', 'Legacy, weakened', 'Secure with large keys', 'Strong, no practical attack', 'Extremely strong', 'Top-tier security'],
    scaleNote: "Scale: practical security today against classical computers, at the key size shown (1 = trivial, 10 = no known practical attack). Quantum risks are noted in the label.",
    demoBadge: "Illustration only",
    paramLabels: {
      Algorithm: "Algorithm",
      Foundation: "Foundation",
      "Public key ek": "Public key ek",
      "Ciphertext c": "Ciphertext c",
      "Shared secret": "Shared secret",
      "Quantum safety": "Quantum safety",
      Key: "Key",
      "Key space": "Key space",
      "Processing": "Processing",
      Block: "Block",
      Rounds: "Rounds",
      Mode: "Mode",
      Protocol: "Protocol",
      "Generator g": "Generator g",
      "Alice public A": "Alice public A",
      "Bob public B": "Bob public B",
      "Group size": "Group size",
      "Public e": "Public e",
      "Key size": "Key size",
      Curve: "Curve",
      "Tag": "Tag",
      "Usage": "Usage",
      "State": "State",
      "Operation": "Operation",
      "Rotors": "Rotors",
      "Start position": "Start position",
      "Plugboard": "Plugboard",
      Keyword: "Keyword",
      Keys: "Keys",
      "Prime p": "Prime p",
      "Modulus n": "Modulus n"
    }
  },
  fi: {
    lblOldest: "historiallinen · klassinen",
    lblNewest: "moderni · kvanttiturva",
    pause: "Tauko",
    resume: "Jatka",
    lblSpeed: "Nopeus",
    lblCustomMsg: "Oma viesti",
    customPlaceholder: "Kirjoita oma...",
    lblPlainLab: "◂ selkoteksti",
    lblCipherLab: "salateksti ▸",
    lblHowItWorks: "Näin se toimii",
    lblWhyBreak: "Miksi se murtuu (tai ei)",
    lblParams: "Parametrit",
    secLevel: "Turvataso",
    wheelPlain: "selkoteksti",
    wheelCipher: "salateksti",
    ariaCiphers: "Salaukset",
    ariaPrev: "Edellinen",
    ariaNext: "Seuraava",
    lblInsideGate: "Portin sisällä juuri nyt",
    listBtn: "☰ Lista",
    listClose: "✕ Sulje",
    allCiphers: "KAIKKI KRYPTAUKSET",
    waiting: "odottaa ensimmäistä merkkiä…",
    rotatorsPos: "Roottoreiden asento",
    dhActive: "Diffie-Hellman avaintenvaihto aktiivinen",
    kyberActive: "ML-KEM (Kyber) hila-avain kapseloitu",
    strLevels: ['', 'Murtuu sekunneissa', 'Murtuu kynällä ja paperilla', 'Murtuu tunneissa tai vuorokausissa', 'Historiallinen mestariteos, murrettu', 'Vanhentunut', 'Perintöjärjestelmä, heikentynyt', 'Turvallinen suurilla avaimilla', 'Vahva, ei käytännön hyökkäystä', 'Erittäin vahva', 'Huippuvahva'],
    scaleNote: "Asteikko: käytännön turva nykyään perinteisiä tietokoneita vastaan näytetyllä avainkoolla (1 = triviaali, 10 = ei tunnettua käytännön hyökkäystä). Kvanttiriskit mainitaan selitteessä.",
    demoBadge: "Vain havainnollistus",
    paramLabels: {
      Algorithm: "Algoritmi",
      Foundation: "Perusta",
      "Public key ek": "Julkinen avain ek",
      "Ciphertext c": "Salateksti c",
      "Shared secret": "Jaettu salaisuus",
      "Quantum safety": "Kvanttiturva",
      Key: "Avain",
      "Key space": "Avainavaruus",
      "Processing": "Käsittely",
      Block: "Lohko",
      Rounds: "Kierrokset",
      Mode: "Tila",
      Protocol: "Protokolla",
      "Generator g": "Generoija g",
      "Alice public A": "Alice julkinen A",
      "Bob public B": "Bob julkinen B",
      "Group size": "Ryhmäkoko",
      "Public e": "Julkinen e",
      "Key size": "Avainkoko",
      Curve: "Käyrä",
      "Tag": "Tunniste",
      "Usage": "Käyttö",
      "State": "Tila",
      "Operation": "Toiminta",
      "Rotors": "Roottorit",
      "Start position": "Aloitusasento",
      "Plugboard": "Kytkentätaulu",
      Keyword: "Avainsana",
      Keys: "Avaimet",
      "Prime p": "Alkuluku p",
      "Modulus n": "Moduli n"
    }
  }
};

const CIPHERS = (() => {
'use strict';
const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', HEXSET = '0123456789ABCDEF';
const fold = s => s.normalize('NFD').replace(/[̀-ͯ]/g, '');
const isL = c => /[A-Za-z]/.test(c);
const hx = CR.hex;
const emitHex = (bytes, emit, cls) => emit(hx(bytes), cls);

function shiftEngine(shift) {
  let last = '';
  return { direct: true, map(ch) {
    if (!isL(ch)) return ch;
    const base = ch <= 'Z' ? 65 : 97, o = String.fromCharCode((ch.charCodeAt(0) - base + shift) % 26 + base);
    last = `${ch.toUpperCase()} → ${o.toUpperCase()}`; return o; }, status: () => last };
}
function atbashEngine() {
  let last = '';
  return { direct: true, map(ch) {
    if (!isL(ch)) return ch;
    const base = ch <= 'Z' ? 65 : 97, o = String.fromCharCode(base + (25 - (ch.charCodeAt(0) - base)));
    last = `${ch.toUpperCase()} (Atbash) → ${o.toUpperCase()}`; return o; }, status: () => last };
}
function vigEngine(key) {
  const K = [...key].map(c => c.charCodeAt(0) - 65); let i = 0, last = '';
  return { direct: true, map(ch) {
    if (!isL(ch)) return ch;
    const base = ch <= 'Z' ? 65 : 97, kk = K[i % K.length]; i++;
    const o = String.fromCharCode((ch.charCodeAt(0) - base + kk) % 26 + base);
    last = `${ch.toUpperCase()} + ${A[kk]}(${kk}) → ${o.toUpperCase()}`; return o; }, status: () => last };
}

function enigmaEngine(startStr, plugStr) {
  const W = ['EKMFLGDQVZNTOWYHXUSPAIBRCJ', 'AJDKSIRUXBLHWTMCQGZNPYFVOE', 'BDFHJLCPRTXVZNYEIWGAKMUSQO'].map(s => [...s].map(c => c.charCodeAt(0) - 65));
  const Wi = W.map(w => { const r = []; w.forEach((v, i) => r[v] = i); return r; });
  const REF = [...'YRUHQSLDPXNGOKMIEBFZCWVJAT'].map(c => c.charCodeAt(0) - 65);
  const plug = A.split('').map((_, i) => i); plugStr.split(' ').filter(Boolean).forEach(p => { const a = p.charCodeAt(0) - 65, b = p.charCodeAt(1) - 65; plug[a] = b; plug[b] = a; });
  const pos = [...startStr].map(c => c.charCodeAt(0) - 65); let last = '';
  const fwd = (w, p, c) => (w[(c + p) % 26] - p + 26) % 26, bwd = (w, p, c) => (w[(c + p) % 26] - p + 26) % 26;
  return { direct: true, pos: () => pos.map(p => A[p]).join(' '), map(ch) {
    if (!/[A-Z]/.test(ch)) return ch;
    if (pos[1] === 4) { pos[0] = (pos[0] + 1) % 26; pos[1] = (pos[1] + 1) % 26; } else if (pos[2] === 21) pos[1] = (pos[1] + 1) % 26;
    pos[2] = (pos[2] + 1) % 26;
    let c = plug[ch.charCodeAt(0) - 65];
    c = fwd(W[2], pos[2], c); c = fwd(W[1], pos[1], c); c = fwd(W[0], pos[0], c);
    c = REF[c];
    c = bwd(Wi[0], pos[0], c); c = bwd(Wi[1], pos[1], c); c = bwd(Wi[2], pos[2], c);
    c = plug[c]; last = `${ch} → ${A[c]}   rotors ${pos.map(p => A[p]).join(' ')}`; return A[c]; },
    status: () => last };
}

function skytaleEngine(cols, rows) {
  const n = cols * rows; let buf = [], last = '';
  const enc = t => { let o = ''; for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) o += t[r * cols + c]; return o; };
  return { feed(ch, emit) { buf.push(ch);
    while (buf.length >= n) { const blk = buf.splice(0, n).reverse().join(''), ct = enc(blk);
      last = `${blk.match(new RegExp('.{' + cols + '}', 'g')).join('·')} → ${ct}`; emit(ct); } }, status: () => last };
}

function rc4Gen(key) {
  const S = Uint8Array.from({ length: 256 }, (_, i) => i); let j = 0, i = 0;
  for (let k = 0; k < 256; k++) { j = (j + S[k] + key[k % key.length]) & 255; [S[k], S[j]] = [S[j], S[k]]; }
  j = 0;
  return () => { i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]]; return S[(S[i] + S[j]) & 255]; };
}

const cbc = (size, f, iv) => () => CR.cbcEngine(size, f, iv);

function xorStream(ksNext) {
  let last = '';
  return { feed(ch, emit) { const b = CR.utf8(ch), o = Uint8Array.from(b, x => x ^ ksNext()); last = `${hx(b)} ⊕ keystream → ${hx(o)}`; emitHex(o, emit); }, status: () => last };
}
function rc4Engine(key) { return xorStream(rc4Gen(key)); }
function ctrEngine(ks) {
  const nonce = CR.rnd(12); let ctr = 0, buf = [];
  return xorStream(() => { if (!buf.length) { const b = new Uint8Array(16); b.set(nonce); new DataView(b.buffer).setUint32(12, ctr++, false); buf = Array.from(CR.aesEnc(ks, b)); } return buf.shift(); });
}
function chachaEngine(key) {
  const nonce = CR.rnd(12); let msgNo = 0, blk = 1, buf = [], ct = [], last = '';
  const next = () => { if (!buf.length) buf = Array.from(CR.chachaBlock(key, blk++, nonce)); return buf.shift(); };
  const setNonce = () => { new DataView(nonce.buffer).setUint32(8, msgNo, false); blk = 1; buf = []; ct = []; };
  setNonce();
  return { feed(ch, emit) { const b = CR.utf8(ch), o = Uint8Array.from(b, x => x ^ next()); ct.push(...o); last = `${hx(b)} ⊕ keystream → ${hx(o)}`; emitHex(o, emit); },
    end(emit) { const tag = CR.aeadTag(key, nonce, Uint8Array.from(ct)); last = `Poly1305 tag: ${hx(tag)}`; emitHex(tag, emit, 1); msgNo++; setNonce(); }, status: () => last };
}
function rsaEngine(k) {
  const size = k.bytes - 1; let buf = [], last = '';
  return { feed(ch, emit) { for (const b of CR.utf8(ch)) buf.push(b);
    while (buf.length >= size) { const blk = Uint8Array.from(buf.splice(0, size)), m = CR.bigFromBytes(blk), c = CR.modpow(m, k.e, k.n);
      last = `c = m^e mod n   (m = ${hx(blk).slice(0, 16)}…)`; emitHex(CR.bigToBytes(c, k.bytes), emit); } }, status: () => last };
}
function eccEngine(secret) {
  let ctr = 0, buf = [];
  return xorStream(() => { if (!buf.length) { const i = new Uint8Array(36); i.set(secret); new DataView(i.buffer).setUint32(32, ctr++, false); buf = Array.from(CR.sha256(i)); } return buf.shift(); });
}
const MLKEM = (() => {
  'use strict';
  const Q = 3329, K = 3, ETA1 = 2, ETA2 = 2, DU = 10, DV = 4;
  const M64 = (1n << 64n) - 1n;
  const rol = (x, n) => n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
  const RC = (() => { let R = 1; const out = []; for (let t = 0; t < 24; t++) { let rc = 0n; for (let j = 0; j < 7; j++) { R = ((R << 1) ^ ((R >> 7) * 0x71)) & 0xff; if (R & 2) rc ^= 1n << BigInt((1 << j) - 1); } out.push(rc); } return out; })();
  function keccakF(A) {
    for (let r = 0; r < 24; r++) {
      const C = []; for (let x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
      for (let x = 0; x < 5; x++) { const D = C[(x + 4) % 5] ^ rol(C[(x + 1) % 5], 1); for (let y = 0; y < 5; y++) A[x + 5 * y] ^= D; }
      let x = 1, y = 0, cur = A[1];
      for (let t = 0; t < 24; t++) { const rr = ((t + 1) * (t + 2) / 2) % 64, Y = (2 * x + 3 * y) % 5; x = y; y = Y; const tmp = A[x + 5 * y]; A[x + 5 * y] = rol(cur, rr); cur = tmp; }
      for (let yy = 0; yy < 5; yy++) { const T = A.slice(5 * yy, 5 * yy + 5); for (let xx = 0; xx < 5; xx++) A[xx + 5 * yy] = T[xx] ^ ((~T[(xx + 1) % 5] & M64) & T[(xx + 2) % 5]); }
      A[0] ^= RC[r];
    }
  }
  function sponge(rate, suffix, data, outLen) {
    const A = new Array(25).fill(0n);
    const buf = new Uint8Array(Math.ceil((data.length + 1) / rate) * rate); buf.set(data); buf[data.length] ^= suffix; buf[buf.length - 1] ^= 0x80;
    for (let off = 0; off < buf.length; off += rate) {
      for (let i = 0; i < rate / 8; i++) { let l = 0n; for (let b = 7; b >= 0; b--) l = (l << 8n) | BigInt(buf[off + 8 * i + b]); A[i] ^= l; }
      keccakF(A);
    }
    const out = new Uint8Array(outLen); let pos = 0;
    for (;;) {
      for (let i = 0; i < rate / 8 && pos < outLen; i++) { let l = A[i]; for (let b = 0; b < 8 && pos < outLen; b++) { out[pos++] = Number(l & 0xffn); l >>= 8n; } }
      if (pos >= outLen) return out; keccakF(A);
    }
  }
  const sha3_256 = d => sponge(136, 0x06, d, 32), sha3_512 = d => sponge(72, 0x06, d, 64);
  const shake128 = (d, n) => sponge(168, 0x1f, d, n), shake256 = (d, n) => sponge(136, 0x1f, d, n);
  const cat = (...a) => { const o = new Uint8Array(a.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
  const md = x => ((x % Q) + Q) % Q;
  const brv7 = i => { let r = 0; for (let b = 0; b < 7; b++) if (i & (1 << b)) r |= 1 << (6 - b); return r; };
  const pw = (b, e) => { let r = 1; for (let i = 0; i < e; i++) r = r * b % Q; return r; };
  const ZETA = Array.from({ length: 128 }, (_, i) => pw(17, brv7(i)));
  const GAMMA = Array.from({ length: 128 }, (_, i) => pw(17, 2 * brv7(i) + 1));
  function ntt(a) { const f = a.slice(); let i = 1; for (let len = 128; len >= 2; len >>= 1) for (let s = 0; s < 256; s += 2 * len) { const z = ZETA[i++]; for (let j = s; j < s + len; j++) { const t = z * f[j + len] % Q; f[j + len] = md(f[j] - t); f[j] = (f[j] + t) % Q; } } return f; }
  function nttInv(a) { const f = a.slice(); let i = 127; for (let len = 2; len <= 128; len <<= 1) for (let s = 0; s < 256; s += 2 * len) { const z = ZETA[i--]; for (let j = s; j < s + len; j++) { const t = f[j]; f[j] = (t + f[j + len]) % Q; f[j + len] = z * md(f[j + len] - t) % Q; } } return f.map(x => x * 3303 % Q); }
  function mulNTT(f, g) { const h = new Array(256); for (let i = 0; i < 128; i++) { const a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1]; h[2 * i] = (a0 * b0 + a1 * b1 % Q * GAMMA[i]) % Q; h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q; } return h; }
  const padd = (a, b) => a.map((x, i) => (x + b[i]) % Q), psub = (a, b) => a.map((x, i) => md(x - b[i]));
  function sampleNTT(seed) {
    for (let len = 840; ; len *= 3) { const B = shake128(seed, len), a = []; let i = 0;
      while (a.length < 256 && i + 2 < B.length) { const d1 = B[i] + 256 * (B[i + 1] & 15), d2 = (B[i + 1] >> 4) + 16 * B[i + 2]; if (d1 < Q) a.push(d1); if (d2 < Q && a.length < 256) a.push(d2); i += 3; }
      if (a.length === 256) return a; }
  }
  function cbd(B, eta) { const bit = k => (B[k >> 3] >> (k & 7)) & 1, f = new Array(256);
    for (let i = 0; i < 256; i++) { let x = 0, y = 0; for (let j = 0; j < eta; j++) { x += bit(2 * i * eta + j); y += bit(2 * i * eta + eta + j); } f[i] = md(x - y); } return f; }
  const prf = (eta, s, b) => shake256(cat(s, Uint8Array.of(b)), 64 * eta);
  function enc(f, d) { const o = new Uint8Array(32 * d); for (let i = 0; i < 256; i++) for (let b = 0; b < d; b++) if ((f[i] >> b) & 1) { const p = i * d + b; o[p >> 3] |= 1 << (p & 7); } return o; }
  function dec(B, d) { const f = new Array(256); for (let i = 0; i < 256; i++) { let v = 0; for (let b = 0; b < d; b++) { const p = i * d + b; v |= ((B[p >> 3] >> (p & 7)) & 1) << b; } f[i] = d === 12 ? v % Q : v; } return f; }
  const comp = (x, d) => Math.floor(((x << d) + 1664) / Q) & ((1 << d) - 1);
  const decomp = (y, d) => (y * Q + (1 << (d - 1))) >> d;
  const genA = rho => Array.from({ length: K }, (_, i) => Array.from({ length: K }, (_, j) => sampleNTT(cat(rho, Uint8Array.of(j, i)))));
  const zero = () => new Array(256).fill(0);
  function pkeKeyGen(d) {
    const g = sha3_512(cat(d, Uint8Array.of(K))), rho = g.slice(0, 32), sigma = g.slice(32), A = genA(rho); let n = 0;
    const s = [], e = []; for (let i = 0; i < K; i++) s.push(ntt(cbd(prf(ETA1, sigma, n++), ETA1))); for (let i = 0; i < K; i++) e.push(ntt(cbd(prf(ETA1, sigma, n++), ETA1)));
    const t = []; for (let i = 0; i < K; i++) { let acc = e[i]; for (let j = 0; j < K; j++) acc = padd(acc, mulNTT(A[i][j], s[j])); t.push(acc); }
    return { ek: cat(...t.map(p => enc(p, 12)), rho), dk: cat(...s.map(p => enc(p, 12))) };
  }
  function pkeEncrypt(ek, m, r) {
    const t = []; for (let i = 0; i < K; i++) t.push(dec(ek.slice(384 * i, 384 * (i + 1)), 12)); const rho = ek.slice(384 * K), A = genA(rho); let n = 0;
    const y = [], e1 = []; for (let i = 0; i < K; i++) y.push(ntt(cbd(prf(ETA1, r, n++), ETA1))); for (let i = 0; i < K; i++) e1.push(cbd(prf(ETA2, r, n++), ETA2));
    const e2 = cbd(prf(ETA2, r, n), ETA2);
    const u = []; for (let i = 0; i < K; i++) { let acc = zero(); for (let j = 0; j < K; j++) acc = padd(acc, mulNTT(A[j][i], y[j])); u.push(padd(nttInv(acc), e1[i])); }
    const mu = dec(m, 1).map(b => decomp(b, 1)); let vv = zero(); for (let j = 0; j < K; j++) vv = padd(vv, mulNTT(t[j], y[j]));
    const v = padd(padd(nttInv(vv), e2), mu);
    return cat(...u.map(p => enc(p.map(x => comp(x, DU)), DU)), enc(v.map(x => comp(x, DV)), DV));
  }
  function pkeDecrypt(dk, c) {
    const l1 = 32 * DU, u = []; for (let i = 0; i < K; i++) u.push(dec(c.slice(l1 * i, l1 * (i + 1)), DU).map(x => decomp(x, DU)));
    const v = dec(c.slice(l1 * K), DV).map(x => decomp(x, DV)), s = []; for (let i = 0; i < K; i++) s.push(dec(dk.slice(384 * i, 384 * (i + 1)), 12));
    let acc = zero(); for (let j = 0; j < K; j++) acc = padd(acc, mulNTT(s[j], ntt(u[j])));
    return enc(psub(v, nttInv(acc)).map(x => comp(x, 1)), 1);
  }
  const rnd32 = () => { const a = new Uint8Array(32); globalThis.crypto.getRandomValues(a); return a; };
  function keygen(d = rnd32(), z = rnd32()) { const p = pkeKeyGen(d); return { ek: p.ek, dk: cat(p.dk, p.ek, sha3_256(p.ek), z) }; }
  function encaps(ek, m = rnd32()) { const g = sha3_512(cat(m, sha3_256(ek))); return { K: g.slice(0, 32), c: pkeEncrypt(ek, m, g.slice(32)) }; }
  function decaps(dk, c) {
    const dkp = dk.slice(0, 384 * K), ek = dk.slice(384 * K, 768 * K + 32), h = dk.slice(768 * K + 32, 768 * K + 64), z = dk.slice(768 * K + 64);
    const m = pkeDecrypt(dkp, c), g = sha3_512(cat(m, h)), c2 = pkeEncrypt(ek, m, g.slice(32)), Kbar = shake256(cat(z, c), 32);
    let same = c.length === c2.length; for (let i = 0; i < c.length; i++) if (c[i] !== c2[i]) same = false;
    return same ? g.slice(0, 32) : Kbar;
  }
  return { keygen, encaps, decaps, _t: { sha3_256, sha3_512, shake128, shake256, ntt, nttInv, mulNTT, enc, dec, comp, decomp, md } };
})();

function dhEngine() { return eccEngine(dhSecret); }
function kyberEngine() { return eccEngine(kemSecret); }

const kDES = CR.rnd(8), kTD = CR.rnd(24), kBF = CR.rnd(16), kTF = CR.rnd(16), kA128 = CR.rnd(16), kA256 = CR.rnd(32), kCC = CR.rnd(32), kSerp = CR.rnd(16);
const ivDES = CR.rnd(8), ivTD = CR.rnd(8), ivBF = CR.rnd(8), ivTF = CR.rnd(16), ivA = CR.rnd(16), ivSerp = CR.rnd(16);
const dk = CR.desKeys(kDES), tk = [0, 1, 2].map(i => CR.desKeys(kTD.slice(8 * i, 8 * i + 8)));
const bf = CR.bfSchedule(kBF), tf = CR.TF.schedule(kTF), a128 = CR.aesKeyExp(kA128), a256 = CR.aesKeyExp(kA256);
const rsa = CR.rsaKey(256);
const ecPriv = CR.bigFromBytes(CR.rnd(32)) % (CR.EC.n - 1n) + 1n, ecEph = CR.bigFromBytes(CR.rnd(32)) % (CR.EC.n - 1n) + 1n;
const ecPub = CR.ecMul(ecPriv, CR.EC.G), ecEphPub = CR.ecMul(ecEph, CR.EC.G), ecShared = CR.ecMul(ecEph, ecPub)[0];
const ecSecret = CR.sha256(CR.bigToBytes(ecShared, 32));
const kRC4 = CR.rnd(16);
const spKeys = CR.serpentKeys(kSerp);
// Real Diffie-Hellman (demo group: p = 2^255 - 19, g = 2)
const dhP = 2n ** 255n - 19n, dhG = 2n;
const dhA = CR.bigFromBytes(CR.rnd(32)) % (dhP - 2n) + 1n, dhB = CR.bigFromBytes(CR.rnd(32)) % (dhP - 2n) + 1n;
const dhPubA = CR.modpow(dhG, dhA, dhP), dhPubB = CR.modpow(dhG, dhB, dhP);
const dhS1 = CR.modpow(dhPubB, dhA, dhP), dhS2 = CR.modpow(dhPubA, dhB, dhP);
const dhOK = dhS1 === dhS2;
const dhSecret = CR.sha256(CR.bigToBytes(dhS1, 32));
// Real ML-KEM-768 (FIPS 203): Alice generates a key pair, Bob encapsulates, Alice decapsulates
const kemPair = MLKEM.keygen(), kemEnc = MLKEM.encaps(kemPair.ek), kemDec = MLKEM.decaps(kemPair.dk, kemEnc.c);
const kemOK = hx(kemEnc.K) === hx(kemDec), kemSecret = kemEnc.K;
const skyCols = 4, skyRows = 4, skyN = skyCols * skyRows;
const enigmaStart = 'MCK', enigmaPlug = 'AV BS CG DL FU HZ IN KM OW RX';
const vigKey = 'RENAISSANCE';
const sh = h => h.slice(0, 8) + '…' + h.slice(-8);

const prepClassic = s => fold(s);
const prepSky = s => { const t = fold(s).toUpperCase().replace(/[^A-Z]/g, ''); return t + 'X'.repeat((skyN - t.length % skyN) % skyN); };
const prepEnigma = s => fold(s).toUpperCase().replace(/[^A-Z ]/g, '').replace(/ +/g, 'X');

const _LIST = [
{ id: 'atbash', name: 'Atbash', year: '≈ 500 BCE', type: 'Mirror cipher', strength: 1, color: '#ff5c5c', direct: true, k: 1, charset: A,
  tagline: 'Ancient Hebrew mirror substitution',
  desc: {
    en: 'Atbash is one of the oldest known substitution ciphers. The alphabet is simply reversed: the first letter (A) becomes the last (Z), the second (B) becomes (Y), and so on.',
    fi: 'Atbash on yksi vanhimmista tunnetuista korvaussalauksista. Aakkosjärjestys käännetään päinvastaiseksi: A muuttuu Z:ksi, B muuttuu Y:ksi ja niin edelleen.'
  },
  weak: {
    en: 'There is no secret key, and the cipher is symmetric. Running it twice returns the original plaintext.',
    fi: 'Salauksessa ei käytetä salaista avainta, ja se on itseään kääntävä menetelmä. Kun salaus tehdään kahdesti, tuloksena on alkuperäinen selväkielinen viesti.'
  },
  params: [['Key', 'reversed alphabet'], ['Key space', '1 option'], ['Processing', 'character by character']],
  sep: 3, prep: prepClassic, make: () => atbashEngine(),
  msgs: {
    en: ['Jerusalem has fallen. Beware of the enemy.', 'Mirroring turns everything upside down.', 'Ancient Hebrew cryptographic tradition.', 'The first shall become the last.'],
    fi: ['Jerusalem on vallattu. Varo vihollista.', 'Peilaus kääntää kaiken päälaelleen.', 'Muinaista heprealaista salaustraditiota.', 'Ensimmäisestä tulee viimeinen.']
  } },
{ id: 'rot13', name: 'ROT13', year: '≈ 1982', type: 'Shift cipher', strength: 1, color: '#ffb347', direct: true, k: 1, charset: A,
  tagline: 'Usenet spoiler obfuscator',
  desc: {
    en: 'ROT13 is a special case of Caesar with a fixed shift of 13. Widely used on early internet forums to hide spoilers or punchlines.',
    fi: 'ROT13 on Caesarin salauksen erikoistapaus, jossa kirjaimia siirretään aina 13 paikkaa. Sitä käytettiin laajasti varhaisen internetin keskustelufoorumeilla juonipaljastusten ja vitsien piilottamiseen.'
  },
  weak: {
    en: 'Offers zero cryptographic security. Meant solely to protect human eyes from accidental spoilers.',
    fi: 'Ei tarjoa minkäänlaista kryptografista suojaa. Se on tarkoitettu ainoastaan piilottamaan sisältöä, jotta juonipaljastukset eivät osuisi vahingossa silmiin.'
  },
  params: [['Key', 'shift +13'], ['Key space', '1 fixed shift'], ['Processing', 'character by character']],
  sep: 3, prep: prepClassic, make: () => shiftEngine(13),
  msgs: {
    en: ['Movie ending is revealed in this message.', 'Spoiler warning: hero wins at the end.', 'Simple internet classic cipher.', 'Rotate back to read plaintext.'],
    fi: ['Tässä viestissä paljastetaan elokuvan loppuratkaisu.', 'Juonipaljastusvaroitus: sankari voittaa lopussa.', 'Yksinkertainen internetklassikko.', 'Palauta alkuperäinen teksti siirtämällä kirjaimia takaisin.']
  } },
{ id: 'skytale', name: 'Skytale', year: '≈ 700 BCE', type: 'Transposition cipher', strength: 1, color: '#7dff4f', direct: false, k: 1, charset: A,
  tagline: 'Spartan military baton',
  desc: {
    en: 'Spartan generals wrapped a leather strap around a wooden staff and wrote a message along it. Unwrapped, it looks like nonsense.',
    fi: 'Perimätiedon mukaan spartalaiset sotapäälliköt kietoivat nahkaremmin puusauvan ympärille ja kirjoittivat viestin sen pinnalle. Kun remmi avattiin, kirjaimet näyttivät satunnaisilta.'
  },
  weak: {
    en: 'Letter frequency remains completely unchanged, and only a few staff thicknesses exist to try.',
    fi: 'Kirjainten esiintymistiheydet säilyvät ennallaan, ja kokeiltavissa on vain rajallinen määrä erilaisia sauvan paksuuksia.'
  },
  params: [['Key', 'staff circumference: 4'], ['Key space', 'few thicknesses'], ['Block', '16 letters (4x4)']],
  sep: 3, prep: prepSky, make: () => skytaleEngine(skyCols, skyRows),
  msgs: {
    en: ['Ephors command: withdraw your troops.', 'Persian fleet sighted in the bay.', 'Hold the pass at all costs.', 'Staff thickness is a strict secret.'],
    fi: ['Ephorit käskevät vetämään joukot pois.', 'Persian laivasto on havaittu lahdella.', 'Puolustakaa solaa hinnalla millä hyvänsä.', 'Sauvan paksuus on tarkoin varjeltu salaisuus.']
  } },
{ id: 'caesar', name: 'Caesar', year: '≈ 50 BCE', type: 'Shift cipher', strength: 1, color: '#ffd23f', direct: true, k: 1, charset: A,
  tagline: 'Roman military dispatch to Cleopatra', wheel: 3,
  desc: {
    en: 'Julius Caesar shifted each letter of his messages by three positions: A becomes D, B becomes E. The entire key is a single number.',
    fi: 'Julius Caesar siirsi viestiensä jokaista kirjainta kolme paikkaa eteenpäin: A muuttuu D:ksi ja B muuttuu E:ksi. Koko salausavain on yksi luku.'
  },
  weak: {
    en: 'Only 25 possible keys exist, making brute-force instant. Letter frequency analysis immediately breaks it.',
    fi: 'Mahdollisia avaimia on vain 25, joten kaikki vaihtoehdot voidaan kokeilla hetkessä. Myös kirjainten esiintymistiheyksien analysointi paljastaa salauksen nopeasti.'
  },
  params: [['Key', 'shift +3'], ['Key space', '25 choices'], ['Processing', 'character by character']],
  sep: 3, prep: prepClassic, make: () => shiftEngine(3),
  msgs: {
    en: ['Cleopatra, my legions arrive at dawn.', 'The Nile is calm, but Rome watches.', 'Veni, vidi, vici. Battle is won.', 'Send gold via the royal galley.'],
    fi: ['Kleopatra, legioonani saapuvat aamunkoitteessa.', 'Niili on tyyni, mutta Rooma pitää silmällä.', 'Veni, vidi, vici. Taistelu on voitettu.', 'Lähetä kultaa kuninkaallisella kaleerilla.']
  } },
{ id: 'vigenere', name: 'Vigenère', year: '1553', type: 'Polyalphabetic substitution', strength: 2, color: '#ff9f1c', direct: true, k: 1, charset: A,
  tagline: 'Le chiffre indéchiffrable',
  desc: {
    en: 'A keyword determines a changing shift for each letter. The same letter can encrypt differently depending on its position. Invented by Giovan Battista Bellaso in 1553 and later misattributed to Blaise de Vigenère.',
    fi: 'Avainsana määrää jokaiselle kirjaimelle oman siirron. Sama kirjain voidaan salata eri tavoin sen sijainnista riippuen. Menetelmän kehitti Giovan Battista Bellaso vuonna 1553, mutta se yhdistettiin myöhemmin virheellisesti Blaise de Vigenèren nimeen.'
  },
  weak: {
    en: 'Repeating patterns allow Kasiski examination to find keyword length, reducing it to simple Caesar ciphers.',
    fi: 'Toistuvat kuviot voivat paljastaa avainsanan pituuden Kasiski-menetelmällä. Tämän jälkeen salaus voidaan purkaa tutkimalla yksittäisiä Caesar-salauksia.'
  },
  params: [['Keyword', vigKey], ['Key space', '26^11 ≈ 3.7 × 10^15'], ['Processing', 'character by character']],
  sep: 3, prep: prepClassic, make: () => vigEngine(vigKey),
  msgs: {
    en: ['The king has read your letter.', 'Meet me at the square at sunset.', 'Venetian merchants buy all pepper.', 'Unbreakable for nearly 300 years.'],
    fi: ['Kuningas on lukenut kirjeesi.', 'Tavataan torilla auringonlaskun aikaan.', 'Venetsialaiset kauppiaat ostavat kaiken pippurin.', 'Aikoinaan lähes murtumattomana pidetty.']
  } },
{ id: 'enigma', name: 'Enigma', year: '1920–1945', type: 'Rotor machine', strength: 4, color: '#ff4d6d', direct: true, k: 1, charset: A,
  tagline: 'Naval weather report',
  desc: {
    en: 'Electromechanical cipher machine: every keystroke steps the rotors, so the substitution keeps changing, and a plugboard swaps ten fixed letter pairs.',
    fi: 'Sähkömekaaninen salauskone: jokainen näppäinpainallus siirtää roottoreita yhden askeleen, jolloin korvaussalaus muuttuu jatkuvasti. Kytkentätaulu vaihtaa keskenään kymmenen kirjainparia.'
  },
  weak: {
    en: 'A letter never encrypts to itself. Bletchley Park exploited human habits and cribs to crack it.',
    fi: 'Kirjain ei koskaan salaudu itsekseen. Bletchley Park hyödynsi ihmisten viestintätapoja ja arvattuja tekstikatkelmia salauksen murtamisessa.'
  },
  params: [['Rotors', 'I – II – III, Reflector B'], ['Start position', enigmaStart], ['Plugboard', enigmaPlug]],
  sep: 4, prep: prepEnigma, make: () => enigmaEngine(enigmaStart, enigmaPlug),
  msgs: {
    en: ['Weather report: gale force winds in Biscay.', 'Submarine returning to base tomorrow.', 'Nothing to report. Maintain radio silence.', 'Convoy spotted in the North Atlantic.'],
    fi: ['Säätiedotus: myrskytuulia Biskajanlahdella.', 'Sukellusvene palaa tukikohtaan huomenna.', 'Ei raportoitavaa. Radioliikenne on pidettävä hiljaisena.', 'Saattue havaittu Pohjois-Atlantilla.']
  } },
{ id: 'des', name: 'DES', year: '1977', type: 'Block cipher (Feistel)', strength: 3, color: '#b388ff', direct: false, k: 2, charset: HEXSET,
  tagline: 'First commercial standard',
  desc: {
    en: 'Data Encryption Standard: 64-bit blocks passing through 16 Feistel rounds with key mixing and S-boxes.',
    fi: 'Data Encryption Standard: data käsitellään 64-bittisinä lohkoina, jotka käyvät läpi 16 Feistel-kierrosta avaimen sekoituksineen ja S-laatikoineen.'
  },
  weak: {
    en: 'Key is only 56 bits. In 1998 the EFF Deep Crack machine found a key in under three days; today it takes hours.',
    fi: 'Avain on vain 56 bittiä. EFF:n Deep Crack -kone löysi avaimen vuonna 1998 alle kolmessa vuorokaudessa. Nykyisin tarvittava aika riippuu käytettävissä olevasta laitteistosta ja laskentatehosta.'
  },
  params: [['Key', hx(kDES) + ' (56 bit eff.)'], ['Block', '64 bits'], ['Rounds', '16'], ['Mode', 'CBC']],
  sep: 3, prep: s => s, make: cbc(8, b => CR.desBlock(dk, b), ivDES),
  msgs: {
    en: ['Transfer: 4500 units from account 12 to 65.', 'ATM 0042: withdrawal approved.', 'Warning: foreign card usage detected.', 'Account balance updated successfully.'],
    fi: ['Siirto: 4 500 yksikköä tililtä 12 tilille 65.', 'Pankkiautomaatti 0042: käteisnosto hyväksytty.', 'Varoitus: ulkomainen kortinkäyttö havaittu.', 'Tilin saldo on päivitetty onnistuneesti.']
  } },
{ id: 'rc4', name: 'RC4', year: '1987', type: 'Stream cipher', strength: 3, color: '#ff6bd6', direct: false, k: 2, charset: HEXSET,
  tagline: 'Rivest’s ten-line stream cipher',
  desc: {
    en: 'Generates a pseudo-random keystream using table swaps (KSA + PRGA) XORed byte-by-byte with plaintext.',
    fi: 'Muodostaa näennäissatunnaisen avainvirran taulukon alkioita vaihtamalla (KSA + PRGA). Avainvirta yhdistetään selvätekstiin XOR-operaatiolla tavu kerrallaan.'
  },
  weak: {
    en: 'Biased output bytes and the weak key setup in WEP let attackers crack Wi-Fi within minutes.',
    fi: 'Avainvirran vinoutumat ja WEP-protokollan heikko avaintenhallinta mahdollistivat langattomien verkkojen murtamisen.'
  },
  params: [['Key', hx(kRC4) + ' (128 bit)'], ['State', '256-byte S-table'], ['Operation', 'XOR stream']],
  sep: 3, prep: s => s, make: () => rc4Engine(kRC4),
  msgs: {
    en: ['WEP Wi-Fi relied on RC4 streams.', 'Second byte of keystream shows bias.', 'RC4 was a trade secret until 1994.', 'Two messages with same key leak data.'],
    fi: ['WEP-salaus perustui RC4-avainvirtaan.', 'Avainvirran toisessa tavussa esiintyy vinoumaa.', 'RC4 pysyi liikesalaisuutena vuoteen 1994 asti.', 'Kahden samalla avaimella salatun viestin käyttäminen voi paljastaa tietoja.']
  } },
{ id: 'dh', name: 'Diffie-Hellman', year: '1976', type: 'Key exchange', strength: 7, level: { en: 'Secure with 2048+ bit groups; quantum-vulnerable', fi: 'Turvallinen vähintään 2048-bittisillä ryhmillä; haavoittuvainen kvanttihyökkäyksille' }, color: '#00ffd5', direct: false, k: 2, charset: HEXSET,
  tagline: 'Secret cryptographic handshake',
  desc: {
    en: 'The first practical method for two parties to agree on a shared secret over an insecure channel. This demo runs a real exchange in a 256-bit group; the shared secret then seeds a SHA-256 keystream.',
    fi: 'Ensimmäinen käytännöllinen menetelmä, jolla kaksi osapuolta voi muodostaa yhteisen salaisuuden turvattoman viestintäkanavan kautta. Demo suorittaa oikean avaintenvaihdon 256-bittisessä ryhmässä, ja jaetusta salaisuudesta johdetaan SHA-256-avainvirta.'
  },
  weak: {
    en: 'Vulnerable to Man-in-the-Middle attacks unless authenticated with digital certificates. Classical DH also falls to quantum computers (Shor’s algorithm).',
    fi: 'Altis välimieshyökkäykselle (MitM), ellei avaintenvaihtoa todenneta esimerkiksi digitaalisilla varmenteilla. Perinteinen Diffie–Hellman on myös haavoittuvainen Shorin algoritmia käyttäville kvanttitietokoneille.'
  },
  params: [['Protocol', 'g^x mod p'], ['Prime p', sh(dhP.toString(16).toUpperCase()) + ' (2^255 − 19)'], ['Generator g', '2'], ['Alice public A', sh(dhPubA.toString(16).toUpperCase())], ['Bob public B', sh(dhPubB.toString(16).toUpperCase())], ['Shared secret', dhOK ? 'both sides agree ✓' : 'MISMATCH'], ['Group size', '256-bit demo; real use 2048+ bit']],
  sep: 3, prep: s => s, make: () => dhEngine(),
  msgs: {
    en: ['Exchanging public parameters securely.', 'Mathematical bridge across open network.', 'Diffie and Hellman revolutionized crypto.', 'Shared secret calculated independently.'],
    fi: ['Julkisia parametreja vaihdetaan avoimessa verkossa.', 'Matematiikan avulla muodostetaan yhteinen salaisuus avoimen verkon yli.', 'Diffie ja Hellman mullistivat kryptografian.', 'Molemmat osapuolet laskivat saman jaetun salaisuuden itsenäisesti.']
  } },
{ id: 'blowfish', name: 'Blowfish', year: '1993', type: 'Block cipher', strength: 5, color: '#4dd0ff', direct: false, k: 2, charset: HEXSET,
  tagline: 'Fast and free block cipher',
  desc: {
    en: 'Bruce Schneier’s DES replacement featuring 16 rounds and key-dependent S-boxes initialized using Pi digits.',
    fi: 'Bruce Schneierin kehittämä nopea lohkosalaus, jossa on 16 kierrosta ja avainriippuvaiset S-laatikot. Ne alustetaan piin desimaaleista johdetuilla arvoilla.'
  },
  weak: {
    en: 'Small 64-bit block size causes collision risks (Sweet32 attack) when encrypting large amounts of data.',
    fi: 'Pieni 64-bittinen lohkokoko aiheuttaa törmäysriskejä (Sweet32-hyökkäys), kun salataan suuria tietomääriä.'
  },
  params: [['Key', hx(kBF) + ' (128 bit)'], ['Block', '64 bits'], ['Rounds', '16'], ['Mode', 'CBC']],
  sep: 3, prep: s => s, make: cbc(8, b => CR.bfBlock(bf, b), ivBF),
  msgs: {
    en: ['Password stored as secure hash.', 'Bruce Schneier released Blowfish freely.', 'Backup complete and encrypted.', 'Fast, compact, and free.'],
    fi: ['Salasana tallennettu suojattuna tiivisteenä.', 'Bruce Schneier julkaisi Blowfishin vapaasti käytettäväksi.', 'Varmuuskopiointi valmis ja tiedot salattu.', 'Nopea, kompakti ja vapaasti käytettävä.']
  } },
{ id: 'tdes', name: 'Triple DES', year: '1998', type: 'Block cipher (3 × DES)', strength: 5, color: '#3df5c8', direct: false, k: 2, charset: HEXSET,
  tagline: 'DES applied three times',
  desc: {
    en: 'Applies DES three times to each block (Encrypt-Decrypt-Encrypt) using independent keys.',
    fi: 'Salaa jokaisen lohkon kolmella peräkkäisellä DES-operaatiolla (salaa, pura, salaa) käyttäen erillisiä avaimia.'
  },
  weak: {
    en: 'Effective security is only ≈112 bits (meet-in-the-middle), plus slow speed and a 64-bit block. NIST deprecated it in 2017 and disallowed it for new encryption after 2023.',
    fi: 'Tehollinen turvallisuustaso on vain noin 112 bittiä meet-in-the-middle-hyökkäyksen vuoksi. Lisäksi algoritmi on hidas ja sen lohkokoko on vain 64 bittiä. NIST poisti sen käytöstä uuden salauksen tuottamisessa vuoden 2023 jälkeen.'
  },
  params: [['Keys', '3 DES keys (168 bit nominal, ≈112 bit effective)'], ['Block', '64 bits'], ['Rounds', '3 × 16']],
  sep: 3, prep: s => s, make: cbc(8, b => CR.desBlock(tk[2], CR.desBlock(tk[1], CR.desBlock(tk[0], b), true)), ivTD),
  msgs: {
    en: ['Payment terminal session key rotated.', 'Triple round: encrypt, decrypt, encrypt.', 'Bank transfer verified in network.', 'Legacy banking standard.'],
    fi: ['Maksupäätteen istuntoavain vaihdettu.', 'Kolme vaihetta: salaa, pura ja salaa uudelleen.', 'Pankkisiirto vahvistettu verkossa.', 'Vanha pankkialan salausstandardi.']
  } },
{ id: 'rsa', name: 'RSA', year: '1977', type: 'Asymmetric encryption', strength: 7, level: { en: 'Demo key breaks in minutes; real RSA needs 2048+ bits (quantum-vulnerable)', fi: 'Demoavain murtuu minuuteissa; oikea RSA vaatii vähintään 2048 bittiä ja on haavoittuvainen kvanttihyökkäyksille' }, color: '#ff7849', direct: false, k: 2, charset: HEXSET,
  tagline: 'Public key cryptography',
  desc: {
    en: 'Rivest, Shamir, and Adleman: encryption with public key, decryption with private key. Based on prime factorization.',
    fi: 'Rivest, Shamir ja Adleman: julkinen avain salaa viestin ja yksityinen avain purkaa sen. Turvallisuus perustuu suurten lukujen alkutekijöihin jakamisen vaikeuteen.'
  },
  weak: {
    en: 'Demo uses 256-bit key without padding. Real RSA needs ≥2048 bits and quantum computers break it.',
    fi: 'Demo käyttää 256-bittistä avainta ilman täydennysmenetelmää. Oikeassa käytössä RSA vaatii vähintään 2048-bittisen avaimen, mutta riittävän tehokas kvanttitietokone voisi murtaa sen.'
  },
  params: [['Modulus n', sh(rsa.n.toString(16).toUpperCase())], ['Public e', rsa.e.toString()], ['Key size', '256 bit (demo)']],
  sep: 3, prep: s => s, make: () => rsaEngine(rsa),
  msgs: {
    en: ['Public key shared with everyone.', 'Product of large primes is hard to factor.', 'Alice sends message to Bob securely.', 'Invented in 1977.'],
    fi: ['Julkinen avain voidaan jakaa kaikille.', 'Suurten alkulukujen tulon jakaminen tekijöihin on vaikeaa.', 'Alice lähettää viestin Bobille.', 'Kehitetty vuonna 1977.']
  } },
{ id: 'serpent', name: 'Serpent', year: '1998', type: 'Block cipher (SPN)', strength: 9, color: '#50c878', direct: false, k: 2, charset: HEXSET,
  tagline: 'High-security AES finalist',
  desc: {
    en: 'Designed by Anderson, Biham, and Knudsen. Prioritizes extreme security margins with 32 full rounds.',
    fi: 'Andersonin, Bihamin ja Knudsenin suunnittelema lohkosalaus, joka painottaa suurta turvallisuusmarginaalia ja käyttää 32 kierrosta.'
  },
  weak: {
    en: 'Extremely robust with no practical attacks. Slightly slower than AES due to massive security margin.',
    fi: 'Erittäin vahva salaus, johon ei tunneta käytännössä toteuttamiskelpoisia hyökkäyksiä. Hieman AES:ää hitaampi suuren turvallisuusmarginaalinsa vuoksi.'
  },
  params: [['Key', hx(kSerp) + ' (128 bit)'], ['Block', '128 bits'], ['Rounds', '32'], ['Mode', 'CBC']],
  sep: 3, prep: s => s, make: cbc(16, b => CR.serpentBlock(spKeys, b), ivSerp),
  msgs: {
    en: ['Serpent was an AES competition finalist.', 'Thirty-two rounds of pure security.', 'Designed to withstand aggressive cryptanalysis.', 'Conservative and ultra-secure.'],
    fi: ['Serpent oli AES-kilpailun finalisti.', 'Kolmekymmentäkaksi salauskierrosta.', 'Suunniteltu kestämään vaativaa kryptanalyysiä.', 'Varovaisesti suunniteltu ja erittäin vahva salaus.']
  } },
{ id: 'twofish', name: 'Twofish', year: '1998', type: 'Block cipher', strength: 9, color: '#4d9bff', direct: false, k: 2, charset: HEXSET,
  tagline: 'AES competition finalist',
  desc: {
    en: 'Schneier’s AES candidate: 128-bit block, 16 rounds, key-dependent S-boxes, and MDS matrix mixing.',
    fi: 'Schneierin tutkimusryhmän AES-ehdokas: 128-bittinen lohko, 16 kierrosta, avainriippuvaiset S-laatikot ja MDS-matriisiin perustuva sekoitus.'
  },
  weak: {
    en: 'No practical attacks known. Lost AES selection primarily on performance and standardization choices.',
    fi: 'Algoritmiin ei tunneta käytännössä toteuttamiskelpoisia hyökkäyksiä. Se ei tullut valituksi AES-standardiksi pääasiassa suorituskykyyn ja standardointiin liittyvien valintojen vuoksi.'
  },
  params: [['Key', hx(kTF) + ' (128 bit)'], ['Block', '128 bits'], ['Rounds', '16']],
  sep: 3, prep: s => s, make: cbc(16, b => CR.TF.enc(tf, b), ivTF),
  msgs: {
    en: ['Twofish was an AES finalist.', 'Key-dependent S-boxes confuse attackers.', 'Private files secured successfully.', 'Two fish, complex network.'],
    fi: ['Twofish oli AES-kilpailun finalisti.', 'Avainriippuvaiset S-laatikot vaikeuttavat hyökkääjän työtä.', 'Yksityiset tiedostot on suojattu onnistuneesti.', 'Kaksi kalaa, monimutkainen verkko.']
  } },
{ id: 'aes128', name: 'AES-128', year: '2001', type: 'Block cipher (SPN)', strength: 9, color: '#2ee6a6', direct: false, k: 2, charset: HEXSET,
  tagline: 'Global encryption standard',
  desc: {
    en: 'Rijndael cipher won AES competition. Substitution-permutation network processing 4x4 matrix over 10 rounds.',
    fi: 'Rijndael voitti AES-kilpailun. Salaus käsittelee 128-bittistä lohkoa 4×4 tavun matriisina kymmenellä kierroksella.'
  },
  weak: {
    en: 'No practical attacks. The universal standard protecting modern Wi-Fi, banking, and communications.',
    fi: 'AES:ään ei tunneta käytännössä toteuttamiskelpoisia hyökkäyksiä. Se on maailmanlaajuinen standardi, jota käytetään muun muassa Wi-Fi-verkoissa, pankkipalveluissa ja viestinnässä.'
  },
  params: [['Key', hx(kA128).slice(0, 16) + '…'], ['Block', '128 bits'], ['Rounds', '10']],
  sep: 3, prep: s => s, make: cbc(16, b => CR.aesEnc(a128, b), ivA),
  msgs: {
    en: ['Global standard since 2001.', 'Wi-Fi and phones use this invisibly.', 'Rijndael won by Belgian cryptographers.', 'SubBytes, ShiftRows, MixColumns.'],
    fi: ['Maailmanlaajuinen standardi vuodesta 2001.', 'Wi-Fi ja puhelimet käyttävät AES-salausta huomaamatta.', 'Belgialaisten kryptologien kehittämä Rijndael voitti kilpailun.', 'SubBytes, ShiftRows, MixColumns.']
  } },
{ id: 'aes256', name: 'AES-256', year: '2001', type: 'Block cipher + CTR', strength: 10, color: '#00f0ff', direct: false, k: 2, charset: HEXSET,
  tagline: 'Top-secret clearance level',
  desc: {
    en: 'AES with 256-bit key and 14 rounds in CTR mode, turning block cipher into a high-speed stream cipher.',
    fi: 'AES käyttää 256-bittistä avainta ja 14 salauskierrosta. CTR-tilassa lohkosalausta voidaan käyttää virtasalauksen tapaan.'
  },
  weak: {
    en: 'Quantum Grover’s algorithm halves security to 128 bits, which remains completely uncrackable.',
    fi: 'Groverin algoritmia käyttävä kvanttihyökkäys voisi pienentää teoreettisen turvallisuustason noin 128 bittiin. Tämäkin tarjoaa erittäin vahvan suojan.'
  },
  params: [['Key', hx(kA256).slice(0, 16) + '… (256 bit)'], ['Block', '128 bits'], ['Rounds', '14']],
  sep: 3, prep: s => s, make: () => ctrEngine(a256),
  msgs: {
    en: ['Top secret: 256-bit key protection.', 'Quantum computer would need 2^128 steps.', 'Governments and cloud providers trust this.', 'Pure mathematical randomness.'],
    fi: ['Huippusalaista: 256-bittisen avaimen suojaus.', 'Kvanttitietokone tarvitsisi noin 2^128 askelta.', 'Hallitukset ja pilvipalvelut luottavat tähän salaukseen.', 'Valtava avainavaruus ja matemaattisesti määritelty salaus.']
  } },
{ id: 'chacha', name: 'ChaCha20-Poly1305', year: '2008', type: 'Stream cipher + AEAD', strength: 10, color: '#c6ff00', direct: false, k: 2, charset: HEXSET,
  tagline: 'Modern internet stream cipher',
  desc: {
    en: 'Bernstein’s ChaCha20 combined with Poly1305 authentication tag. Used in TLS 1.3, WireGuard, and OpenSSH.',
    fi: 'Bernsteinin nopea ChaCha20-virtasalaus yhdistettynä Poly1305-todennustunnisteeseen. Käytössä muun muassa TLS 1.3:ssa, WireGuardissa ja OpenSSH:ssa.'
  },
  weak: {
    en: 'Requires unique nonce per message. Any single bit tampering is immediately detected by the tag.',
    fi: 'Jokaiselle viestille on käytettävä yksilöllistä nonce-arvoa. Poly1305-tunnisteen avulla viestin muuttaminen voidaan havaita.'
  },
  params: [['Key', hx(kCC).slice(0, 16) + '…'], ['Tag', '16 bytes (Poly1305)'], ['Usage', 'TLS 1.3, WireGuard, OpenSSH']],
  sep: 3, prep: s => s, make: () => chachaEngine(kCC),
  msgs: {
    en: ['Phones without hardware AES run ChaCha20 faster.', 'Designed for speed and simplicity.', 'Tamper-evident authentication tag included.', 'WireGuard and TLS 1.3 rely on this.'],
    fi: ['Puhelimissa, joissa ei ole AES-laitteistokiihdytystä, ChaCha20 voi olla nopeampi.', 'Suunniteltu nopeaksi ja yksinkertaiseksi.', 'Sisältää tunnisteen, jonka avulla viestin peukalointi havaitaan.', 'WireGuard ja TLS 1.3 käyttävät tätä salausta.']
  } },
{ id: 'ecc', name: 'ECC', year: '1985', type: 'Elliptic curve cryptography', strength: 8, level: { en: 'Strong today, but quantum-vulnerable (Shor)', fi: 'Vahva nykyään, mutta haavoittuvainen Shorin algoritmille' }, color: '#ff3df5', direct: false, k: 2, charset: HEXSET,
  tagline: 'Small key, massive security',
  desc: {
    en: 'Point multiplication on elliptic curves (secp256k1). Provides RSA-level security with much smaller keys. The demo runs a real ECDH key agreement.',
    fi: 'Elliptisiin käyriin perustuva kryptografia (secp256k1). Tarjoaa RSA:han verrattavan turvallisuustason huomattavasti pienemmillä avaimilla. Demo suorittaa oikean ECDH-avaintenvaihdon.'
  },
  weak: {
    en: 'Vulnerable to future quantum computers running Shor’s algorithm. Bad random numbers leak private keys.',
    fi: 'Haavoittuvainen Shorin algoritmia käyttäville tulevaisuuden kvanttitietokoneille. Huonosti tuotetut satunnaisluvut voivat paljastaa yksityiset avaimet.'
  },
  params: [['Curve', 'secp256k1 (Bitcoin curve; the web mostly uses P-256 / X25519)'], ['Key size', '256 bit']],
  sep: 3, prep: s => s, make: () => eccEngine(ecSecret),
  msgs: {
    en: ['Elliptic curves: tiny key, huge security.', '256-bit ECC matches 3072-bit RSA.', 'Shared secret born from curve dance.', 'Bitcoin and modern web rely on curves.'],
    fi: ['Elliptiset käyrät: pienet avaimet, vahva suoja.', '256-bittinen ECC vastaa turvallisuustasoltaan 3072-bittistä RSA:ta.', 'Yhteinen salaisuus muodostuu elliptisen käyrän avulla.', 'Bitcoin ja moderni internet hyödyntävät elliptisiä käyriä.']
  } },
{ id: 'kyber', name: 'Post-Quantum (ML-KEM)', year: '2024', type: 'Lattice-based (Post-Quantum)', strength: 9, level: { en: 'Quantum-resistant, but young', fi: 'Kvanttihyökkäyksiä kestävä, mutta uusi menetelmä' }, color: '#da70d6', direct: false, k: 2, charset: HEXSET,
  tagline: 'Ready for the quantum era',
  desc: {
    en: 'NIST standardized lattice-based cryptography designed to resist quantum attacks (FIPS 203, 2024). ML-KEM is a key-encapsulation mechanism: it agrees on keys rather than encrypting messages, and is usually deployed hybrid with X25519. The demo runs real ML-KEM-768 key generation, encapsulation and decapsulation in your browser; the shared secret then seeds a SHA-256 keystream. Educational code: not constant-time, not for production.',
    fi: 'NIST standardoi vuonna 2024 kvanttihyökkäyksiä kestävän hilapohjaisen salausmenetelmän (FIPS 203). ML-KEM on avainkapselointimekanismi: sen avulla kaksi osapuolta muodostaa yhteisen salaisuuden sen sijaan, että sillä salattaisiin suoraan viestejä. Sitä käytetään usein hybridimenetelmänä yhdessä X25519:n kanssa. Demo suorittaa selaimessasi oikean ML-KEM-768-avaimen luonnin, kapseloinnin ja kapseloinnin purkamisen. Jaetusta salaisuudesta johdetaan SHA-256-avainvirta. Kyseessä on opetuskäyttöön tarkoitettu toteutus, joka ei ole vakioaikainen eikä sovellu tuotantokäyttöön.'
  },
  weak: {
    en: 'Young standard (2024) that is still being rolled out; its long-term security has had far less scrutiny than RSA or ECC.',
    fi: 'Vuonna 2024 standardoitu uusi menetelmä, jonka käyttöönotto on yhä käynnissä. Sen pitkän aikavälin turvallisuutta on ehditty arvioida huomattavasti vähemmän kuin RSA:n tai ECC:n turvallisuutta.'
  },
  params: [['Algorithm', 'ML-KEM-768 (FIPS 203, ex-Kyber)'], ['Foundation', 'Lattice problems'], ['Public key ek', '1184 bytes ' + sh(hx(kemPair.ek))], ['Ciphertext c', '1088 bytes ' + sh(hx(kemEnc.c))], ['Shared secret', kemOK ? '32 bytes, both sides agree ✓' : 'MISMATCH'], ['Quantum safety', 'Resistant to Shor\'s algorithm']],
  sep: 3, prep: s => s, make: () => kyberEngine(),
  msgs: {
    en: ['Quantum computers threaten legacy RSA and ECC.', 'NIST selected Kyber as global standard.', 'Mathematical lattices protect future data.', 'Transition to post-quantum era is underway.'],
    fi: ['Kvanttitietokoneet uhkaavat perinteisiä RSA- ja ECC-menetelmiä.', 'NIST standardoi Kyberiin perustuvan ML-KEM-menetelmän.', 'Hilapohjainen matematiikka auttaa suojaamaan tulevaisuuden tietoja.', 'Siirtyminen kvantinkestävään kryptografiaan on käynnissä.']
  } }
];

const ORDER = ['skytale', 'atbash', 'caesar', 'vigenere', 'enigma', 'dh', 'des', 'rsa', 'rot13', 'ecc', 'rc4', 'blowfish', 'tdes', 'serpent', 'twofish', 'aes128', 'aes256', 'chacha', 'kyber'];
const STOPS = ['#ff4d6d', '#ff9f1c', '#ffd23f', '#7dff4f', '#2ee6a6', '#00f0ff', '#4d9bff', '#b388ff', '#ff3df5'];
const mixHex = t => { const x = t * (STOPS.length - 1), i = Math.min(Math.floor(x), STOPS.length - 2), f = x - i;
  const A = STOPS[i], B = STOPS[i + 1], ch = o => { const u = parseInt(A.substr(o, 2), 16), v = parseInt(B.substr(o, 2), 16); return Math.round(u + (v - u) * f).toString(16).padStart(2, '0'); };
  return '#' + ch(1) + ch(3) + ch(5); };
return ORDER.map((id, i) => { const c = _LIST.find(x => x.id === id); c.color = mixHex(i / (ORDER.length - 1)); return c; });
})();
if (typeof module !== 'undefined') module.exports = CIPHERS;
