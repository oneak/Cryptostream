/* ===== Cryptostream Core JS ===== */
const CR = (() => {
'use strict';
const utf8 = s => new TextEncoder().encode(s);
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('').toUpperCase();
const unhex = h => Uint8Array.from(h.match(/../g).map(x => parseInt(x, 16)));
const rnd = n => { const a = new Uint8Array(n); globalThis.crypto.getRandomValues(a); return a; };
const rol32 = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
const ror32 = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const xorb = (a, b) => a.map((x, i) => x ^ b[i]);

const SBOX = new Uint8Array(256);
(() => {
  let p = 1, q = 1;
  const rl = (x, s) => ((x << s) | (x >> (8 - s))) & 0xff;
  do {
    p = (p ^ (p << 1) ^ ((p & 0x80) ? 0x1b : 0)) & 0xff;
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff; if (q & 0x80) q ^= 0x09;
    SBOX[p] = (q ^ rl(q, 1) ^ rl(q, 2) ^ rl(q, 3) ^ rl(q, 4) ^ 0x63) & 0xff;
  } while (p !== 1);
  SBOX[0] = 0x63;
})();
const xt = a => ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
function aesKeyExp(key) {
  const Nk = key.length / 4, Nr = Nk + 6, w = new Uint8Array(16 * (Nr + 1));
  w.set(key);
  let rc = 1;
  for (let i = Nk; i < 4 * (Nr + 1); i++) {
    let t = w.slice(4 * (i - 1), 4 * i);
    if (i % Nk === 0) { t = [SBOX[t[1]] ^ rc, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]; rc = xt(rc); }
    else if (Nk > 6 && i % Nk === 4) t = Array.from(t, x => SBOX[x]);
    for (let j = 0; j < 4; j++) w[4 * i + j] = w[4 * (i - Nk) + j] ^ t[j];
  }
  return { w, Nr };
}
function aesEnc(ks, blk) {
  const { w, Nr } = ks; let s = Uint8Array.from(blk);
  const ark = r => { for (let i = 0; i < 16; i++) s[i] ^= w[16 * r + i]; };
  ark(0);
  for (let r = 1; r <= Nr; r++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    const t = new Uint8Array(16);
    for (let c = 0; c < 4; c++) for (let rr = 0; rr < 4; rr++) t[rr + 4 * c] = s[rr + 4 * ((c + rr) % 4)];
    s = t;
    if (r < Nr) for (let c = 0; c < 4; c++) {
      const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
      s[4 * c]     = xt(a0) ^ (xt(a1) ^ a1) ^ a2 ^ a3;
      s[4 * c + 1] = a0 ^ xt(a1) ^ (xt(a2) ^ a2) ^ a3;
      s[4 * c + 2] = a0 ^ a1 ^ xt(a2) ^ (xt(a3) ^ a3);
      s[4 * c + 3] = (xt(a0) ^ a0) ^ a1 ^ a2 ^ xt(a3);
    }
    ark(r);
  }
  return s;
}

const T = s => s.trim().split(/\s+/).map(Number);
const D_IP = T(`58 50 42 34 26 18 10 2 60 52 44 36 28 20 12 4 62 54 46 38 30 22 14 6 64 56 48 40 32 24 16 8 57 49 41 33 25 17 9 1 59 51 43 35 27 19 11 3 61 53 45 37 29 21 13 5 63 55 47 39 31 23 15 7`);
const D_FP = T(`40 8 48 16 56 24 64 32 39 7 47 15 55 23 63 31 38 6 46 14 54 22 62 30 37 5 45 13 53 21 61 29 36 4 44 12 52 20 60 28 35 3 43 11 51 19 59 27 34 2 42 10 50 18 58 26 33 1 41 9 49 17 57 25`);
const D_E = T(`32 1 2 3 4 5 4 5 6 7 8 9 8 9 10 11 12 13 12 13 14 15 16 17 16 17 18 19 20 21 20 21 22 23 24 25 24 25 26 27 28 29 28 29 30 31 32 1`);
const D_P = T(`16 7 20 21 29 12 28 17 1 15 23 26 5 18 31 10 2 8 24 14 32 27 3 9 19 13 30 6 22 11 4 25`);
const D_PC1 = T(`57 49 41 33 25 17 9 1 58 50 42 34 26 18 10 2 59 51 43 35 27 19 11 3 60 52 44 36 63 55 47 39 31 23 15 7 62 54 46 38 30 22 14 6 61 53 45 37 29 21 13 5 28 20 12 4`);
const D_PC2 = T(`14 17 11 24 1 5 3 28 15 6 21 10 23 19 12 4 26 8 16 7 27 20 13 2 41 52 31 37 47 55 30 40 51 45 33 48 44 49 39 56 34 53 46 42 50 36 29 32`);
const D_SH = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];
const D_S = [
`14 4 13 1 2 15 11 8 3 10 6 12 5 9 0 7 0 15 7 4 14 2 13 1 10 6 12 11 9 5 3 8 4 1 14 8 13 6 2 11 15 12 9 7 3 10 5 0 15 12 8 2 4 9 1 7 5 11 3 14 10 0 6 13`,
`15 1 8 14 6 11 3 4 9 7 2 13 12 0 5 10 3 13 4 7 15 2 8 14 12 0 1 10 6 9 11 5 0 14 7 11 10 4 13 1 5 8 12 6 9 3 2 15 13 8 10 1 3 15 4 2 11 6 7 12 0 5 14 9`,
`10 0 9 14 6 3 15 5 1 13 12 7 11 4 2 8 13 7 0 9 3 4 6 10 2 8 5 14 12 11 15 1 13 6 4 9 8 15 3 0 11 1 2 12 5 10 14 7 1 10 13 0 6 9 8 7 4 15 14 3 11 5 2 12`,
`7 13 14 3 0 6 9 10 1 2 8 5 11 12 4 15 13 8 11 5 6 15 0 3 4 7 2 12 1 10 14 9 10 6 9 0 12 11 7 13 15 1 3 14 5 2 8 4 3 15 0 6 10 1 13 8 9 4 5 11 12 7 2 14`,
`2 12 4 1 7 10 11 6 8 5 3 15 13 0 14 9 14 11 2 12 4 7 13 1 5 0 15 10 3 9 8 6 4 2 1 11 10 13 7 8 15 9 12 5 6 3 0 14 11 8 12 7 1 14 2 13 6 15 0 9 10 4 5 3`,
`12 1 10 15 9 2 6 8 0 13 3 4 14 7 5 11 10 15 4 2 7 12 9 5 6 1 13 14 0 11 3 8 9 14 15 5 2 8 12 3 7 0 4 10 1 13 11 6 4 3 2 12 9 5 15 10 11 14 1 7 6 0 8 13`,
`4 11 2 14 15 0 8 13 3 12 9 7 5 10 6 1 13 0 11 7 4 9 1 10 14 3 5 12 2 15 8 6 1 4 11 13 12 3 7 14 10 15 6 8 0 5 9 2 6 11 13 8 1 4 10 7 9 5 0 15 14 2 3 12`,
`13 2 8 4 6 15 11 1 10 9 3 14 5 0 12 7 1 15 13 8 10 3 7 4 12 5 6 11 0 14 9 2 7 11 4 1 9 12 14 2 0 6 10 13 15 3 5 8 2 1 14 7 4 10 8 13 15 12 9 0 3 5 6 11`
].map(T);
const bits = b => { const o = []; for (const x of b) for (let i = 7; i >= 0; i--) o.push((x >> i) & 1); return o; };
const unbits = a => { const o = new Uint8Array(a.length / 8); for (let i = 0; i < a.length; i++) o[i >> 3] |= a[i] << (7 - (i & 7)); return o; };
const perm = (a, t) => t.map(i => a[i - 1]);
function desKeys(key8) {
  const k = perm(bits(key8), D_PC1); let C = k.slice(0, 28), D = k.slice(28); const ks = [];
  for (const s of D_SH) { C = C.slice(s).concat(C.slice(0, s)); D = D.slice(s).concat(D.slice(0, s)); ks.push(perm(C.concat(D), D_PC2)); }
  return ks;
}
function desBlock(ks, blk, decrypt) {
  const keys = decrypt ? ks.slice().reverse() : ks;
  const ip = perm(bits(blk), D_IP); let L = ip.slice(0, 32), R = ip.slice(32);
  for (const K of keys) {
    const x = perm(R, D_E).map((v, i) => v ^ K[i]); const f = [];
    for (let i = 0; i < 8; i++) {
      const b = x.slice(6 * i, 6 * i + 6), row = b[0] * 2 + b[5], col = b[1] * 8 + b[2] * 4 + b[3] * 2 + b[4], v = D_S[i][row * 16 + col];
      f.push((v >> 3) & 1, (v >> 2) & 1, (v >> 1) & 1, v & 1);
    }
    const pf = perm(f, D_P); const nR = L.map((v, i) => v ^ pf[i]); L = R; R = nR;
  }
  return unbits(perm(R.concat(L), D_FP));
}

let BF_INIT = null;
function bfInit() {
  if (BF_INIT) return BF_INIT;
  const words = 18 + 1024, bitsN = 32 * words + 64, scale = 1n << BigInt(bitsN);
  const atanInv = x => { x = BigInt(x); const x2 = x * x; let term = scale / x, sum = term, n = 1n, sg = -1n;
    while (term > 0n) { term /= x2; n += 2n; sum += sg * (term / n); sg = -sg; } return sum; };
  const pi = 4n * (4n * atanInv(5) - atanInv(239));
  const frac = pi - 3n * scale, out = new Uint32Array(words);
  for (let i = 0; i < words; i++) out[i] = Number((frac >> BigInt(bitsN - 32 * (i + 1))) & 0xffffffffn);
  return BF_INIT = out;
}
function bfSchedule(key) {
  const pi = bfInit(), P = Uint32Array.from(pi.subarray(0, 18)), S = [0, 1, 2, 3].map(i => Uint32Array.from(pi.subarray(18 + 256 * i, 18 + 256 * (i + 1))));
  const F = x => ((((S[0][x >>> 24] + S[1][(x >>> 16) & 255]) >>> 0) ^ S[2][(x >>> 8) & 255]) + S[3][x & 255]) >>> 0;
  const enc = (L, R) => { for (let i = 0; i < 16; i++) { L = (L ^ P[i]) >>> 0; R = (R ^ F(L)) >>> 0; [L, R] = [R, L]; } [L, R] = [R, L]; R = (R ^ P[16]) >>> 0; L = (L ^ P[17]) >>> 0; return [L, R]; };
  for (let i = 0, j = 0; i < 18; i++) { let d = 0; for (let k = 0; k < 4; k++) { d = ((d << 8) | key[j]) >>> 0; j = (j + 1) % key.length; } P[i] = (P[i] ^ d) >>> 0; }
  let L = 0, R = 0;
  for (let i = 0; i < 18; i += 2) { [L, R] = enc(L, R); P[i] = L; P[i + 1] = R; }
  for (let b = 0; b < 4; b++) for (let i = 0; i < 256; i += 2) { [L, R] = enc(L, R); S[b][i] = L; S[b][i + 1] = R; }
  return { enc, P, S, F, dec: (L, R) => { for (let i = 17; i > 1; i--) { L = (L ^ P[i]) >>> 0; R = (R ^ F(L)) >>> 0; [L, R] = [R, L]; } [L, R] = [R, L]; R = (R ^ P[1]) >>> 0; L = (L ^ P[0]) >>> 0; return [L, R]; } };
}
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const put32 = (a, o, v) => { a[o] = v >>> 24; a[o + 1] = (v >>> 16) & 255; a[o + 2] = (v >>> 8) & 255; a[o + 3] = v & 255; };
function bfBlock(bf, blk) { const [L, R] = bf.enc(be32(blk, 0), be32(blk, 4)); const o = new Uint8Array(8); put32(o, 0, L); put32(o, 4, R); return o; }

const TF = (() => {
  const t = [[[8,1,7,13,6,15,3,2,0,11,5,9,14,12,10,4],[14,12,11,8,1,2,3,5,15,4,10,6,7,0,9,13],[11,10,5,14,6,13,9,0,12,8,15,3,2,4,7,1],[13,7,15,4,1,2,6,14,9,11,3,0,8,5,12,10]],
             [[2,8,11,13,15,7,6,14,3,1,9,4,0,10,12,5],[1,14,2,11,4,12,3,7,6,13,10,5,15,9,0,8],[4,12,7,5,1,6,9,10,0,14,13,8,2,11,3,15],[11,9,5,1,12,3,13,14,6,4,7,15,2,0,8,10]]];
  const ror4 = (x, n) => ((x >> n) | (x << (4 - n))) & 15;
  const q = (i, x) => { const [t0, t1, t2, t3] = t[i];
    let a = x >> 4, b = x & 15; a = a ^ b; b = (((x >> 4) ^ ror4(x & 15, 1) ^ (8 * (x >> 4))) & 15);
    const a2 = t0[a], b2 = t1[b]; const a3 = a2 ^ b2, b3 = (a2 ^ ror4(b2, 1) ^ (8 * a2)) & 15;
    return 16 * t3[b3] + t2[a3]; };
  const q0 = Uint8Array.from({ length: 256 }, (_, x) => q(0, x)), q1 = Uint8Array.from({ length: 256 }, (_, x) => q(1, x));
  const gm = (a, b, poly) => { let r = 0; while (b) { if (b & 1) r ^= a; a <<= 1; if (a & 0x100) a ^= poly; b >>= 1; } return r & 255; };
  const MDS = [[1,0xEF,0x5B,0x5B],[0x5B,0xEF,0xEF,1],[0xEF,0x5B,1,0xEF],[0xEF,1,0xEF,0x5B]];
  const RS = [[1,0xA4,0x55,0x87,0x5A,0x58,0xDB,0x9E],[0xA4,0x56,0x82,0xF3,0x1E,0xC6,0x68,0xE5],[2,0xA1,0xFC,0xC1,0x47,0xAE,0x3D,0x19],[0xA4,0x55,0x87,0x5A,0x58,0xDB,0x9E,3]];
  const by = (w, i) => (w >>> (8 * i)) & 255;
  function h(X, L) {
    let y = [by(X,0), by(X,1), by(X,2), by(X,3)];
    y[0] = q1[q0[q0[y[0]] ^ by(L[1],0)] ^ by(L[0],0)];
    y[1] = q0[q0[q1[y[1]] ^ by(L[1],1)] ^ by(L[0],1)];
    y[2] = q1[q1[q0[y[2]] ^ by(L[1],2)] ^ by(L[0],2)];
    y[3] = q0[q1[q1[y[3]] ^ by(L[1],3)] ^ by(L[0],3)];
    let z = 0; for (let i = 0; i < 4; i++) { let v = 0; for (let j = 0; j < 4; j++) v ^= gm(MDS[i][j], y[j], 0x169); z |= v << (8 * i); }
    return z >>> 0;
  }
  const le32 = (b, o) => ((b[o]) | (b[o+1] << 8) | (b[o+2] << 16) | (b[o+3] << 24)) >>> 0;
  function schedule(key) {
    const M = [0,1,2,3].map(i => le32(key, 4 * i)), S = [];
    for (let i = 0; i < 2; i++) { let w = 0; for (let r = 0; r < 4; r++) { let v = 0; for (let j = 0; j < 8; j++) v ^= gm(RS[r][j], key[8 * i + j], 0x14D); w |= v << (8 * r); } S.push(w >>> 0); }
    const K = [], Sl = [S[1], S[0]];
    for (let i = 0; i < 20; i++) { const A = h(2 * i * 0x01010101 >>> 0, [M[0], M[2]]), B = rol32(h((2 * i + 1) * 0x01010101 >>> 0, [M[1], M[3]]), 8);
      K[2*i] = (A + B) >>> 0; K[2*i+1] = rol32((A + 2 * B) >>> 0, 9); }
    return { K, Sl };
  }
  function enc(ks, blk) {
    const { K, Sl } = ks, g = x => h(x, Sl);
    let R = [0,1,2,3].map(i => (le32(blk, 4 * i) ^ K[i]) >>> 0);
    for (let r = 0; r < 16; r++) {
      const t0 = g(R[0]), t1 = g(rol32(R[1], 8));
      const f0 = (t0 + t1 + K[2*r+8]) >>> 0, f1 = (t0 + 2 * t1 + K[2*r+9]) >>> 0;
      const n2 = ror32((R[2] ^ f0) >>> 0, 1), n3 = (rol32(R[3], 1) ^ f1) >>> 0;
      R = [n2, n3, R[0], R[1]];
    }
    const C = [R[2], R[3], R[0], R[1]].map((v, i) => (v ^ K[4 + i]) >>> 0);
    const o = new Uint8Array(16); C.forEach((v, i) => { o[4*i] = v & 255; o[4*i+1] = (v >>> 8) & 255; o[4*i+2] = (v >>> 16) & 255; o[4*i+3] = v >>> 24; });
    return o;
  }
  return { schedule, enc };
})();

function chachaBlock(key, counter, nonce) {
  const le = (b, o) => ((b[o]) | (b[o+1] << 8) | (b[o+2] << 16) | (b[o+3] << 24)) >>> 0;
  const st = new Uint32Array(16); [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574].forEach((v, i) => st[i] = v);
  for (let i = 0; i < 8; i++) st[4 + i] = le(key, 4 * i);
  st[12] = counter >>> 0; for (let i = 0; i < 3; i++) st[13 + i] = le(nonce, 4 * i);
  const x = Uint32Array.from(st);
  const qr = (a, b, c, d) => { x[a] = (x[a] + x[b]) >>> 0; x[d] = rol32(x[d] ^ x[a], 16); x[c] = (x[c] + x[d]) >>> 0; x[b] = rol32(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rol32(x[d] ^ x[a], 8); x[c] = (x[c] + x[d]) >>> 0; x[b] = rol32(x[b] ^ x[c], 7); };
  for (let i = 0; i < 10; i++) { qr(0,4,8,12); qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15); qr(0,5,10,15); qr(1,6,11,12); qr(2,7,8,13); qr(3,4,9,14); }
  const o = new Uint8Array(64); for (let i = 0; i < 16; i++) { const v = (x[i] + st[i]) >>> 0; o[4*i] = v & 255; o[4*i+1] = (v >>> 8) & 255; o[4*i+2] = (v >>> 16) & 255; o[4*i+3] = v >>> 24; }
  return o;
}
const leBig = b => { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };
const toLe = (v, n) => { const o = new Uint8Array(n); for (let i = 0; i < n; i++) { o[i] = Number(v & 255n); v >>= 8n; } return o; };
function poly1305(key, msg) {
  const r = leBig(key.slice(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn, s = leBig(key.slice(16, 32)), p = (1n << 130n) - 5n; let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) { const c = msg.slice(i, i + 16); acc = ((acc + leBig(c) + (1n << BigInt(8 * c.length))) * r) % p; }
  return toLe((acc + s) & ((1n << 128n) - 1n), 16);
}
function aeadTag(key, nonce, ct, aad = new Uint8Array(0)) {
  const otk = chachaBlock(key, 0, nonce).slice(0, 32), pad = n => (16 - n % 16) % 16;
  const m = new Uint8Array(aad.length + pad(aad.length) + ct.length + pad(ct.length) + 16);
  m.set(aad, 0); m.set(ct, aad.length + pad(aad.length)); const o = aad.length + pad(aad.length) + ct.length + pad(ct.length);
  m.set(toLe(BigInt(aad.length), 8), o); m.set(toLe(BigInt(ct.length), 8), o + 8);
  return poly1305(otk, m);
}

const K256 = Uint32Array.from(`428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da 983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85 a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2`.split(' ').map(x => parseInt(x, 16)));
function sha256(data) {
  const H = Uint32Array.from([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const l = data.length, padn = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(padn); m.set(data); m[l] = 0x80;
  const bl = l * 8; put32(m, padn - 4, bl >>> 0); put32(m, padn - 8, Math.floor(bl / 4294967296));
  const w = new Uint32Array(64);
  for (let o = 0; o < padn; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = be32(m, o + 4 * i);
    for (let i = 16; i < 64; i++) { const a = w[i-15], b = w[i-2]; w[i] = (w[i-16] + (ror32(a,7) ^ ror32(a,18) ^ (a >>> 3)) + w[i-7] + (ror32(b,17) ^ ror32(b,19) ^ (b >>> 10))) >>> 0; }
    let [a,b,c,d,e,f,g,hh] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (ror32(e,6) ^ ror32(e,11) ^ ror32(e,25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) >>> 0;
      const t2 = ((ror32(a,2) ^ ror32(a,13) ^ ror32(a,22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    [a,b,c,d,e,f,g,hh].forEach((v, i) => H[i] = (H[i] + v) >>> 0);
  }
  const out = new Uint8Array(32); H.forEach((v, i) => put32(out, 4 * i, v)); return out;
}

const modpow = (b, e, m) => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; };
const egcd = (a, b) => { let [x0, x1, y0, y1] = [1n, 0n, 0n, 1n]; while (b) { const q = a / b; [a, b] = [b, a % b]; [x0, x1] = [x1, x0 - q * x1]; [y0, y1] = [y1, y0 - q * y1]; } return [a, x0, y0]; };
const modinv = (a, m) => { const [g, x] = egcd(((a % m) + m) % m, m); if (g !== 1n) throw new Error('no inverse'); return ((x % m) + m) % m; };
const bigFromBytes = b => { let v = 0n; for (const x of b) v = (v << 8n) | BigInt(x); return v; };
const bigToBytes = (v, n) => { const o = new Uint8Array(n); for (let i = n - 1; i >= 0; i--) { o[i] = Number(v & 255n); v >>= 8n; } return o; };
function isPrime(n) {
  if (n < 2n) return false; for (const p of [2n,3n,5n,7n,11n,13n,17n,19n,23n,29n,31n,37n]) { if (n === p) return true; if (n % p === 0n) return false; }
  let d = n - 1n, s = 0; while (!(d & 1n)) { d >>= 1n; s++; }
  for (const a of [2n,3n,5n,7n,11n,13n,17n,19n,23n,29n,31n,37n]) { let x = modpow(a, d, n); if (x === 1n || x === n - 1n) continue; let ok = false;
    for (let i = 1; i < s; i++) { x = x * x % n; if (x === n - 1n) { ok = true; break; } } if (!ok) return false; }
  return true;
}
function randPrime(bitsN) { for (;;) { const b = rnd(bitsN / 8); b[0] |= 0xc0; b[b.length - 1] |= 1; const c = bigFromBytes(b); if (isPrime(c)) return c; } }
function rsaKey(bitsN = 256) {
  for (;;) { const p = randPrime(bitsN / 2), q = randPrime(bitsN / 2); if (p === q) continue; const phi = (p - 1n) * (q - 1n), e = 65537n;
    if (egcd(e, phi)[0] !== 1n) continue; const n = p * q; if (n.toString(2).length !== bitsN) continue; return { p, q, n, e, d: modinv(e, phi), bytes: bitsN / 8 }; }
}
const EC = { p: (1n << 256n) - (1n << 32n) - 977n, n: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n,
  G: [0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n] };
const ecAdd = (P, Q) => { if (!P) return Q; if (!Q) return P; const p = EC.p; let l;
  if (P[0] === Q[0]) { if ((P[1] + Q[1]) % p === 0n) return null; l = 3n * P[0] * P[0] % p * modinv(2n * P[1], p) % p; }
  else l = ((Q[1] - P[1]) % p + p) % p * modinv(((Q[0] - P[0]) % p + p) % p, p) % p;
  const x = ((l * l - P[0] - Q[0]) % p + p) % p; return [x, ((l * (P[0] - x) - P[1]) % p + p) % p]; };
const ecMul = (k, P) => { let R = null, A = P; while (k > 0n) { if (k & 1n) R = ecAdd(R, A); A = ecAdd(A, A); k >>= 1n; } return R; };

const SERPENT = (() => {
const SB=[[3,8,15,1,10,6,5,11,14,13,4,2,7,0,9,12],[15,12,2,7,9,0,5,10,1,11,14,8,6,13,3,4],[8,6,7,9,3,12,10,15,13,1,14,4,0,11,5,2],[0,15,11,8,12,9,6,3,13,1,2,4,10,7,5,14],[1,15,8,3,12,0,11,6,2,5,4,10,9,14,7,13],[15,5,2,11,4,10,9,12,0,3,14,8,13,6,7,1],[7,2,12,5,8,4,6,11,14,9,1,15,13,3,10,0],[1,13,15,0,14,8,2,11,7,4,12,10,9,3,5,6]];
  const rl=(x,n)=>((x<<n)|(x>>>(32-n)))>>>0;
function sbox(s,X){const o=[0,0,0,0];for(let j=0;j<32;j++){const v=((X[0]>>>j)&1)|(((X[1]>>>j)&1)<<1)|(((X[2]>>>j)&1)<<2)|(((X[3]>>>j)&1)<<3);const r=SB[s][v];for(let k=0;k<4;k++)o[k]|=((r>>>k)&1)<<j;}return o.map(x=>x>>>0);}
function serpentKeys(key){const w=new Array(140).fill(0);const u=new Uint8Array(32);u.set(key);if(key.length<32)u[key.length]=1;
 for(let i=0;i<8;i++)w[i]=(u[4*i]|(u[4*i+1]<<8)|(u[4*i+2]<<16)|(u[4*i+3]<<24))>>>0;
 for(let i=8;i<140;i++)w[i]=rl((w[i-8]^w[i-5]^w[i-3]^w[i-1]^0x9e3779b9^(i-8))>>>0,11);
 const pre=w.slice(8);const K=[];for(let i=0;i<33;i++){K.push(sbox((3-i%8+8)%8,pre.slice(4*i,4*i+4)));}return K;}
function lt(X){let[a,b,c,d]=X;a=rl(a,13);c=rl(c,3);b=(b^a^c)>>>0;d=(d^c^(a<<3))>>>0;b=rl(b,1);d=rl(d,7);a=(a^b^d)>>>0;c=(c^d^(b<<7))>>>0;a=rl(a,5);c=rl(c,22);return[a,b,c,d];}
function serpentBlock(K,blk){let X=[0,1,2,3].map(i=>(blk[4*i]|(blk[4*i+1]<<8)|(blk[4*i+2]<<16)|(blk[4*i+3]<<24))>>>0);
 for(let r=0;r<32;r++){X=X.map((x,i)=>(x^K[r][i])>>>0);X=sbox(r%8,X);if(r<31)X=lt(X);}
 X=X.map((x,i)=>(x^K[32][i])>>>0);const o=new Uint8Array(16);X.forEach((v,i)=>{o[4*i]=v&255;o[4*i+1]=(v>>>8)&255;o[4*i+2]=(v>>>16)&255;o[4*i+3]=v>>>24;});return o;}

  return { keys: serpentKeys, block: serpentBlock };
})();

function cbcEngine(blockSize, encBlock, iv) {
  let buf = [], prev = Uint8Array.from(iv), last = '';
  return { feed(ch, emit) { for (const b of utf8(ch)) buf.push(b);
      while (buf.length >= blockSize) { const blk = Uint8Array.from(buf.splice(0, blockSize)); const ct = encBlock(xorb(blk, prev)); prev = ct;
        last = `${hex(blk)}  →  ${hex(ct)}`; emit(hex(ct)); } },
    status: () => last, pending: () => buf.length };
}

return { utf8, hex, unhex, rnd, aesKeyExp, aesEnc, desKeys, desBlock, bfSchedule, bfBlock, TF, chachaBlock, poly1305, aeadTag, sha256,
  modpow, modinv, bigFromBytes, bigToBytes, rsaKey, EC, ecAdd, ecMul, cbcEngine, xorb, serpentKeys: SERPENT.keys, serpentBlock: SERPENT.block };
})();
if (typeof module !== 'undefined') module.exports = CR;
