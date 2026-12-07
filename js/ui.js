/* ===== UI & Animation Controller (with EN/FI storage & safe hash routing) ===== */
(() => {
'use strict';
const $ = id => document.getElementById(id);
const MONO = 'ui-monospace, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace';
const PLAIN = [214, 244, 255];
const cv = $('cv'), ctx = cv.getContext('2d');
let cur = 0, W = 0, H = 0, dpr = 1, gx = 0, lanes = [], sparks = [], paused = false, speed = 1, rgb = [255, 255, 255], now = 0;

function readSavedLang() {
  try {
    return localStorage.getItem('cryptostream_lang') || 'en';
  } catch (e) {
    return 'en';
  }
}

function writeSavedLang(lang) {
  try {
    localStorage.setItem('cryptostream_lang', lang);
  } catch (e) {}
}

function syncHash(id) {
  try {
    if (location.hash !== '#' + id) {
      history.replaceState(null, '', '#' + id);
    }
  } catch (e) {
    try {
      location.hash = id;
    } catch (e2) {}
  }
}

function getHashCipherIndex() {
  try {
    const raw = decodeURIComponent((location.hash || '').replace(/^#/, '')).trim().toLowerCase();
    if (!raw) return 0;
    const idx = CIPHERS.findIndex(c => c.id.toLowerCase() === raw || c.name.toLowerCase() === raw);
    return idx >= 0 ? idx : 0;
  } catch (e) {
    return 0;
  }
}

let currentLang = readSavedLang();

function t(key) {
  return I18N[currentLang][key] || key;
}

const FI_TAGLINES = {
  atbash: 'Muinainen heprealainen peilisalaus',
  rot13: 'Usenetin juonipaljastusten peittäjä',
  skytale: 'Spartalainen salauskiekko',
  caesar: 'Rooman sotilasviesti Kleopatralle',
  vigenere: 'Murtumattomaksi kutsuttu salaus',
  enigma: 'Saksalaisen laivaston salauskone',
  des: 'Ensimmäinen kaupallinen salausstandardi',
  rc4: 'Rivestin virtasalaus',
  dh: 'Salainen avaintenvaihto',
  blowfish: 'Nopea ja vapaasti käytettävä lohkosalaus',
  tdes: 'Kolminkertainen DES-salaus',
  rsa: 'Julkisen avaimen salaus',
  serpent: 'AES-kilpailun tietoturvapainotteinen finalisti',
  twofish: 'AES-kilpailun finalisti',
  aes128: 'Maailmanlaajuisesti käytetty salausstandardi',
  aes256: 'Erittäin vahva salaus',
  chacha: 'Moderni internetin virtasalaus',
  ecc: 'Lyhyet avaimet, vahva tietoturva',
  kyber: 'Suunniteltu kestämään kvanttitietokoneita'
};

const FI_TYPES = {
  'Mirror cipher': 'Peilisalaus',
  'Shift cipher': 'Siirtosalaus',
  'Transposition cipher': 'Järjestyssalaus',
  'Polyalphabetic substitution': 'Moniaakkosellinen korvaussalaus',
  'Rotor machine': 'Roottorikone',
  'Block cipher (Feistel)': 'Lohkosalaus (Feistel-rakenne)',
  'Block cipher (3 × DES)': 'Lohkosalaus (3 × DES)',
  'Block cipher (SPN)': 'Lohkosalaus (SPN-rakenne)',
  'Block cipher + CTR': 'Lohkosalaus (CTR-tila)',
  'Block cipher': 'Lohkosalaus',
  'Stream cipher + AEAD': 'Virtasalaus ja todennettu salaus (AEAD)',
  'Stream cipher': 'Virtasalaus',
  'Key exchange': 'Avaintenvaihto',
  'Asymmetric encryption': 'Epäsymmetrinen salaus',
  'Elliptic curve cryptography': 'Elliptisten käyrien kryptografia',
  'Lattice-based (Post-Quantum)': 'Hilapohjainen kvanttiturvallinen kryptografia'
};

const FI_NAMES = { kyber: 'Kvanttiturvallinen (ML-KEM)' };

const FI_PHRASES = [
  ['256-bit demo; real use 2048+ bit', '256-bittinen demo; oikeassa käytössä vähintään 2048 bittiä'],
  ['3 DES keys (168 bit nominal, ≈112 bit effective)', '3 DES-avainta (nimellisesti 168 bittiä, tehollisesti noin 112 bittiä)'],
  ['Bitcoin curve; the web mostly uses', 'Bitcoinin käyttämä käyrä; verkossa käytetään enimmäkseen'],
  ['Resistant to Shor\'s algorithm', 'Kestää Shorin algoritmin'],
  ['character by character', 'merkki kerrallaan'],
  ['staff circumference:', 'sauvan ympärysmitta:'],
  ['16 letters (4x4)', '16 kirjainta (4 × 4)'],
  ['256-byte S-table', '256 tavun S-taulukko'],
  ['both sides agree', 'molemmat osapuolet päätyvät samaan tulokseen'],
  ['reversed alphabet', 'käänteinen aakkosto'],
  ['few thicknesses', 'muutamia eri paksuuksia'],
  ['Lattice problems', 'Hilaan liittyvät matemaattiset ongelmat'],
  ['1 fixed shift', '1 kiinteä siirto'],
  ['Poly1305 tag:', 'Poly1305-tunniste:'],
  ['25 choices', '25 vaihtoehtoa'],
  ['Reflector', 'Heijastin'],
  ['keystream', 'avainvirta'],
  ['XOR stream', 'XOR-virtasalaus'],
  ['1 option', '1 vaihtoehto'],
  ['MISMATCH', 'RISTIRIITA'],
  ['ex-Kyber', 'entinen Kyber'],
  ['shift +', 'siirto +']
];

function trVal(v) {
  v = String(v);
  if (currentLang !== 'fi') return v;
  for (const [a, b] of FI_PHRASES) v = v.split(a).join(b);
  return v
    .replace(/\((\d+) bit eff\.\)/g, '($1 bittiä, tehollinen)')
    .replace(/(\d+) bytes?\b/g, '$1 tavua')
    .replace(/(\d+) bits?\b/g, '$1 bittiä');
}

function localizedTagline(c) {
  return currentLang === 'fi' ? (FI_TAGLINES[c.id] || c.tagline || '') : (c.tagline || '');
}
function localizedType(c) {
  return currentLang === 'fi' ? (FI_TYPES[c.type] || c.type) : c.type;
}
function localizedName(c) {
  return currentLang === 'fi' ? (FI_NAMES[c.id] || c.name) : c.name;
}
function localizedYear(c) {
  return currentLang === 'fi' ? String(c.year).replace('BCE', 'eaa.') : c.year;
}

function updateUILanguage() {
  $('lblOldest').textContent = t('lblOldest');
  $('lblNewest').textContent = t('lblNewest');
  $('pause').textContent = paused ? t('resume') : t('pause');
  $('lblSpeed').textContent = t('lblSpeed');
  $('lblCustomMsg').textContent = t('lblCustomMsg');
  $('customText').placeholder = t('customPlaceholder');
  $('lblPlainLab').textContent = t('lblPlainLab');
  $('lblCipherLab').textContent = t('lblCipherLab');
  $('lblHowItWorks').textContent = t('lblHowItWorks');
  $('lblWhyBreak').textContent = t('lblWhyBreak');
  $('lblParams').textContent = t('lblParams');
  $('lblInsideGate').textContent = t('lblInsideGate');
  $('listBtn').textContent = t('listBtn');
  $('listClose').textContent = t('listClose');
  document.querySelector('#list header .brand').innerHTML = t('allCiphers').replace(' ', ' <b>') + '</b>';
  document.documentElement.lang = currentLang;
  $('chips').setAttribute('aria-label', t('ariaCiphers'));
  $('prev').setAttribute('aria-label', t('ariaPrev'));
  $('next').setAttribute('aria-label', t('ariaNext'));
  renderChipsAndCards();
  setInfo();
}

const hexRgb = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
const mix = (a, b, t) => `rgb(${a.map((v, i) => Math.round(v + (b[i] - v) * t)).join(',')})`;
const rnd01 = n => { const x = Math.sin(n * 12.9898 + 78.233) * 43758.5453; return x - Math.floor(x); };
const esc = s => String(s).replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));

function buildLanes(preroll = true) {
  const c = CIPHERS[cur]; lanes = []; sparks = [];
  const n = H < 330 ? 3 : H < 470 ? 5 : H < 600 ? 7 : 9, mid = (n - 1) / 2;
  const top = 60, bot = 26, area = H - top - bot, lineH = area / (n + 0.2), cy = top + area / 2;
  const fs0 = Math.max(13, Math.min(30, W / 40, lineH * 0.7));
  for (let i = 0; i < n; i++) {
    const d = Math.abs(i - mid), font = fs0 * (1 - 0.07 * d);
    ctx.font = `${font}px ${MONO}`; const cell = ctx.measureText('M').width;
    lanes.push({ i, d, y: cy + (i - mid) * lineH, font, cell, alpha: Math.max(0.28, 1 - 0.19 * d),
      v: (95 + Math.random() * 35) * (fs0 / 22) * (d === 0 ? 1 : 0.92 + Math.random() * 0.16),
      spacing: c.direct ? cell : c.k * 1.12 * cell, eng: c.make(), items: [], q: [], acc: 0, head: 0, inn: [], out: [], lastMsg: -1 });
    lanes[i].head = -lanes[i].spacing * 2;
  }
  if (preroll) { const steps = Math.ceil(Math.max(...lanes.map(l => W / l.v)) * 30) + 20; for (let s = 0; s < steps; s++) step(1 / 30, true); }
}

function refill(L) {
  const c = CIPHERS[cur];
  const customInput = $('customText');
  let msgSource = typeof c.msgs === 'object' && !Array.isArray(c.msgs) ? (c.msgs[currentLang] || c.msgs.en) : c.msgs;

  if (customInput && customInput.value.trim() !== '') {
    msgSource = [customInput.value.trim()];
  }

  let k; do { k = Math.floor(Math.random() * msgSource.length); } while (k === L.lastMsg && msgSource.length > 1); L.lastMsg = k;
  const tStr = c.prep(msgSource[k]), arr = [...tStr].reverse();
  arr.forEach((ch, j) => L.items.push({ ch, last: j === arr.length - 1 }));
  for (let j = 0; j < c.sep; j++) L.items.push({ ch: ' ', gap: true });
}

function step(dt, quiet) {
  const c = CIPHERS[cur];
  for (const L of lanes) {
    const emit = (str, cls = 0) => { for (const g of [...str].reverse()) L.q.push({ g, cls }); };
    if (c.direct || L.q.length < 44) L.head += L.v * dt;
    while (L.head >= -L.spacing) {
      if (!L.items.length) refill(L);
      const it = L.items.shift(); L.inn.push({ ch: it.ch, gap: it.gap, last: it.last, x: L.head, seed: Math.random() * 1000 }); L.head -= L.spacing;
    }
    for (const s of L.inn) s.x += L.v * dt;
    while (L.inn.length && L.inn[0].x >= gx) {
      const s = L.inn.shift();
      if (c.direct) { L.out.push({ g: s.gap ? ' ' : L.eng.map(s.ch), x: s.x, age: 0, cls: 0, seed: s.seed }); }
      else if (!s.gap) { L.eng.feed(s.ch, emit); if (s.last && L.eng.end) L.eng.end(emit); }
      if (!quiet && !s.gap && s.ch !== ' ' && sparks.length < 160 && L.d < 2) for (let k = 0; k < 2; k++) sparks.push({ x: gx, y: L.y, vx: 30 + Math.random() * 90, vy: (Math.random() - 0.5) * 90, life: 0.5 + Math.random() * 0.4, t: 0 });
    }
    for (const s of L.out) { s.x += L.v * dt; s.age += dt; }
    if (!c.direct) {
      L.acc += L.v * dt;
      while (L.q.length && L.acc >= L.cell) { L.acc -= L.cell; const o = L.q.shift(); L.out.push({ g: o.g, x: gx + L.acc, age: 0, cls: o.cls, seed: Math.random() * 1000 }); }
      if (!L.q.length) L.acc = Math.min(L.acc, L.cell);
    }
    while (L.out.length && L.out[0].x > W + L.cell * 2) L.out.shift();
  }
  for (const p of sparks) { p.t += dt; p.x += p.vx * dt; p.y += p.vy * dt; }
  sparks = sparks.filter(p => p.t < p.life);
}

function draw() {
  const c = CIPHERS[cur]; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  const flk = Math.floor(now * 22);
  const zone = lanes.length ? lanes[0].cell * 4 : 80;
  let g = ctx.createLinearGradient(gx - zone * 1.6, 0, gx + zone * 1.6, 0);
  g.addColorStop(0, 'rgba(0,0,0,0)'); g.addColorStop(0.5, `rgba(${rgb},0.16)`); g.addColorStop(1, 'rgba(0,0,0,0)');
  ctx.fillStyle = g; ctx.fillRect(gx - zone * 1.6, 0, zone * 3.2, H);
  g = ctx.createLinearGradient(0, 0, 0, H);
  g.addColorStop(0, 'rgba(0,0,0,0)'); g.addColorStop(0.5, `rgba(${rgb},0.95)`); g.addColorStop(1, 'rgba(0,0,0,0)');
  ctx.fillStyle = g; ctx.fillRect(gx - 1, 0, 2, H);
  const mid = lanes[(lanes.length - 1) / 2]; if (mid) {
    const R = mid.font * 1.15; ctx.save(); ctx.translate(gx, mid.y); ctx.lineWidth = 2; ctx.strokeStyle = `rgb(${rgb})`; ctx.shadowColor = `rgb(${rgb})`; ctx.shadowBlur = 14;
    for (let k = 0; k < 3; k++) { ctx.beginPath(); const a0 = now * (1.6 - k * 0.9) + k * 2.1; ctx.arc(0, 0, R + k * 5, a0, a0 + 1.7 - k * 0.3); ctx.stroke(); }
    ctx.restore();
  }
  for (const L of lanes) {
    ctx.font = `${L.font}px ${MONO}`;
    const glow = L.d === 0;
    for (const s of L.inn) {
      if (s.gap || s.ch === ' ' || s.x < -L.cell || s.x > gx + 2) continue;
      const dd = gx - s.x; let ch = s.ch, col = `rgb(${PLAIN})`, a = L.alpha;
      if (dd < zone) { const p = 1 - dd / zone;
        if (rnd01(s.seed + flk) < p * p * 0.9) ch = c.charset[Math.floor(rnd01(s.seed * 3 + flk * 1.7) * c.charset.length)];
        col = mix(PLAIN, rgb, p * p); a *= 1 - p * p * p * (c.direct ? 0 : 0.55); }
      ctx.globalAlpha = a; ctx.fillStyle = col; ctx.shadowBlur = glow ? 6 : 0; ctx.shadowColor = col; ctx.fillText(ch, s.x, L.y);
    }
    for (const s of L.out) {
      if (s.g === ' ' || s.x > W + L.cell) continue;
      let ch = s.g, col;
      if (s.cls === 1) col = 'rgb(255,255,255)';
      else col = mix([255, 255, 255], rgb, Math.min(1, s.age / 0.7));
      if (s.age < 0.45 && rnd01(s.seed + flk) < 1 - s.age / 0.45) ch = c.charset[Math.floor(rnd01(s.seed * 5 + flk * 2.3) * c.charset.length)];
      ctx.globalAlpha = L.alpha; ctx.fillStyle = col; ctx.shadowBlur = glow ? 10 : 0; ctx.shadowColor = `rgb(${rgb})`; ctx.fillText(ch, s.x, L.y);
    }
  }
  ctx.globalAlpha = 1; ctx.shadowBlur = 0;
  for (const p of sparks) { const a = 1 - p.t / p.life; ctx.fillStyle = `rgba(${rgb},${a})`; ctx.fillRect(p.x, p.y, 2.2, 2.2); }
}

let last = performance.now();
function frame(t) {
  const real = Math.min(0.05, (t - last) / 1000); last = t; now += real;
  if (!paused) step(real * speed, false);
  draw(); requestAnimationFrame(frame);
}

function resize() {
  const r = cv.parentElement.getBoundingClientRect(); dpr = Math.min(2, window.devicePixelRatio || 1);
  W = Math.max(300, r.width); H = Math.max(200, r.height); gx = W / 2;
  cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr); cv.style.width = W + 'px'; cv.style.height = H + 'px';
  buildLanes();
}
let rt; window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(resize, 120); });

function bars(s, color) { let h = ''; for (let i = 1; i <= 10; i++) h += `<i style="${i <= s ? `background:${color};box-shadow:0 0 8px ${color}` : ''}"></i>`; return h; }

function setInfo() {
  const c = CIPHERS[cur];
  document.documentElement.style.setProperty('--ac', c.color);
  document.documentElement.style.setProperty('--ac-rgb', hexRgb(c.color).join(','));

  $('iName').textContent = localizedName(c);
  $('iTag').textContent = localizedTagline(c);

  $('iMeta').innerHTML =
    `<b>${esc(localizedYear(c))}</b><span>${esc(localizedType(c))}</span>${c.demo ? `<span class="demo">${esc(t('demoBadge'))}</span>` : ''}`;

  $('iBars').innerHTML = bars(c.strength, c.color);

  const levelText = c.level
    ? (c.level[currentLang] || c.level.en)
    : (I18N[currentLang].strLevels[c.strength] || '');

  const securityLabel = t('secLevel');
  $('iStr').textContent = `${securityLabel} ${c.strength}/10 · ${levelText}`;
  $('iScale').textContent = t('scaleNote');

  const descText = typeof c.desc === 'object'
    ? (c.desc[currentLang] || c.desc.en)
    : c.desc;

  const weakText = typeof c.weak === 'object'
    ? (c.weak[currentLang] || c.weak.en)
    : c.weak;

  $('iDesc').textContent = descText;
  $('iWeak').textContent = weakText;

  $('iParams').innerHTML = c.params.map(([k, v]) => {
    const label = (I18N[currentLang].paramLabels && I18N[currentLang].paramLabels[k]) || k;
    return `<div><dt>${esc(label)}</dt><dd>${esc(trVal(v))}</dd></div>`;
  }).join('');

  $('gateName').textContent = localizedName(c).toUpperCase();
  $('stageTag').textContent = localizedTagline(c);

  $('count').textContent = `${cur + 1} / ${CIPHERS.length}`;
  $('prev').disabled = cur === 0;
  $('next').disabled = cur === CIPHERS.length - 1;

  $('prevN').textContent = cur > 0 ? localizedName(CIPHERS[cur - 1]) : '';
  $('nextN').textContent = cur < CIPHERS.length - 1 ? localizedName(CIPHERS[cur + 1]) : '';

  document.querySelectorAll('#chips button').forEach((b, i) => {
    b.classList.toggle('on', i === cur);
    if (i === cur) b.scrollIntoView({ inline: 'center', block: 'nearest', behavior: 'smooth' });
  });

  document.querySelectorAll('#list .card').forEach((b, i) => b.classList.toggle('on', i === cur));
  document.title = `Cryptostream · ${localizedName(c)}`;

  syncHash(c.id);
}

function liveInfo() {
  const c = CIPHERS[cur], L = lanes[(lanes.length - 1) / 2]; if (!L) return;
  let h = esc(trVal(L.eng.status ? L.eng.status() : ''));
  if (c.wheel != null) { const sh = c.wheel; const top = [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'], bot = top.map((_, i) => top[(i + sh) % 26]);
    const m = (L.eng.status() || '')[0]; const hi = ch => (ch === m ? `<u>${ch}</u>` : ch);
    h = `<div class="wheel"><span>${t('wheelPlain')}</span>${top.map(hi).join('')}</div><div class="wheel"><span>${t('wheelCipher')}</span>${bot.map((ch, i) => (top[i] === m ? `<u>${ch}</u>` : ch)).join('')}</div><div>${h}</div>`; }
  else if (c.id === 'enigma') h += `<div>${t('rotatorsPos')}: ${esc(L.eng.pos())}</div>`;
  $('iLive').innerHTML = h || `<span class="dim">${t('waiting')}</span>`;
}
setInterval(liveInfo, 150);

function go(i, dir) {
  i = Math.max(0, Math.min(CIPHERS.length - 1, i)); if (i === cur && lanes.length) return;
  dir = dir || (i > cur ? 1 : -1); cur = i;
  const st = $('stage'); st.classList.remove('swapN', 'swapP'); void st.offsetWidth; st.classList.add(dir > 0 ? 'swapN' : 'swapP');
  const inf = $('info'); inf.classList.remove('fade'); void inf.offsetWidth; inf.classList.add('fade');
  rgb = hexRgb(CIPHERS[cur].color); setInfo(); buildLanes();
}

$('next').onclick = () => go(cur + 1, 1); $('prev').onclick = () => go(cur - 1, -1);
addEventListener('keydown', e => {
  if (e.target.tagName === 'INPUT') return;
  if (e.key === 'ArrowRight' || e.key === 'd') go(cur + 1, 1);
  else if (e.key === 'ArrowLeft' || e.key === 'a') go(cur - 1, -1);
  else if (e.key === 'Home') go(0, -1); else if (e.key === 'End') go(CIPHERS.length - 1, 1);
  else if (e.key === ' ') { e.preventDefault(); togglePause(); }
  else if (e.key === 'l' || e.key === 'L') toggleList();
  else if (e.key === 'Escape') $('list').classList.remove('open');
});

window.addEventListener('hashchange', () => {
  const idx = getHashCipherIndex();
  if (idx !== cur) go(idx);
});

let wl = 0; $('stage').addEventListener('wheel', e => { const d = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY; if (Math.abs(d) < 8) return; e.preventDefault(); if (performance.now() - wl < 450) return; wl = performance.now(); go(cur + (d > 0 ? 1 : -1)); }, { passive: false });
let px = null; cv.addEventListener('pointerdown', e => { px = e.clientX; });
addEventListener('pointerup', e => { if (px == null) return; const dx = e.clientX - px; px = null; if (Math.abs(dx) > 70) go(cur + (dx < 0 ? 1 : -1)); });

function togglePause() { paused = !paused; $('pause').textContent = paused ? t('resume') : t('pause'); }
function setSpeed(v) { speed = Math.max(0.25, Math.min(4, v)); $('spd').value = speed; $('spdV').textContent = speed.toFixed(1) + '×'; }
$('pause').onclick = togglePause; $('spd').oninput = e => setSpeed(+e.target.value);
function toggleList() { $('list').classList.toggle('open'); }
$('listBtn').onclick = toggleList; $('list').addEventListener('click', e => { if (e.target === $('list') || e.target.id === 'listClose') $('list').classList.remove('open'); });

window.toggleLang = function() {
  currentLang = currentLang === 'en' ? 'fi' : 'en';
  writeSavedLang(currentLang);
  updateUILanguage();
  buildLanes();
};
$('langBtn').onclick = window.toggleLang;

function renderChipsAndCards() {
  $('chips').innerHTML = CIPHERS.map((c, i) => `<button style="--c:${c.color}" data-i="${i}"><b>${esc(localizedName(c))}</b><small>${esc(localizedYear(c))}</small></button>`).join('');

  $('cards').innerHTML = CIPHERS.map((c, i) =>
    `<button class="card" style="--c:${c.color}" data-i="${i}">
      <span class="n">${String(i + 1).padStart(2, '0')}</span>
      <h3>${esc(localizedName(c))}</h3>
      <p class="y">${esc(localizedYear(c))} · ${esc(localizedType(c))}</p>
      <div class="bars">${bars(c.strength, c.color)}</div>
      <p class="t">${esc(localizedTagline(c))}</p>
    </button>`
  ).join('');
}

function buildChipsAndCards() {
  renderChipsAndCards();
  $('chips').addEventListener('click', e => { const b = e.target.closest('button'); if (b) go(+b.dataset.i); });

  $('cards').addEventListener('click', e => {
    const b = e.target.closest('.card');
    if (b) {
      go(+b.dataset.i);
      $('list').classList.remove('open');
    }
  });
}

cur = getHashCipherIndex();
rgb = hexRgb(CIPHERS[cur].color);
buildChipsAndCards();
updateUILanguage();
resize();
requestAnimationFrame(t => { last = t; frame(t); });
})();
