'use strict';
// Banner + info akun (V.1FSC.182). Satu tampilan untuk semua layanan:
// banner server (file -b Dropbear, dirapikan) lalu kotak INFO AKUN di bawahnya.
// - SSH: Dropbear berpatch (penanda -V SC1FORCR_ACCOUNT_BANNER_V1) mengirim
//   DIR/<username> tepat sebelum USERAUTH_SUCCESS sebagai satu-satunya banner.
//   File ditulis api.js (buat/trial/perpanjang) dan checker (tiap siklus).
// - VMess/VLESS/Trojan: Xray tidak punya banner, jadi 1FTunnel memanggil
//   POST /vps/account-banner lewat tunnel yang baru tersambung (SOCKS ke
//   127.0.0.1:80 di VPS) dengan UUID/password config-nya, lalu menampilkan
//   html jawaban sebagai Pesan Server sebelum "Tersambung".
// ACCOUNT_BANNER_ENABLE=0: DIR dihapus (Dropbear kembali kirim banner di awal)
// dan endpoint menjawab 404.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DIR = process.env.SSH_ACCOUNT_BANNER_DIR || '/run/sc-1forcr/ssh-banner';
// Batas sama dengan SC_ACCOUNT_BANNER_MAX di patch Dropbear.
const MAX_BYTES = 4000;
// Banner server lebih besar dari ini tidak ikut (Dropbear sendiri membatasi 2000).
const SERVER_BANNER_READ_MAX = 16384;
// Sama dengan sc_account_banner_name_ok di patch: tanpa titik di depan.
const NAME_RE = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/;
const GB = 1024 * 1024 * 1024;
const MONTHS = ['Januari', 'Februari', 'Maret', 'April', 'Mei', 'Juni', 'Juli', 'Agustus', 'September', 'Oktober', 'November', 'Desember'];
const DROPBEAR_OVERRIDE = '/etc/systemd/system/dropbear.service.d/override.conf';
const DROPBEAR_DEFAULT = '/etc/default/dropbear';
const TYPE_LABEL = { ssh: 'SSH', vmess: 'VMess', vless: 'VLESS', trojan: 'Trojan' };

function enabled() {
  return !/^(0|false|off|no)$/i.test(String(process.env.ACCOUNT_BANNER_ENABLE ?? '1').trim());
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// date_exp disimpan sebagai jam lokal VPS tanpa zona (bawaan WIB). Tanpa jam =
// berlaku sampai akhir hari itu, sama seperti notifParseLocalDate.
function parseLocalDate(value) {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/.exec(String(value || '').trim());
  if (!m) return null;
  const d = new Date(
    Number(m[1]), Number(m[2]) - 1, Number(m[3]),
    m[4] === undefined ? 23 : Number(m[4]),
    m[5] === undefined ? 59 : Number(m[5]),
    m[6] === undefined ? 59 : Number(m[6])
  );
  return Number.isFinite(d.getTime()) ? { date: d, withTime: m[4] !== undefined } : null;
}

function humanDate(value) {
  const p = parseLocalDate(value);
  if (!p) return String(value || '-').slice(0, 40);
  const d = p.date;
  const day = `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
  if (!p.withTime) return day;
  return `${day} • ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

// File SSH ditulis ulang paling lambat tiap siklus checker (5 menit), jadi sisa
// waktu hanya dalam hari supaya tidak basi. Di bawah sehari, jamnya sudah
// terlihat di baris masa aktif.
function remainingText(value, nowMs) {
  const p = parseLocalDate(value);
  if (!p) return '';
  const ms = p.date.getTime() - nowMs;
  if (ms <= 0) return 'sudah berakhir';
  const days = Math.floor(ms / 86400000);
  return days >= 1 ? `${days} hari lagi` : 'kurang dari 1 hari';
}

function gbText(bytes) {
  const n = Math.max(0, Number(bytes) || 0) / GB;
  return `${n.toFixed(2).replace(/\.?0+$/, '')} GB`;
}

function quotaText(quotaGb, usedBytes) {
  const quota = Number(quotaGb || 0);
  if (!Number.isFinite(quota) || quota <= 0) return 'Unlimited';
  const total = Math.floor(quota * GB);
  return `${gbText(total - Math.max(0, Number(usedBytes) || 0))} dari ${gbText(total)}`;
}

// Bingkai bersiku, tanpa garis samping: 1FTunnel dan HTTP Custom memakai font
// proporsional dan rata tengah, jadi garis samping tidak pernah lurus. Baris
// kosong juga tidak dipakai, karena 1FTunnel membuang semua baris kosong.
const FRAME_COLOR = '#00e5ff';
const LABEL_COLOR = '#8fdcd2';
const VALUE_COLOR = '#ffffff';
const GOOD_COLOR = '#3dff9e';
const FRAME_TOP = (title) => `╭━━━━〔 ${title} 〕━━━━╮`;
const FRAME_BOTTOM = '╰━━━━━━━━━━━━━━━━━━━╯';

function renderInfo(account, nowMs = Date.now()) {
  const row = (label, value, color = VALUE_COLOR) =>
    `<font color="${LABEL_COLOR}">${label} :</font> <font color="${color}">${value}</font><br>`;
  const lines = [
    '<div style="text-align:center">',
    `<font color="${FRAME_COLOR}"><b>${FRAME_TOP('INFO AKUN')}</b></font><br>`
  ];
  const label = TYPE_LABEL[String(account.type || 'ssh').toLowerCase()];
  if (label) lines.push(row('Layanan', escapeHtml(label)));
  lines.push(row('Username', `<b>${escapeHtml(account.username)}</b>`));
  lines.push(row('Masa aktif', escapeHtml(humanDate(account.dateExp))));
  const remaining = remainingText(account.dateExp, nowMs);
  if (remaining) lines.push(row('Sisa waktu', escapeHtml(remaining), GOOD_COLOR));
  lines.push(row('Sisa kuota', escapeHtml(quotaText(account.quotaGb, account.usedBytes)), GOOD_COLOR));
  lines.push(`<font color="${FRAME_COLOR}"><b>${FRAME_BOTTOM}</b></font>`);
  lines.push('</div>');
  return lines.join('\n');
}

// Lokasi banner yang dipakai Dropbear: -b di ExecStart override, lalu
// DROPBEAR_BANNER di /etc/default/dropbear. Kosong = tanpa banner server.
function serverBannerPath() {
  if (process.env.SSH_ACCOUNT_BANNER_SOURCE !== undefined) return process.env.SSH_ACCOUNT_BANNER_SOURCE;
  try {
    const exec = fs.readFileSync(DROPBEAR_OVERRIDE, 'utf8').split('\n').filter((l) => /^ExecStart=\//.test(l)).pop() || '';
    const m = / -b (\S+)/.exec(exec);
    if (m) return m[1];
    if (exec) return '';
  } catch (_) {}
  try {
    const m = /^DROPBEAR_BANNER="?([^"\n]*)"?/m.exec(fs.readFileSync(DROPBEAR_DEFAULT, 'utf8'));
    if (m) return m[1].trim();
  } catch (_) {}
  return '';
}

// Tag yang dibuka banner penyewa tapi tidak ditutup ditutup di ujungnya,
// supaya warna/huruf tebal/rata tengahnya tidak menular ke kotak info di bawah.
const VOID_TAGS = new Set(['br', 'hr', 'img', 'wbr', 'meta', 'link', 'input', 'area', 'base', 'col', 'source', 'track', 'embed', 'param']);
function closeOpenTags(html) {
  const stack = [];
  const re = /<\s*(\/)?\s*([a-z][a-z0-9]*)\b[^>]*?(\/)?\s*>/gi;
  let m;
  while ((m = re.exec(html))) {
    const name = m[2].toLowerCase();
    if (VOID_TAGS.has(name) || m[3]) continue;
    if (!m[1]) { stack.push(name); continue; }
    const i = stack.lastIndexOf(name);
    if (i >= 0) stack.length = i;
  }
  return html + stack.reverse().map((name) => `</${name}>`).join('');
}

// Banner custom penyewa SC dirapikan supaya aman digabung di atas kotak info:
// komentar, script/style, dan karakter kontrol dibuang, spasi di awal/akhir
// dibuang, teks polos (tanpa tag) di-escape dan barisnya diberi <br>, tag yang
// belum ditutup ditutup.
function sanitizeServerBanner(raw) {
  let s = String(raw || '').replace(/^﻿/, '').replace(/\r\n?/g, '\n');
  s = s.replace(/<!--[\s\S]*?(-->|$)/g, '');
  s = s.replace(/<\s*(script|style|iframe|object|embed|svg)\b[\s\S]*?(<\s*\/\s*\1\s*>|$)/gi, '');
  s = s.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
  s = s.replace(/<\s*\/?\s*[a-z][^>]*$/i, '');
  s = s.trim();
  if (!s) return '';
  if (!/<\s*\/?\s*[a-z][a-z0-9]*\b[^>]*>/i.test(s)) {
    return s.split('\n').map((line) => escapeHtml(line.trimEnd())).join('<br>\n');
  }
  return closeOpenTags(s);
}

function compactHtml(html) {
  return html.replace(/[\n\t]+/g, ' ').replace(/ {2,}/g, ' ').trim();
}

function readServerBanner() {
  const file = serverBannerPath();
  if (!file) return '';
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > SERVER_BANNER_READ_MAX) return '';
    return sanitizeServerBanner(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return '';
  }
}

// Banner server di atas, kotak info di bawah (permintaan pemilik). Tanpa
// spasi/baris baru di antara keduanya: teks di antara dua blok membuat baris
// pertama kotak info kehilangan rata tengah di 1FTunnel (Html Android).
// Kotak info selalu ada; banner server ikut kalau muat (dipadatkan dulu kalau
// perlu, sama seperti dropbear_safe_banner). Tidak muat = kotak info saja.
function compose(account, serverBanner, nowMs = Date.now()) {
  const info = renderInfo(account, nowMs);
  if (Buffer.byteLength(info) > MAX_BYTES) return '';
  if (!serverBanner) return info;
  for (const banner of [serverBanner, compactHtml(serverBanner)]) {
    const html = banner + info;
    if (Buffer.byteLength(html) <= MAX_BYTES) return html;
  }
  return info;
}

function ensureDir() {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  fs.chmodSync(DIR, 0o700);
}

// Tulis hanya kalau isi berubah; rename atomik supaya Dropbear tidak pernah
// membaca file setengah jadi (file sementara diawali titik = ditolak patch).
function writeFileIfChanged(name, html) {
  const file = path.join(DIR, name);
  try {
    if (fs.readFileSync(file, 'utf8') === html) return false;
  } catch (_) {}
  const tmp = path.join(DIR, `.tmp-${name}-${process.pid}`);
  fs.writeFileSync(tmp, html, { mode: 0o600 });
  fs.renameSync(tmp, file);
  return true;
}

function normalize(account) {
  const username = String(account?.username || '').trim();
  if (!NAME_RE.test(username)) return null;
  return {
    type: 'ssh',
    username,
    dateExp: account.dateExp ?? account.date_exp,
    quotaGb: account.quotaGb ?? account.quota,
    usedBytes: account.usedBytes ?? account.used_bytes
  };
}

function writeOne(account, nowMs = Date.now()) {
  if (!enabled()) return false;
  const acc = normalize(account);
  if (!acc) return false;
  const html = compose(acc, readServerBanner(), nowMs);
  if (!html) return false;
  ensureDir();
  return writeFileIfChanged(acc.username, html);
}

function remove(username) {
  const name = String(username || '').trim();
  if (!NAME_RE.test(name)) return;
  try { fs.unlinkSync(path.join(DIR, name)); } catch (_) {}
}

// accounts = semua akun SSH AKTIF. File akun lain (terhapus, terkunci, habis)
// dibuang. Fitur mati = DIR dihapus, Dropbear kembali ke banner awal.
function sync(accounts, nowMs = Date.now()) {
  if (!enabled()) {
    fs.rmSync(DIR, { recursive: true, force: true });
    return { written: 0, removed: 0, disabled: true };
  }
  ensureDir();
  const serverBanner = readServerBanner();
  const keep = new Set();
  let written = 0;
  let removed = 0;
  for (const account of accounts || []) {
    const acc = normalize(account);
    if (!acc) continue;
    const html = compose(acc, serverBanner, nowMs);
    if (!html) continue;
    keep.add(acc.username);
    if (writeFileIfChanged(acc.username, html)) written += 1;
  }
  for (const name of fs.readdirSync(DIR)) {
    if (keep.has(name)) continue;
    try {
      fs.unlinkSync(path.join(DIR, name));
      removed += 1;
    } catch (_) {}
  }
  return { written, removed, disabled: false };
}

// ── Endpoint Xray ─────────────────────────────────────────────────────────
// Akun dicari dari rahasianya, karena config Xray tidak memuat nama akun.
// SSH sengaja tidak dilayani: Dropbear sudah mengirim banner, dan endpoint
// publik username+password akan jadi jalan menebak password tanpa batas sshd.
const XRAY_ACCOUNTS = {
  vmess: { table: 'account_vmesses', secret: 'uuid' },
  vless: { table: 'account_vlesses', secret: 'uuid' },
  trojan: { table: 'account_trojans', secret: 'password' },
};

// Hanya permintaan GAGAL yang dihitung per alamat: lewat tunnel semua pengguna
// datang dari 127.0.0.1, jadi pengguna sah (selalu cocok) tidak saling menahan.
// Batas per rahasia menahan aplikasi yang mengulang terus.
const failHits = new Map();
const okHits = new Map();
function hit(map, key, max, windowMs, now) {
  const list = (map.get(key) || []).filter((t) => now - t < windowMs);
  const over = list.length >= max;
  if (!over) list.push(now);
  map.set(key, list);
  if (map.size > 20000) map.clear();
  return over;
}
function count(map, key, windowMs, now) {
  return (map.get(key) || []).filter((t) => now - t < windowMs).length;
}

function clientKey(req) {
  const parts = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
  return parts.pop() || req.socket?.remoteAddress || '';
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

async function lookupXray(deps, type, secret, nowMs = Date.now()) {
  const spec = XRAY_ACCOUNTS[type];
  const row = await deps.get(
    `SELECT username, ${spec.secret} AS s, date_exp, quota FROM ${spec.table} WHERE ${spec.secret} = ? LIMIT 1`, [secret]);
  if (!row || !safeEqual(row.s ?? '', secret)) return null;
  const usage = await deps.get(
    'SELECT MAX(used_bytes) AS used_bytes FROM account_quota_usage WHERE account_type=? AND LOWER(username)=LOWER(?)',
    [type, row.username]).catch(() => null);
  const account = {
    type, username: row.username, dateExp: row.date_exp, quotaGb: row.quota,
    usedBytes: Math.max(0, Number(usage?.used_bytes) || 0)
  };
  return {
    html: compose(account, readServerBanner(), nowMs),
    account: {
      type, username: row.username, date_exp: row.date_exp,
      quota_gb: Number(row.quota) || 0, used_bytes: account.usedBytes,
      unlimited: !(Number(row.quota) > 0)
    }
  };
}

async function handleBanner(req, res, deps) {
  if (!enabled()) return deps.fail(res, 404, 'not found');
  const now = Date.now();
  const ip = clientKey(req);
  if (count(failHits, ip, 10 * 60 * 1000, now) >= 30) return deps.fail(res, 429, 'terlalu sering, coba lagi nanti');
  const type = String(req.body?.type || '').toLowerCase();
  const secret = String(req.body?.secret ?? '');
  if (!XRAY_ACCOUNTS[type] || secret.length < 1 || secret.length > 256) {
    hit(failHits, ip, Infinity, 10 * 60 * 1000, now);
    return deps.fail(res, 400, 'akun tidak valid');
  }
  const secretKey = crypto.createHash('sha256').update(`${type}:${secret}`).digest('hex');
  if (hit(okHits, secretKey, 20, 10 * 60 * 1000, now)) return deps.fail(res, 429, 'terlalu sering, coba lagi nanti');
  try {
    const out = await lookupXray(deps, type, secret, now);
    if (!out) {
      hit(failHits, ip, Infinity, 10 * 60 * 1000, now);
      return deps.fail(res, 404, 'akun tidak ditemukan');
    }
    res.set('Cache-Control', 'no-store');
    return deps.ok(res, out);
  } catch (e) {
    console.error('[account-banner]', e?.message || e);
    return deps.fail(res, 500, 'banner error');
  }
}

// Rute publik (sebelum auth /vps): rahasia akun adalah kuncinya.
function mountPublic(app, deps) {
  app.post('/vps/account-banner', (req, res) => handleBanner(req, res, deps));
}

module.exports = {
  DIR, MAX_BYTES, enabled, renderInfo, compose, sanitizeServerBanner, closeOpenTags, serverBannerPath,
  readServerBanner, writeOne, remove, sync, humanDate, remainingText, quotaText, mountPublic,
  handleBanner, lookupXray
};
