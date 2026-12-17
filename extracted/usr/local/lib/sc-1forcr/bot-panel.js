'use strict';

// Bot Panel SC 1FORCR
// -------------------
// Bot Telegram jualan akun (buat, trial, perpanjang) untuk server ini dan
// server SC 1FORCR lain yang didaftarkan admin lewat domain + token API.
// Hanya jalan saat BOT_PANEL_ENABLE=1 (service sc-1forcr-botpanel).
//
// Bot jualan terpisah dari bot notifikasi: bot ini hanya memakai
// BOT_PANEL_TOKEN dan BOT_PANEL_ADMIN_IDS. TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID
// tetap milik notifikasi api.js, backup, dan notif online, dan tidak dibaca di
// sini. Kabar toko (top up masuk, penjualan, pesanan bermasalah) dikirim bot
// ini ke chat pribadi admin.
//
// Hemat resource (target VPS 1 GB / 1 vCPU):
// - Tanpa dependensi baru: hanya modul bawaan Node dan sqlite3 milik api.js.
// - Long polling getUpdates 50 detik: saat sepi hanya satu request per 50 detik.
// - Pengecekan pembayaran hanya berjalan selama ada top up yang menunggu.
// - QRIS dikirim sebagai URL gambar dari gateway; server ini tidak membuat gambar.
//
// Uang pembeli: saldo hanya berubah di dalam tx() lewat applyBalance(), dan
// tidak ada panggilan jaringan di dalam transaksi. Pembelian memotong saldo
// dulu, lalu memanggil API server; gagal yang pasti = saldo dikembalikan,
// hasil yang tidak pasti (timeout) = pesanan ditandai "review" untuk admin.

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const dns = require('dns');

const ENV = process.env;

function envStr(key, fallback = '') {
  const value = ENV[key];
  return String(value === undefined || value === null ? fallback : value).trim();
}

function parseIdList(raw) {
  return [...new Set(String(raw || '').split(/[\s,;]+/).map((s) => s.trim()).filter((s) => /^\d{4,20}$/.test(s)))];
}

const CONFIG = {
  enabled: envStr('BOT_PANEL_ENABLE', '0') === '1',
  token: envStr('BOT_PANEL_TOKEN'),
  dbPath: envStr('BOT_PANEL_DB', '/var/lib/sc-1forcr-botpanel/bot-panel.db'),
  domain: envStr('DOMAIN').toLowerCase(),
  localPort: Number(envStr('PORT', '0')) || 0,
  localToken: envStr('API_AUTH_TOKEN') || envStr('AUTH_TOKEN'),
  adminIds: parseIdList(envStr('BOT_PANEL_ADMIN_IDS'))
};

const DEFAULT_GOPAY_BASE = 'https://api-gopay.sawargipay.cloud';
const DEFAULT_SHOPEE_BASE = 'https://v1-gateway.autogopay.site';
const LINE = '------------------------------';
const DURATIONS = [1, 3, 7, 15, 30, 60, 90];
const TOPUP_PRESETS = [10000, 20000, 50000, 100000];
const PENDING_TTL_MS = 10 * 60 * 1000;
const DEPOSIT_CHECK_MS = 10 * 1000;
const DEPOSIT_GRACE_MS = 30 * 60 * 1000;

const PROTOCOLS = {
  ssh: { label: 'SSH / UDP', create: '/vps/sshvpn', trial: '/vps/trialsshvpn', renew: 'renewsshvpn' },
  vmess: { label: 'VMess', create: '/vps/vmessall', trial: '/vps/trialvmessall', renew: 'renewvmess' },
  vless: { label: 'VLESS', create: '/vps/vlessall', trial: '/vps/trialvlessall', renew: 'renewvless' },
  trojan: { label: 'Trojan', create: '/vps/trojanall', trial: '/vps/trialtrojanall', renew: 'renewtrojan' }
};

// ── Utilitas ────────────────────────────────────────────────────────────────

const now = () => Date.now();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function log(...args) {
  console.log('[bot-panel]', ...args);
}

class UserError extends Error {}

function rupiah(value) {
  const n = Math.trunc(Number(value) || 0);
  const digits = String(Math.abs(n)).replace(/\B(?=(\d{3})+(?!\d))/g, '.');
  return `${n < 0 ? '-' : ''}Rp ${digits}`;
}

function wib(ms = now()) {
  return new Date(Number(ms) + 7 * 3600 * 1000).toISOString().replace('T', ' ').slice(0, 19);
}

function wibDayStart(ms = now()) {
  return Date.parse(`${wib(ms).slice(0, 10)}T00:00:00+07:00`);
}

function escapeHtml(value) {
  return String(value === undefined || value === null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function maskSecret(value) {
  const text = String(value || '');
  if (!text) return '-';
  if (text.length <= 8) return '****';
  return `${text.slice(0, 4)}****${text.slice(-4)}`;
}

function toInt(raw) {
  const text = String(raw === undefined || raw === null ? '' : raw).replace(/[.,\s]/g, '').replace(/^rp/i, '');
  return /^-?\d{1,12}$/.test(text) ? Number(text) : NaN;
}

function strictInt(raw) {
  const text = String(raw ?? '').trim();
  return /^\d{1,12}$/.test(text) ? Number(text) : NaN;
}

function rupiahInput(raw) {
  const text = String(raw ?? '').trim().replace(/^rp\s*/i, '');
  if (/^\d{1,3}([.,])\d{3}(?:\1\d{3}){0,2}$/.test(text)) return strictInt(text.replace(/[.,]/g, ''));
  return strictInt(text);
}

function normalizeDomain(raw) {
  const text = String(raw || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
  return /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(text) ? text : '';
}

function normalizeBaseUrl(raw, suffixes = []) {
  const text = String(raw || '').trim();
  if (!text) return '';
  try {
    const url = new URL(/^https?:\/\//i.test(text) ? text : `https://${text}`);
    if (!['http:', 'https:'].includes(url.protocol)) return '';
    let pathname = url.pathname.replace(/\/+$/, '');
    const lower = pathname.toLowerCase();
    const suffix = suffixes.find((item) => lower.endsWith(item));
    if (suffix) pathname = pathname.slice(0, -suffix.length).replace(/\/+$/, '');
    return `${url.protocol}//${url.host}${pathname}`;
  } catch (_err) {
    return '';
  }
}

function joinUrl(base, endpoint) {
  return `${String(base).replace(/\/+$/, '')}/${String(endpoint).replace(/^\/+/, '')}`;
}

function parseExpiry(text, fallbackMs) {
  const match = String(text || '').match(/(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}(?::\d{2})?))?/);
  if (!match) return fallbackMs;
  const ms = Date.parse(`${match[1]}T${match[2] ? (match[2].length === 5 ? `${match[2]}:00` : match[2]) : '23:59:59'}+07:00`);
  return Number.isFinite(ms) ? ms : fallbackMs;
}

function createMutex() {
  let tail = Promise.resolve();
  return (fn) => {
    const result = tail.then(fn, fn);
    tail = result.then(() => {}, () => {});
    return result;
  };
}

// Bagian yang bisa diganti test: database, Telegram, dan HTTP keluar.
const deps = {
  openDatabase(file) {
    const sqlite3 = require('sqlite3');
    return new Promise((resolve, reject) => {
      const handle = new sqlite3.Database(file, (err) => (err ? reject(err) : resolve(handle)));
    });
  },
  tgRequest: null,
  httpJson: null,
  downloadTelegramFile: null,
  sendDocument: null
};

// ── Database ────────────────────────────────────────────────────────────────

let db = null;
let restoring = false;

function dbCall(method, sql, params) {
  return new Promise((resolve, reject) => {
    if (!db) return reject(new Error('database belum siap'));
    if (method === 'run') {
      db.run(sql, params, function onRun(err) {
        if (err) reject(err);
        else resolve({ changes: this.changes, lastID: this.lastID });
      });
      return undefined;
    }
    db[method](sql, params, (err, out) => (err ? reject(err) : resolve(out)));
    return undefined;
  });
}

const run = (sql, params = []) => dbCall('run', sql, params);
const get = (sql, params = []) => dbCall('get', sql, params);
const all = (sql, params = []) => dbCall('all', sql, params);
const exec = (sql) => new Promise((resolve, reject) => db.exec(sql, (err) => (err ? reject(err) : resolve())));

// Satu koneksi SQLite: semua penulisan antre di satu kunci. Di dalam tx(),
// pakai run() langsung (bukan write()) dan jangan memanggil jaringan.
const writeLock = createMutex();
const write = (sql, params = []) => writeLock(() => run(sql, params));

function tx(fn) {
  return writeLock(async () => {
    await run('BEGIN IMMEDIATE');
    try {
      const out = await fn();
      await run('COMMIT');
      return out;
    } catch (err) {
      await run('ROLLBACK').catch(() => {});
      throw err;
    }
  });
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT, name TEXT,
  saldo INTEGER NOT NULL DEFAULT 0, banned INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER, last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, domain TEXT NOT NULL UNIQUE,
  token TEXT NOT NULL DEFAULT '', local INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
  price_day INTEGER NOT NULL DEFAULT 0, quota_gb INTEGER NOT NULL DEFAULT 0,
  limit_ip INTEGER NOT NULL DEFAULT 2, max_accounts INTEGER NOT NULL DEFAULT 0, created_at INTEGER
);
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, server_id INTEGER NOT NULL,
  protocol TEXT NOT NULL, username TEXT NOT NULL, expired TEXT, expired_at INTEGER,
  trial INTEGER NOT NULL DEFAULT 0, created_at INTEGER,
  UNIQUE(server_id, protocol, username)
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, server_id INTEGER NOT NULL,
  kind TEXT NOT NULL, protocol TEXT NOT NULL, username TEXT NOT NULL, days INTEGER NOT NULL,
  amount INTEGER NOT NULL, status TEXT NOT NULL, note TEXT, created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS deposits (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT UNIQUE, user_id INTEGER NOT NULL,
  amount INTEGER NOT NULL, gateway TEXT NOT NULL, provider_tx TEXT, chat_id INTEGER,
  message_id INTEGER, status TEXT NOT NULL, created_at INTEGER, expires_at INTEGER, paid_at INTEGER
);
CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, delta INTEGER NOT NULL,
  balance INTEGER NOT NULL, kind TEXT NOT NULL, ref TEXT, note TEXT, created_at INTEGER
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS server_packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, server_id INTEGER NOT NULL, limit_ip INTEGER NOT NULL,
  price_day INTEGER NOT NULL, reseller_price_day INTEGER NOT NULL DEFAULT 0, created_at INTEGER,
  UNIQUE(server_id, limit_ip)
);
CREATE TABLE IF NOT EXISTS server_ip_rules (
  package_id INTEGER NOT NULL, protocol TEXT NOT NULL, limit_ip INTEGER NOT NULL,
  PRIMARY KEY(package_id, protocol)
);
CREATE TABLE IF NOT EXISTS trial_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_panel_trial_user ON trial_requests(user_id, created_at);
CREATE TABLE IF NOT EXISTS account_operations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  kind TEXT NOT NULL, state TEXT NOT NULL, data TEXT NOT NULL, note TEXT, created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_panel_pending_operation
  ON account_operations(account_id) WHERE state IN ('pending', 'review');
CREATE INDEX IF NOT EXISTS idx_accounts_user ON accounts(user_id);
CREATE INDEX IF NOT EXISTS idx_deposits_status ON deposits(status);
CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at);
`;

const SETTING_DEFAULTS = {
  store_name: '',
  info_text: 'Akun SSH, VMess, VLESS, dan Trojan aktif otomatis setelah dibeli.',
  contact: '',
  vpn_enabled: '1',
  trial_enable: '1',
  trial_per_day: '1',
  reseller_trial_per_day: '0',
  reseller_trial_enable: '1',
  trial_quota_gb: '0',
  gopay_enable: '0',
  gopay_key: '',
  gopay_base: DEFAULT_GOPAY_BASE,
  shopee_enable: '0',
  shopee_key: '',
  shopee_base: DEFAULT_SHOPEE_BASE,
  topup_min: '10000',
  topup_max: '1000000',
  qr_minutes: '15',
  backup_daily: '1',
  last_backup_date: '',
  reseller_auto_topup: '30000',
  reseller_min_sales: '3',
  reseller_min_period_topup: '0',
  reseller_warn_days: '7'
};

const settings = new Map();
let botUsername = '';

function setting(key) {
  if (settings.has(key)) return settings.get(key);
  return Object.prototype.hasOwnProperty.call(SETTING_DEFAULTS, key) ? SETTING_DEFAULTS[key] : '';
}

async function setSetting(key, value) {
  await write('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', [key, String(value)]);
  settings.set(key, String(value));
}

async function loadSettings() {
  settings.clear();
  for (const row of await all('SELECT key, value FROM settings')) settings.set(row.key, row.value);
}

// Kolom yang ditambahkan setelah rilis pertama. CREATE TABLE IF NOT EXISTS
// tidak menambah kolom ke tabel lama (database lama dan file restore).
const MIGRATIONS = [
  ['users', 'reseller', 'INTEGER NOT NULL DEFAULT 0'],
  ['servers', 'reseller_price_day', 'INTEGER NOT NULL DEFAULT 0'],
  ['servers', 'audience', "TEXT NOT NULL DEFAULT 'all'"],
  ['servers', 'protocols', "TEXT NOT NULL DEFAULT 'ssh,vmess,vless,trojan'"],
  ['servers', 'trial_enabled', 'INTEGER NOT NULL DEFAULT 1'],
  ['servers', 'sales_paused', 'INTEGER NOT NULL DEFAULT 0'],
  ['servers', 'quota_daily', 'INTEGER NOT NULL DEFAULT 0'],
  ['servers', 'bandwidth_limit_gb', 'INTEGER NOT NULL DEFAULT 0'],
  ['servers', 'price_30', 'INTEGER NOT NULL DEFAULT 0'],
  ['servers', 'reseller_price_30', 'INTEGER NOT NULL DEFAULT 0'],
  ['server_packages', 'price_30', 'INTEGER NOT NULL DEFAULT 0'],
  ['server_packages', 'reseller_price_30', 'INTEGER NOT NULL DEFAULT 0'],
  ['accounts', 'ip_package', 'INTEGER'],
  ['accounts', 'paid_value', 'INTEGER'],
  ['accounts', 'paid_from', 'INTEGER'],
  ['accounts', 'limit_ip', 'INTEGER'],
  ['orders', 'limit_ip', 'INTEGER'],
  ['orders', 'ip_package', 'INTEGER'],
  ['trial_requests', 'server_id', 'INTEGER'],
  ['trial_requests', 'processing', 'INTEGER NOT NULL DEFAULT 0'],
  ['users', 'reseller_since', 'INTEGER'],
  ['users', 'reseller_period_start', 'INTEGER'],
  ['users', 'reseller_warned', 'INTEGER NOT NULL DEFAULT 0']
];

async function migrateSchema() {
  for (const [table, column, type] of MIGRATIONS) {
    const cols = await all(`PRAGMA table_info(${table})`);
    if (!cols.some((c) => c.name === column)) await exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${type};`);
  }
}

async function openStore(file = CONFIG.dbPath) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  db = await deps.openDatabase(file);
  await exec('PRAGMA busy_timeout = 5000;');
  await exec(SCHEMA);
  await migrateSchema();
  await loadSettings();
  await ensureLocalServer();
}

function closeStore() {
  return new Promise((resolve) => {
    if (!db) return resolve();
    const handle = db;
    db = null;
    handle.close(() => resolve());
    return undefined;
  });
}

// Server ini selalu terdaftar. Ia baru tampil ke pembeli setelah admin
// mengisi harga, supaya akun tidak pernah terjual gratis karena lupa diatur.
async function ensureLocalServer() {
  const local = await get('SELECT * FROM servers WHERE local = 1 LIMIT 1');
  const domain = CONFIG.domain || 'server-lokal';
  if (!local) {
    await write(
      'INSERT OR IGNORE INTO servers (name, domain, token, local, enabled, price_day, quota_gb, limit_ip, max_accounts, created_at) VALUES (?, ?, ?, 1, 1, 0, 0, 2, 0, ?)',
      ['Server Utama', domain, '', now()]
    );
  } else if (CONFIG.domain && local.domain !== domain) {
    await write('UPDATE servers SET domain = ? WHERE id = ?', [domain, local.id]);
  }
}

function storeName() {
  const raw = setting('store_name') || botUsername || 'SC_1FORCR';
  return String(raw).replace(/^@+/, '').trim() || 'SC_1FORCR';
}

function isAdmin(userId) {
  return CONFIG.adminIds.includes(String(userId));
}

// Wajib dipanggil di dalam tx(). Saldo tidak pernah boleh minus.
async function applyBalance(userId, delta, kind, ref, note) {
  const user = await get('SELECT saldo FROM users WHERE id = ?', [userId]);
  if (!user) throw new UserError('Pengguna tidak ditemukan.');
  const next = Number(user.saldo) + Number(delta);
  if (next < 0) throw new UserError('Saldo tidak cukup.');
  await run('UPDATE users SET saldo = ? WHERE id = ?', [next, userId]);
  await run(
    'INSERT INTO ledger (user_id, delta, balance, kind, ref, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [userId, Number(delta), next, kind, ref || '', note || '', now()]
  );
  return next;
}

async function touchUser(from) {
  const id = Number(from.id);
  const username = String(from.username || '').slice(0, 64);
  const name = [from.first_name, from.last_name].filter(Boolean).join(' ').slice(0, 64);
  const user = await get('SELECT * FROM users WHERE id = ?', [id]);
  if (!user) {
    await write(
      'INSERT OR IGNORE INTO users (id, username, name, saldo, banned, created_at, last_seen) VALUES (?, ?, ?, 0, 0, ?, ?)',
      [id, username, name, now(), now()]
    );
    return get('SELECT * FROM users WHERE id = ?', [id]);
  }
  if (user.username !== username || user.name !== name || now() - Number(user.last_seen || 0) > 6 * 3600 * 1000) {
    await write('UPDATE users SET username = ?, name = ?, last_seen = ? WHERE id = ?', [username, name, now(), id]);
  }
  return user;
}

// ── Telegram ────────────────────────────────────────────────────────────────

// Node 20+ mencoba alamat IPv4/IPv6 satu per satu dan hanya memberi tiap
// percobaan 250 ms sebelum pindah ke alamat berikutnya. Dari VPS dengan RTT
// tinggi ke Telegram (Indonesia ke DC Telegram sering lebih dari 250 ms) dan
// IPv6 yang tidak tersambung, semua percobaan gagal dan bot tidak pernah bisa
// polling. IPv4 dicoba dulu dengan jendela 2,5 detik per alamat. Node lama
// mengabaikan opsi ini.
if (typeof dns.setDefaultResultOrder === 'function') dns.setDefaultResultOrder('ipv4first');
const NET_OPTS = { autoSelectFamilyAttemptTimeout: 2500 };

// AggregateError dari Node 20+ (semua alamat gagal) tidak punya pesan. Isi
// dengan pesan tiap alamat supaya log dan pesan ke admin bisa dibaca.
function netError(err) {
  if (err && !err.message) {
    const inner = Array.isArray(err.errors) ? err.errors.map((e) => e && (e.message || e.code)).filter(Boolean) : [];
    err.message = inner.length ? inner.join('; ') : String(err.code || err.name || 'koneksi gagal');
  }
  return err;
}

const tgAgent = new https.Agent({ keepAlive: true, maxSockets: 6, ...NET_OPTS });

function readBody(res, limit) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    res.on('data', (chunk) => {
      size += chunk.length;
      if (size <= limit) chunks.push(chunk);
    });
    res.on('end', () => resolve(Buffer.concat(chunks)));
    res.on('error', () => resolve(Buffer.concat(chunks)));
  });
}

function tgError(data, statusCode) {
  const err = new Error((data && data.description) || `HTTP ${statusCode}`);
  err.code = (data && data.error_code) || statusCode;
  err.retryAfter = data && data.parameters && data.parameters.retry_after;
  return err;
}

deps.tgRequest = function tgRequest(method, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    const body = Buffer.from(JSON.stringify(payload || {}));
    const req = https.request({
      hostname: 'api.telegram.org',
      path: `/bot${CONFIG.token}/${method}`,
      method: 'POST',
      agent: tgAgent,
      headers: { 'Content-Type': 'application/json', 'Content-Length': body.length }
    }, async (res) => {
      const raw = await readBody(res, 4 * 1024 * 1024);
      let data = null;
      try { data = JSON.parse(raw.toString('utf8')); } catch (_err) { data = null; }
      if (data && data.ok) resolve(data.result);
      else reject(tgError(data, res.statusCode));
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('timeout')));
    req.on('error', (err) => reject(netError(err)));
    req.end(body);
  });
};

deps.sendDocument = function sendDocument(chatId, filePath, fileName, caption) {
  return new Promise((resolve, reject) => {
    const boundary = `----scbotpanel${crypto.randomBytes(8).toString('hex')}`;
    const field = (name, value) => Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`);
    const body = Buffer.concat([
      field('chat_id', String(chatId)),
      field('caption', caption || ''),
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="document"; filename="${fileName}"\r\nContent-Type: application/octet-stream\r\n\r\n`),
      fs.readFileSync(filePath),
      Buffer.from(`\r\n--${boundary}--\r\n`)
    ]);
    const req = https.request({
      hostname: 'api.telegram.org',
      path: `/bot${CONFIG.token}/sendDocument`,
      method: 'POST',
      agent: tgAgent,
      headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'Content-Length': body.length }
    }, async (res) => {
      const raw = await readBody(res, 1024 * 1024);
      let data = null;
      try { data = JSON.parse(raw.toString('utf8')); } catch (_err) { data = null; }
      if (data && data.ok) resolve(data.result);
      else reject(tgError(data, res.statusCode));
    });
    req.setTimeout(60000, () => req.destroy(new Error('timeout')));
    req.on('error', (err) => reject(netError(err)));
    req.end(body);
  });
};

deps.downloadTelegramFile = function downloadTelegramFile(filePath, target, maxBytes) {
  return new Promise((resolve, reject) => {
    const req = https.get({
      hostname: 'api.telegram.org',
      path: `/file/bot${CONFIG.token}/${filePath}`,
      agent: tgAgent
    }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`unduh file gagal (HTTP ${res.statusCode})`));
        return;
      }
      let size = 0;
      const out = fs.createWriteStream(target, { mode: 0o600 });
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size > maxBytes) req.destroy(new Error('file terlalu besar'));
      });
      res.pipe(out);
      out.on('finish', () => resolve(size));
      out.on('error', reject);
    });
    req.setTimeout(60000, () => req.destroy(new Error('timeout')));
    req.on('error', (err) => reject(netError(err)));
  });
};

async function tg(method, payload, { timeoutMs = 25000, retries = 1 } = {}) {
  try {
    return await deps.tgRequest(method, payload, timeoutMs);
  } catch (err) {
    if (err.code === 429 && retries > 0) {
      await sleep(Math.min(30, Number(err.retryAfter) || 3) * 1000);
      return tg(method, payload, { timeoutMs, retries: retries - 1 });
    }
    throw err;
  }
}

// Skema warna tombol sama dengan bot lisensi: tanpa warna untuk navigasi,
// merah untuk menghapus/mematikan, hijau untuk konfirmasi dan pembayaran,
// biru untuk sisanya. Menu utama memberi warna per baris.
function inferStyle(text) {
  const t = String(text || '').trim().toLowerCase();
  if (/^(kembali|batal|menu utama|sebelumnya|berikutnya)$/.test(t)) return '';
  if (/^(hapus|nonaktifkan|blokir$|kurangi|refund|batalkan|ya, hapus)/.test(t)) return 'danger';
  if (/^(ya, |bayar|cek status)/.test(t)) return 'success';
  return 'primary';
}

function btn(text, data, style) {
  const button = { text, callback_data: data };
  const resolved = style === undefined ? inferStyle(text) : style;
  if (['primary', 'success', 'danger'].includes(resolved)) button.style = resolved;
  return button;
}

function kb(rows) {
  return { inline_keyboard: rows.filter((row) => Array.isArray(row) && row.length) };
}

function pairs(buttons) {
  const rows = [];
  for (let i = 0; i < buttons.length; i += 2) rows.push(buttons.slice(i, i + 2));
  return rows;
}

const backRow = (data = 'h', text = 'Kembali') => [btn(text, data, '')];

function makeCtx(update) {
  const cb = update.callback_query || null;
  const msg = update.message || (cb && cb.message) || null;
  return {
    update,
    cb,
    msg: update.message || null,
    from: (update.message && update.message.from) || (cb && cb.from) || null,
    chatId: msg && msg.chat ? msg.chat.id : null,
    chatType: msg && msg.chat ? msg.chat.type : '',
    messageId: cb && cb.message ? cb.message.message_id : null,
    cbIsMedia: Boolean(cb && cb.message && !cb.message.text),
    answered: false,
    user: null,
    admin: false
  };
}

async function answer(ctx, text = '', alert = false) {
  if (!ctx.cb || ctx.answered) return;
  ctx.answered = true;
  await tg('answerCallbackQuery', { callback_query_id: ctx.cb.id, text: text || undefined, show_alert: alert || undefined }).catch(() => {});
}

function splitText(text, limit = 3800) {
  const parts = [];
  let current = '';
  for (const line of String(text).split('\n')) {
    if (current && current.length + line.length + 1 > limit) {
      parts.push(current);
      current = '';
    }
    current = current ? `${current}\n${line}` : line;
  }
  if (current) parts.push(current);
  return parts.length ? parts : [''];
}

function sendHtml(chatId, text, markup) {
  return tg('sendMessage', {
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
    ...(markup ? { reply_markup: markup } : {})
  });
}

const reply = (ctx, text, markup) => sendHtml(ctx.chatId, text, markup);

async function show(ctx, text, markup) {
  if (ctx.cb && ctx.messageId && !ctx.cbIsMedia) {
    try {
      return await tg('editMessageText', {
        chat_id: ctx.chatId,
        message_id: ctx.messageId,
        text,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
        reply_markup: markup || kb([])
      });
    } catch (err) {
      if (/not modified/i.test(err.message)) return null;
    }
  }
  return reply(ctx, text, markup);
}

// Pesan akun dikirim sebagai HTML bergaya notifikasi SC, sama dengan BotVPN
// (renderAccountMessageHtml). Kalau HTML ditolak, sisa pesan dikirim sebagai
// teks polos tanpa dobel. Teks yang tidak dikenali memakai Markdown lama.
async function sendAccountMessage(chatId, text, markup) {
  const html = renderAccountMessageHtml(text);
  if (html) {
    for (let i = 0; i < html.length; i += 1) {
      const last = i === html.length - 1;
      const payload = { chat_id: chatId, text: html[i], disable_web_page_preview: true, ...(last && markup ? { reply_markup: markup } : {}) };
      try {
        await tg('sendMessage', { ...payload, parse_mode: 'HTML' });
      } catch (err) {
        if (err.code !== 400) throw err;
        log('pesan akun HTML ditolak, kirim teks polos:', err.message);
        for (let j = i; j < html.length; j += 1) {
          const end = j === html.length - 1;
          await tg('sendMessage', { chat_id: chatId, text: accountHtmlPlain(html[j]), disable_web_page_preview: true, ...(end && markup ? { reply_markup: markup } : {}) });
        }
        return;
      }
    }
    return;
  }
  const parts = splitText(text);
  for (let i = 0; i < parts.length; i += 1) {
    const last = i === parts.length - 1;
    const payload = { chat_id: chatId, text: parts[i], disable_web_page_preview: true, ...(last && markup ? { reply_markup: markup } : {}) };
    try {
      await tg('sendMessage', { ...payload, parse_mode: 'Markdown' });
    } catch (err) {
      if (err.code !== 400) throw err;
      await tg('sendMessage', { ...payload, text: parts[i].replace(/[*`]/g, '') });
    }
  }
}

// Kabar toko dikirim bot jualan ke chat pribadi tiap admin, bukan ke chat
// bot notifikasi.
async function notifyAdmins(text) {
  for (const target of CONFIG.adminIds) {
    await sendHtml(target, text).catch((err) => log('notif admin gagal:', err.message));
  }
}

// ── Format detail akun (sama dengan menu CLI dan BotVPN) ───────────────────
// Setelah tanda * dan ` dibuang dan baris footer toko dihapus, isi pesan
// harus sama dengan print_created_account di menu. Fixture bersama:
// scripts/fixtures/account-message-parity.json (dicek test-bot-panel.js).

const SSH_PAYLOAD_WS = 'GET wss://[host_port]/ HTTP/1.1[crlf]Host: [host_port][crlf]Upgrade: Websocket[crlf]Connection: Keep-Alive[crlf][crlf]';
const SSH_PAYLOAD_SPLIT = 'PATCH /ssh-ws HTTP/1.1[crlf]Host: [host][crlf]Host: www.google.com[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf][crlf][split]HTTP/1.1 200 OK[crlf][crlf]';
const THANKS = '*Terima kasih telah menggunakan layanan kami.*';

function pick(...values) {
  for (const value of values) {
    if (value === undefined || value === null || value === false) continue;
    const text = String(value).trim();
    if (text) return text;
  }
  return '';
}

function row(label, value) {
  return `*${label}*${' '.repeat(Math.max(0, 12 - label.length))}: \`${value}\``;
}

function quotaText(value) {
  const text = pick(value) || '0';
  if (!/^\d+(\.\d+)?$/.test(text)) return text;
  return /^0+(\.0+)?$/.test(text) ? 'Unlimited' : `${text} GB`;
}

function limitText(value, suffix = '') {
  const text = pick(value) || '0';
  return /^0+$/.test(text) ? 'Unlimited' : `${text}${suffix}`;
}

function expiryTime(expired, fallback) {
  const match = String(expired || '').match(/(\d{2}:\d{2}:\d{2})/);
  return match ? match[1] : (pick(fallback) || '-');
}

function expiredText(expired, time) {
  const exp = pick(expired) || '-';
  const clock = pick(time);
  if (/\d{2}:\d{2}:\d{2}/.test(exp) || exp.includes(' - ') || !clock) return exp;
  return `${exp} - ${clock}`;
}

function locationOf(s) {
  const location = s && s.location;
  return {
    city: pick(s && s.city, location && location.city, s && s.CITY, s && s.kota, typeof location === 'string' ? location : '') || '-',
    isp: pick(s && s.isp, location && location.isp, s && s.ISP, s && s.org, s && s.organization) || '-'
  };
}

function isSc1forcrPayload(payload) {
  if (!payload || typeof payload !== 'object') return false;
  if (payload.udpgw && typeof payload.udpgw === 'object' && payload.udpgw.mode === 'badvpn') return true;
  if (payload.ws_path === '/ssh-ws' && payload.ws_alt_path === '/ws') return true;
  return Array.isArray(payload.wildcard_hosts) && Array.isArray(payload.front_hosts);
}

function sshDnsSelowLines(payload) {
  if (isSc1forcrPayload(payload)) return [];
  return [`*DNS SELOW*    : \`${payload && payload.hostname}:5300@${payload && payload.username}:${payload && payload.password}\``];
}

// SlowDNS (dnstt): API SC hanya mengirim data.slowdns saat SlowDNS aktif di
// VPS, jadi server tanpa SlowDNS tidak mendapat baris tambahan.
function slowdnsLines(payload, { sshImport = false } = {}) {
  const info = payload && payload.slowdns && typeof payload.slowdns === 'object' ? payload.slowdns : {};
  const ns = pick(info.ns);
  const pubkey = pick(info.pubkey);
  if (!ns || !pubkey) return [];
  // Resolver tidak ditampilkan: 1FTunnel memakai DNS perangkat otomatis (resolver `auto`),
  // jadi pembeli cukup mengisi NS dan Pubkey. Lihat SLOWDNS_PUBLIC_DNS.
  const lines = ['', '*[ SLOWDNS ]*', '------------------------------', row('NS', ns), row('Pubkey', pubkey)];
  if (!sshImport) return lines;
  // One-line SSH-over-SlowDNS import link for 1FTunnel: paste into Import Link, langsung konek
  // (resolver auto, port identitas saja). Nilai user/pass di-percent-encode.
  const host = pick(payload && payload.hostname);
  const user = encodeURIComponent(pick(payload && payload.username));
  const pass = encodeURIComponent(pick(payload && payload.password));
  if (host && user && pass) {
    const name = encodeURIComponent(pick(payload && payload.username) || 'slowdns');
    lines.push(row('SSH 1FTunnel', `ssh://${user}:${pass}@${host}:22?slowdns=${ns}&slowdnskey=${pubkey}#${name}`));
  }
  return lines;
}

function sshLegacyPortLines(payload) {
  if (isSc1forcrPayload(payload)) return [];
  const port = (payload && payload.port) || {};
  return [
    `*OVPN TCP*     : \`${port.ovpntcp}\``,
    `*OVPN UDP*     : \`${port.ovpnudp}\``,
    `*SSH OHP*      : \`${port.sshohp}\``
  ];
}

function downloadConfigLines(payload, fileName) {
  if (isSc1forcrPayload(payload)) return [];
  return ['', '*[ DOWNLOAD CONFIG ]*', '-----------------------------', `http://${payload && payload.hostname}:81/${fileName}`, ''];
}

function storeFooter(year = new Date().getFullYear(), copyright = false) {
  // Tanda hak cipta ditulis lewat kode karakter supaya source tetap ASCII.
  return `${copyright ? `${String.fromCharCode(0xa9)} ` : ''}Telegram Bots ${storeName()} - ${year}`;
}

function closing(trial) {
  return [`*${storeFooter(undefined, trial)}*`, THANKS];
}

const XRAY_LINK_FIELDS = [
  { label: 'TLS', keys: ['tls'] },
  { label: 'Non-TLS', keys: ['none'] },
  { label: 'gRPC', keys: ['grpc'] },
  { label: 'Up TLS', keys: ['uptls', 'upgrade_tls', 'upgrade'] },
  { label: 'Up Non-TLS', keys: ['upntls', 'upgrade_none', 'upgrade_ntls'] },
  { label: 'XHTTP TLS', keys: ['xhttptls'], optional: true },
  { label: 'XHTTP Non-TLS', keys: ['xhttpntls'], optional: true },
  { label: 'OneRing (1FTunnel)', keys: ['onering'], optional: true },
  { label: 'SlowDNS (1FTunnel)', keys: ['slowdns'], optional: true }
];

function pickXrayLink(links, keys) {
  for (const key of keys) {
    const value = String((links && links[key]) === undefined || (links && links[key]) === null ? '' : links[key]).trim();
    if (value) return value;
  }
  return '';
}

function buildXrayLinkLines(links) {
  return XRAY_LINK_FIELDS
    .map(({ label, keys, optional }) => {
      const value = pickXrayLink(links, keys);
      if (!value && optional) return null;
      return `${label}:\n\`${value || '-'}\``;
    })
    .filter(Boolean)
    .join('\n\n');
}

function xrayNetworkText(links) {
  return pickXrayLink(links, ['xhttptls', 'xhttpntls']) ? 'ws, grpc, upgrade, xhttp' : 'ws, grpc, upgrade';
}

function formatSshAccountMessage(s, { trial = false, quota, limitip } = {}) {
  const port = (s && s.port) || {};
  const host = pick(s && s.hostname, s && s.host) || '-';
  const user = pick(s && s.username) || '-';
  const pass = pick(s && s.password, s && s.secret) || '-';
  const exp = pick(s && s.exp, s && s.expired, s && s.date_exp) || '-';
  const tls = pick(port.tls, port.ssl, port.any) || '443';
  const ntls = pick(port.none, port.ntls, port.ws) || '80';
  const udpgw = pick(port.udpgw);
  const udpCustom = pick(port.udpcustom, port.udpCustom, port.udp_custom, port.udphc);
  const hcNs = pick(s?.slowdns_hc?.ns);
  const hcPubkey = pick(s?.slowdns_hc?.pubkey);
  const { city, isp } = locationOf(s);

  const lines = [
    '=============================',
    ` *${trial ? 'TRIAL SSH ACCOUNT' : 'SSH ACCOUNT CREATED'}*`,
    '=============================',
    '',
    '*[ SSH PREMIUM DETAILS ]*',
    '-----------------------------',
    row('SSH WS', `${host}:${ntls}@${user}:${pass}`),
    row('SSH SSL', `${host}:${tls}@${user}:${pass}`),
    ...sshDnsSelowLines(s),
    '',
    '*[ HOST INFORMATION ]*',
    '-----------------------------',
    row('Hostname', host),
    row('City', city),
    row('ISP', isp),
    row('Username', user),
    row('Password', pass),
    row('Expiry Date', exp),
    row('Expiry Time', expiryTime(exp, s && s.time)),
    row('Quota', quotaText(pick(s && s.quota, s && s.kuota, s && s.quota_gb, quota))),
    row('IP Limit', limitText(pick(s && s.limitip, s && s.iplimit, limitip))),
    '',
    '*[ PORTS ]*',
    '------------------------------',
    row('TLS', pick(port.tls_all) || tls),
    row('Non-TLS', pick(port.none_all) || ntls),
    ...sshLegacyPortLines(s),
    udpgw ? row('UDPGW', udpgw) : null,
    udpCustom ? row('UDP Custom', udpCustom) : null,
    ...slowdnsLines(s, { sshImport: true }),
    ...(hcNs && hcPubkey
      ? ['', '*[ SLOWDNS HTTP CUSTOM ]*', '------------------------------', row('NS HC', hcNs), row('Pubkey HC', hcPubkey)]
      : []),
    '',
    '*[ PAYLOAD WS ]*',
    '------------------------------',
    `\`${SSH_PAYLOAD_WS}\``,
    '',
    '*[ PAYLOAD ENHANCED + SPLIT ]*',
    '------------------------------',
    `\`${SSH_PAYLOAD_SPLIT}\``,
    ...(trial ? downloadConfigLines(s, 'myvpn-config.zip') : []),
    '------------------------------',
    ...closing(trial)
  ];
  return `\n${lines.filter((line) => line !== null).join('\n')}\n`;
}

const XRAY_CREDENTIAL_ROWS = {
  vmess: (secret) => [row('UUID', secret), row('ALTER ID', '0'), row('SECURITY', 'auto')],
  vless: (secret) => [row('UUID', secret), row('ENCRYPTION', 'none'), row('SECURITY', 'tls / none')],
  trojan: (secret) => [row('PASSWORD', secret), row('SECURITY', 'tls / none')]
};

function formatXrayAccountMessage(protocol, s, { trial = false, username, quota, limitip } = {}) {
  const type = String(protocol || '').toLowerCase();
  const title = type.toUpperCase();
  const port = (s && s.port) || {};
  const pathInfo = s && s.path && typeof s.path === 'object' ? s.path : {};
  const links = s && s.link && typeof s.link === 'object' ? s.link : {};
  const host = pick(s && s.hostname, s && s.host) || '-';
  const secret = pick(s && s.uuid, s && s.password, s && s.secret, s && s.id) || '-';
  const tls = pick(port.tls_all, port.tls, port.any) || '443';
  const none = pick(port.none_all, port.none, port.ntls) || '80';
  const grpc = pick(port.grpc) || '443';
  const anyPort = pick(port.any, port.tls) || '443';
  const pathWsBase = pick(pathInfo.ws, pathInfo.stn, s && s.ws_path, typeof (s && s.path) === 'string' ? s.path : '') || `/${type}`;
  const pathWs = pathInfo.any === true || pathInfo.any === 'true' ? `${pathWsBase} atau path bebas` : pathWsBase;
  const pathXhttp = pick(pathInfo.xhttp);
  const { city, isp } = locationOf(s);

  const lines = [
    '=============================',
    trial ? `    *TRIAL ${title} ACCOUNT*` : `        *${title} ACCOUNT*`,
    '=============================',
    '',
    `*[ ${title} DETAILS ]*`,
    '-----------------------------',
    row('REMARKS', pick(s && s.username, s && s.remark, s && s.remarks, username) || '-'),
    row('HOST', host),
    row('PORT TLS', tls),
    row('PORT NTLS', none),
    row('PORT GRPC', grpc),
    row('PORT ANY', anyPort),
    ...(XRAY_CREDENTIAL_ROWS[type] || XRAY_CREDENTIAL_ROWS.vmess)(secret),
    row('NETWORK', xrayNetworkText(links)),
    row('PATH WS', pathWs),
    row('SERVICE', pick(s && s.serviceName, s && s.service_name) || `${type}-grpc`),
    row('PATH UPGRADE', pick(pathInfo.upgrade, pathInfo.up, pathInfo.upws, s && s.upgrade_path) || `/up${type}`),
    pathXhttp ? row('PATH XHTTP', pathXhttp) : null,
    row('EXPIRED', expiredText(pick(s && s.exp, s && s.expired, s && s.date_exp), s && s.time)),
    row('QUOTA', quotaText(pick(s && s.quota, s && s.kuota, s && s.quota_gb, quota))),
    row('IP LIMIT', limitText(pick(s && s.limitip, s && s.iplimit, limitip), ' pengguna')),
    '',
    `*[ ${title} URL ]*`,
    '-----------------------------',
    buildXrayLinkLines(links),
    // SlowDNS Xray (V.1FSC.135): blok sama dengan SSH, hanya kalau API mengirimnya.
    ...slowdnsLines(s),
    '',
    '*[ HOST INFORMATION ]*',
    '-----------------------------',
    row('Domain', pick(s && s.domain, s && s.hostname, s && s.host) || '-'),
    row('SNI', pick(s && s.sni, s && s.server_name, s && s.hostname, s && s.host) || '-'),
    row('City', city),
    row('ISP', isp),
    '',
    '*[ PORTS ]*',
    '-----------------------------',
    row('WS TLS', tls),
    row('WS NTLS', none),
    row('GRPC TLS', grpc),
    row('ANY PORT', anyPort),
    ...(trial ? downloadConfigLines(s, `${type}-config.zip`) : []),
    '-----------------------------',
    ...closing(trial)
  ];
  return `\n${lines.filter((line) => line !== null).join('\n')}\n`;
}

function formatAccountMessage(protocol, data, options) {
  return protocol === 'ssh' ? formatSshAccountMessage(data, options) : formatXrayAccountMessage(protocol, data, options);
}

// Tampilan pesan akun SSH/Xray bergaya notifikasi SC 1FORCR:
//   ╭━━〔 JUDUL 〕
//   ┣━━〔 MASA AKTIF 〕   Dibuat / Berakhir / Sisa, mudah dibaca orang awam
//   ┣━━〔 BAGIAN 〕       baris "Label : nilai" di dalam kutipan Telegram
//   link, payload, dan format host:port@user:pass di kotak salin
//   ╰━━━━━━━━━━━━━━━━━━━━━━
// Masukannya teks Markdown dari formatter di atas (susunannya sama dengan menu
// SC dan BotVPN); fungsi ini hanya mengubah tampilan saat kirim. Salinan
// identik ada di BotVPN (modules/accountMessageHtml.js). Hasil untuk fixture
// paritas dikunci di kolom "html" fixture bersama, jadi keduanya harus sama.

const ACCOUNT_HTML_LIMIT = 3900;
const ACCOUNT_HTML_TOP = '╭━━';
const ACCOUNT_HTML_JOIN = '┣━━';
const ACCOUNT_HTML_BOTTOM = '╰━━━━━━━━━━━━━━━━━━━━━━';
const ACCOUNT_HTML_DAYS = ['Minggu', 'Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu'];
const ACCOUNT_HTML_MONTHS = ['Januari', 'Februari', 'Maret', 'April', 'Mei', 'Juni', 'Juli', 'Agustus', 'September', 'Oktober', 'November', 'Desember'];
const ACCOUNT_HTML_WIB = 7 * 3600 * 1000;

function accountHtmlEscape(value) {
  return String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Teks yang dilihat pembeli (tanpa tag), untuk batas panjang dan kirim ulang polos.
function accountHtmlPlain(html) {
  return String(html)
    .replace(/<[^>]*>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function accountHtmlKey(label) {
  return String(label).toLowerCase().replace(/[^a-z0-9]+/g, '');
}

// Tanggal akun dari API adalah jam lokal VPS (bawaan SC: WIB). Komponennya
// disimpan apa adanya di "local" (dibaca dengan getUTC*), dan "ms" adalah
// waktu sebenarnya dengan anggapan WIB, untuk menghitung sisa waktu.
function accountHtmlParseDate(value, clock) {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:(?:[ T]|\s+-\s+)(\d{2}):(\d{2})(?::(\d{2}))?)?(?!\d)/.exec(String(value || '').trim());
  if (!m) return null;
  let hasTime = m[4] !== undefined;
  let hh = Number(m[4]);
  let mm = Number(m[5]);
  let ss = Number(m[6] || 0);
  const c = hasTime ? null : /^(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(String(clock || '').trim());
  if (c) {
    hasTime = true;
    hh = Number(c[1]);
    mm = Number(c[2]);
    ss = Number(c[3] || 0);
  }
  if (!hasTime) {
    hh = 23;
    mm = 59;
    ss = 59;
  }
  const y = Number(m[1]);
  const mo = Number(m[2]) - 1;
  const d = Number(m[3]);
  if (hh > 23 || mm > 59 || ss > 59) return null;
  const local = new Date(Date.UTC(y, mo, d, hh, mm, ss));
  if (local.getUTCFullYear() !== y || local.getUTCMonth() !== mo || local.getUTCDate() !== d) return null;
  return { local, hasTime, ms: local.getTime() - ACCOUNT_HTML_WIB };
}

// "Selasa, 15 Desember 2026 • 18:09"
function accountHtmlHumanDate(local, withTime) {
  const day = `${ACCOUNT_HTML_DAYS[local.getUTCDay()]}, ${local.getUTCDate()} ${ACCOUNT_HTML_MONTHS[local.getUTCMonth()]} ${local.getUTCFullYear()}`;
  if (!withTime) return day;
  return `${day} • ${String(local.getUTCHours()).padStart(2, '0')}:${String(local.getUTCMinutes()).padStart(2, '0')}`;
}

function accountHtmlRemaining(ms, nowMs) {
  const minutes = Math.round((ms - nowMs) / 60000);
  if (minutes <= 0) return 'sudah berakhir';
  if (minutes < 60) return `${minutes} menit lagi`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} jam lagi`;
  return `${Math.floor(hours / 24)} hari lagi`;
}

const ACCOUNT_HTML_EXPIRY_KEYS = ['expirydate', 'expired', 'expiry', 'expiredate'];
const ACCOUNT_HTML_ROW_RE = /^([A-Za-z][A-Za-z0-9 ()./+_-]{0,23}?)\s*:\s+(\S.*)$/;
const ACCOUNT_HTML_LABEL_RE = /^([^:]{1,40}):$/;
const ACCOUNT_HTML_ACCOUNT_RE = /^[^\s:@]+:[\d,-]+@[^\s:@]+:\S+$/;

// Nilai di <code> bisa disalin sekali sentuh; tanggal dan sisa waktu teks biasa.
function accountHtmlRow(label, value, plain = false) {
  const name = String(label);
  const text = String(value).trim();
  const shown = !text || text === '-' || plain ? accountHtmlEscape(text || '-') : `<code>${accountHtmlEscape(text)}</code>`;
  return `${accountHtmlEscape(name.length >= 9 ? `${name} ` : name.padEnd(9, ' '))}: ${shown}`;
}

function accountHtmlCopy(value) {
  return `<pre><code class="language-copy">${accountHtmlEscape(value)}</code></pre>`;
}

// Mengembalikan daftar potongan HTML (tiap potongan satu pesan Telegram), atau
// null kalau teks bukan pesan akun yang dikenal (kirim seperti biasa saja).
function renderAccountMessageHtml(text, options = {}) {
  const nowMs = options.now === undefined ? Date.now() : Number(options.now instanceof Date ? options.now.getTime() : options.now);
  const all = String(text || '').replace(/\r\n/g, '\n').split('\n').map((line) => line.replace(/[*`]/g, '').replace(/\s+$/, ''));
  let a = 0;
  let b = all.length;
  while (a < b && !all[a].trim()) a += 1;
  while (b > a && !all[b - 1].trim()) b -= 1;
  const lines = all.slice(a, b);
  if (lines.length < 5 || !/^=+$/.test(lines[0].trim()) || !/^=+$/.test(lines[2].trim())) return null;
  const title = lines[1].trim();
  if (!title) return null;

  const sections = [];
  const footer = [];
  let current = null;
  let inFooter = false;
  for (let i = 3; i < lines.length; i += 1) {
    const t = lines[i].trim();
    if (inFooter) {
      if (t) footer.push(t);
      continue;
    }
    const head = /^\[\s*(.+?)\s*\]$/.exec(t);
    if (head && i + 1 < lines.length && /^-+$/.test(lines[i + 1].trim())) {
      current = { title: head[1], items: [] };
      sections.push(current);
      i += 1;
      continue;
    }
    if (/^-+$/.test(t)) {
      inFooter = true;
      continue;
    }
    if (!t) continue;
    if (!current) {
      current = { title: '', items: [] };
      sections.push(current);
    }
    current.items.push(t);
  }
  if (!sections.length) return null;

  // Ubah baris mentah jadi item: row (kutipan), copy (kotak salin berlabel), text.
  let expiry = null;
  let clockItem = null;
  for (const section of sections) {
    const payload = /^PAYLOAD\b/i.test(section.title);
    const items = [];
    for (let i = 0; i < section.items.length; i += 1) {
      const t = section.items[i];
      const label = ACCOUNT_HTML_LABEL_RE.exec(t);
      if (!payload && label && i + 1 < section.items.length) {
        items.push({ kind: 'copy', label: label[1].trim(), value: section.items[i + 1] });
        i += 1;
        continue;
      }
      const row = payload ? null : ACCOUNT_HTML_ROW_RE.exec(t);
      if (row) {
        const rowLabel = row[1].trim();
        const value = row[2].trim();
        const key = accountHtmlKey(rowLabel);
        if (ACCOUNT_HTML_ACCOUNT_RE.test(value) || /:\/\//.test(value)) {
          items.push({ kind: 'copy', label: rowLabel, value });
          continue;
        }
        const item = { kind: 'row', label: rowLabel, value };
        if (!expiry && ACCOUNT_HTML_EXPIRY_KEYS.includes(key)) expiry = item;
        if (!clockItem && key === 'expirytime') clockItem = item;
        items.push(item);
        continue;
      }
      if (payload || /:\/\//.test(t) || t.length > 60) items.push({ kind: 'copy', label: '', value: t });
      else items.push({ kind: 'text', value: t });
    }
    section.items = items;
  }

  const parsed = expiry ? accountHtmlParseDate(expiry.value, clockItem && clockItem.value) : null;
  if (parsed) {
    expiry.hidden = true;
    if (clockItem) clockItem.hidden = true;
  }

  // Unit = potongan yang tidak boleh terbelah di antara dua pesan.
  const units = [];
  let glue = false;
  const push = (html) => {
    if (glue && units.length) units[units.length - 1] += `\n${html}`;
    else units.push(html);
    glue = false;
  };
  const sectionTitle = (name) => {
    push(`${ACCOUNT_HTML_JOIN}〔 <b>${accountHtmlEscape(name)}</b> 〕`);
    glue = true;
  };
  const quote = (rows) => push(`<blockquote>${rows.join('\n')}</blockquote>`);

  push(`${ACCOUNT_HTML_TOP}〔 <b>${accountHtmlEscape(title)}</b> 〕`);
  if (parsed) {
    const rows = [];
    if (!/\bCONFIG\b/i.test(title)) rows.push(accountHtmlRow('Dibuat', accountHtmlHumanDate(new Date(nowMs + ACCOUNT_HTML_WIB), true), true));
    rows.push(accountHtmlRow('Berakhir', accountHtmlHumanDate(parsed.local, parsed.hasTime), true));
    rows.push(accountHtmlRow('Sisa', accountHtmlRemaining(parsed.ms, nowMs), true));
    sectionTitle('MASA AKTIF');
    quote(rows);
  }
  for (const section of sections) {
    const items = section.items.filter((item) => !item.hidden);
    if (!items.length) continue;
    if (section.title) sectionTitle(section.title);
    let run = [];
    const flush = () => {
      if (run.length) quote(run);
      run = [];
    };
    for (const item of items) {
      if (item.kind === 'row') {
        run.push(accountHtmlRow(item.label, item.value));
      } else if (item.kind === 'text') {
        run.push(accountHtmlEscape(item.value));
      } else {
        flush();
        push(`${item.label ? `<b>${accountHtmlEscape(item.label)}</b>\n` : ''}${accountHtmlCopy(item.value)}`);
      }
    }
    flush();
  }
  push([ACCOUNT_HTML_BOTTOM, ...footer.map(accountHtmlEscape)].join('\n'));

  const chunks = [];
  let chunk = '';
  for (const unit of units) {
    if (accountHtmlPlain(unit).length > ACCOUNT_HTML_LIMIT) return null;
    const next = chunk ? `${chunk}\n${unit}` : unit;
    if (chunk && accountHtmlPlain(next).length > ACCOUNT_HTML_LIMIT) {
      chunks.push(chunk);
      chunk = unit;
    } else {
      chunk = next;
    }
  }
  if (chunk) chunks.push(chunk);
  return chunks;
}

// ── HTTP keluar: API server SC dan payment gateway ──────────────────────────

const httpsAgent = new https.Agent({ keepAlive: true, maxSockets: 4, ...NET_OPTS });

deps.httpJson = function httpJson({ url, method = 'GET', headers = {}, body, timeoutMs = 30000 }) {
  return new Promise((resolve, reject) => {
    let target;
    try { target = new URL(url); } catch (err) { reject(err); return; }
    const isHttps = target.protocol === 'https:';
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const req = (isHttps ? https : http).request({
      hostname: target.hostname,
      port: target.port || (isHttps ? 443 : 80),
      path: `${target.pathname}${target.search}`,
      method,
      agent: isHttps ? httpsAgent : undefined,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'sc-1forcr-botpanel',
        ...headers,
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {})
      }
    }, async (res) => {
      const raw = await readBody(res, 2 * 1024 * 1024);
      let json = null;
      try { json = JSON.parse(raw.toString('utf8')); } catch (_err) { json = null; }
      resolve({ status: res.statusCode, json });
    });
    req.setTimeout(timeoutMs, () => {
      const err = new Error('timeout');
      err.timeout = true;
      req.destroy(err);
    });
    req.on('error', (err) => {
      netError(err);
      // Timeout atau koneksi putus setelah request terkirim berarti hasilnya
      // tidak pasti. Gagal sambung (ECONNREFUSED, DNS, sertifikat) pasti gagal.
      if (err.timeout || ['ECONNRESET', 'EPIPE'].includes(err.code) || /socket hang up/i.test(err.message)) err.uncertain = true;
      reject(err);
    });
    if (payload) req.write(payload);
    req.end();
  });
};

function serverBase(server) {
  return Number(server.local) === 1 ? `http://127.0.0.1:${CONFIG.localPort}` : `https://${server.domain}`;
}

function serverToken(server) {
  return Number(server.local) === 1 ? CONFIG.localToken : server.token;
}

async function scApi(server, method, apiPath, body, timeoutMs = 60000, ownerId) {
  const { status, json } = await deps.httpJson({
    url: `${serverBase(server)}${apiPath}`,
    method,
    headers: { Authorization: serverToken(server), ...(ownerId ? { 'X-SC-Account-Owner': String(ownerId) } : {}) },
    body,
    timeoutMs
  });
  const meta = (json && json.meta) || {};
  if (status >= 200 && status < 300 && Number(meta.code || 200) === 200 && json && json.data !== undefined) return json.data;
  const err = new Error(String(meta.message || (json && json.message) || `HTTP ${status}`).slice(0, 300));
  err.status = status;
  // 502/504 dari nginx atau 5xx tanpa jawaban JSON API: api.js mungkin sudah
  // memproses request sebelum putus, jadi hasilnya tidak pasti.
  if ((status >= 200 && status < 300 && Number(meta.code || 200) === 200) ||
      status === 502 || status === 504 || (status >= 500 && !(json && json.meta))) err.uncertain = true;
  throw err;
}

async function probeServer(domain, token) {
  let health;
  try {
    health = await deps.httpJson({ url: `https://${domain}/vps/health`, timeoutMs: 15000 });
  } catch (err) {
    throw new UserError(`Domain tidak bisa dihubungi lewat HTTPS (${err.message}).`);
  }
  if (health.status !== 200 || !(health.json && health.json.data && health.json.data.ok)) {
    throw new UserError(`Domain menjawab HTTP ${health.status}, bukan API SC 1FORCR.`);
  }
  const cap = await deps.httpJson({ url: `https://${domain}/vps/capacity`, headers: { Authorization: token }, timeoutMs: 15000 })
    .catch((err) => { throw new UserError(`Cek token gagal (${err.message}).`); });
  if (cap.status === 401) throw new UserError('Token ditolak server (401). Pastikan token = Auth Token di menu Informasi Key Script server itu.');
  if (cap.status === 403 || cap.status === 423) {
    throw new UserError(`Server menolak: ${String((cap.json && (cap.json.message || (cap.json.meta && cap.json.meta.message))) || `HTTP ${cap.status}`).slice(0, 200)}`);
  }
  const data = cap.json?.data;
  if (cap.status !== 200 || Number(cap.json?.meta?.code ?? 200) !== 200 || !data || typeof data !== 'object' || Array.isArray(data)) {
    throw new UserError(`API kapasitas VPS gagal (HTTP ${cap.status}). Periksa API server sebelum menyimpan.`);
  }
  return { capacity: data.capacity_status || '-', canAdd: data.can_add_users };
}

// ── Payment gateway AutoGoPay (GoPay & ShopeePay) ──────────────────────────

const GATEWAYS = {
  gopay: {
    label: 'GoPay',
    base: () => normalizeBaseUrl(setting('gopay_base'), ['/qris/generate', '/qris/status', '/transactions']) || DEFAULT_GOPAY_BASE,
    key: () => setting('gopay_key')
  },
  shopee: {
    label: 'ShopeePay',
    base: () => normalizeBaseUrl(setting('shopee_base'), ['/shopeepay/qris/create', '/shopeepay/qris/status', '/shopeepay/transactions', '/shopeepay/status']) || DEFAULT_SHOPEE_BASE,
    key: () => setting('shopee_key') || setting('gopay_key')
  }
};

function enabledGateways() {
  return Object.keys(GATEWAYS).filter((gw) => setting(`${gw}_enable`) === '1' && GATEWAYS[gw].key());
}

function extractQrisString(body) {
  const candidates = [body && body.data && body.data.qr_string, body && body.data && body.data.qris_string, body && body.data && body.data.qris, body && body.qr_string];
  for (const value of candidates) {
    if (typeof value === 'string' && value.trim().startsWith('000201')) return value.trim();
  }
  return '';
}

async function createQris(gateway, amount) {
  const gw = GATEWAYS[gateway];
  if (!gw || !gw.key()) throw new UserError('Metode pembayaran ini belum diatur admin.');
  const endpoint = gateway === 'gopay' ? 'qris/generate' : 'shopeepay/qris/create';
  const { status, json } = await deps.httpJson({
    url: joinUrl(gw.base(), endpoint),
    method: 'POST',
    headers: { Authorization: `Bearer ${gw.key()}` },
    body: { amount: Number(amount) },
    timeoutMs: 20000
  });
  const data = (json && json.data) || {};
  const providerTx = gateway === 'gopay' ? data.transaction_id : data.order_sn;
  if (!json || !json.success || !providerTx || !data.qr_url) {
    throw new Error(`${gw.label} gagal membuat QRIS (HTTP ${status}): ${String((json && (json.message || json.error)) || '').slice(0, 160)}`);
  }
  return { providerTx: String(providerTx), qrUrl: String(data.qr_url), qrString: extractQrisString(json) };
}

async function checkQris(gateway, providerTx) {
  const gw = GATEWAYS[gateway];
  if (gateway === 'gopay') {
    const { json } = await deps.httpJson({
      url: joinUrl(gw.base(), 'qris/status'),
      method: 'POST',
      headers: { Authorization: `Bearer ${gw.key()}` },
      body: { transaction_id: providerTx },
      timeoutMs: 15000
    });
    const status = String((json && json.data && json.data.transaction_status) || '').toLowerCase();
    return {
      settled: ['settlement', 'paid', 'success', 'capture'].includes(status),
      failed: ['expire', 'expired', 'cancel', 'cancelled', 'deny', 'failure', 'failed'].includes(status),
      status
    };
  }
  const { json } = await deps.httpJson({
    url: `${joinUrl(gw.base(), 'shopeepay/qris/status')}?order_sn=${encodeURIComponent(providerTx)}`,
    method: 'GET',
    headers: { Authorization: `Bearer ${gw.key()}` },
    timeoutMs: 15000
  });
  const data = (json && json.data) || {};
  const status = String(data.status || '').toLowerCase();
  const settled = data.paid === true || Number(data.order_status) === 1 || ['success', 'settlement', 'paid'].includes(status);
  return { settled, failed: !settled && ['expired', 'expire', 'cancelled', 'cancel', 'failed'].includes(status), status };
}

async function testGateway(gateway) {
  const gw = GATEWAYS[gateway];
  if (!gw.key()) return `${gw.label}: key belum diisi`;
  const endpoint = gateway === 'gopay' ? 'transactions' : 'shopeepay/status';
  try {
    const { status } = await deps.httpJson({ url: joinUrl(gw.base(), endpoint), headers: { Authorization: `Bearer ${gw.key()}` }, timeoutMs: 15000 });
    if (status === 401 || status === 403) return `${gw.label}: key ditolak (HTTP ${status})`;
    return `${gw.label}: terhubung (HTTP ${status})`;
  } catch (err) {
    return `${gw.label}: gagal terhubung (${err.message})`;
  }
}

// ── Top up ──────────────────────────────────────────────────────────────────

const depositLastCheck = new Map();
let pollTimer = null;
let pollRunning = false;

async function settleDeposit(dep) {
  const rules = resellerRules();
  let promoted = false;
  const balance = await tx(async () => {
    if (restoring) return null;
    const paidAt = now();
    const res = await run("UPDATE deposits SET status = 'paid', paid_at = ? WHERE id = ? AND ref = ? AND status = 'pending'", [paidAt, dep.id, dep.ref]);
    if (res.changes !== 1) return null;
    const out = await applyBalance(dep.user_id, dep.amount, 'topup', dep.ref, `Top up ${GATEWAYS[dep.gateway] ? GATEWAYS[dep.gateway].label : dep.gateway}`);
    if (rules.topup && Number(dep.amount) >= rules.topup) {
      const up = await run(`${RESELLER_ON_SQL} AND reseller = 0 AND banned = 0`, [paidAt, paidAt, dep.user_id]);
      promoted = up.changes === 1;
    }
    return out;
  });
  if (balance === null) return false;
  depositLastCheck.delete(dep.id);
  if (dep.message_id) tg('deleteMessage', { chat_id: dep.chat_id, message_id: dep.message_id }).catch(() => {});
  await sendHtml(dep.chat_id, [
    '<b>TOP UP BERHASIL</b>',
    LINE,
    `Nominal : ${rupiah(dep.amount)}`,
    `Saldo   : <b>${rupiah(balance)}</b>`,
    `ID      : <code>${escapeHtml(dep.ref)}</code>`,
    ...(promoted ? [
      LINE,
      '<b>Selamat, akun Anda sekarang reseller.</b> Harga reseller berlaku untuk pembelian dan perpanjangan berikutnya.',
      rules.minSales ? `Syarat tetap reseller: jual minimal ${rules.minSales} akun tiap 30 hari.` : null,
      rules.minPeriodTopup ? `Top up minimal ${rupiah(rules.minPeriodTopup)} tiap 30 hari.` : null
    ].filter(Boolean) : [])
  ].join('\n'), kb([backRow('h', 'Menu Utama')])).catch(() => {});
  await notifyAdmins([
    '<b>TOP UP MASUK</b>',
    LINE,
    `Pengguna : <code>${dep.user_id}</code>`,
    `Nominal  : ${rupiah(dep.amount)}`,
    `Metode   : ${escapeHtml(GATEWAYS[dep.gateway] ? GATEWAYS[dep.gateway].label : dep.gateway)}`,
    `ID       : <code>${escapeHtml(dep.ref)}</code>`,
    promoted ? 'Pengguna ini otomatis menjadi <b>reseller</b>.' : null
  ].filter(Boolean).join('\n'));
  return true;
}

// Menutup top up yang kedaluwarsa atau dibatalkan. Selalu cek status terakhir
// dulu supaya pembayaran di detik terakhir tidak hilang. Kalau gateway tidak
// bisa dihubungi, pembatalan ditolak dan top up kedaluwarsa tetap ditunggu
// sampai masa tenggang habis.
async function closeDeposit(dep, finalStatus) {
  let checked = false;
  try {
    const st = await checkQris(dep.gateway, dep.provider_tx);
    checked = true;
    if (st.settled) return settleDeposit(dep);
  } catch (err) {
    log(`cek akhir top up ${dep.ref} gagal:`, err.message);
  }
  if (!checked && finalStatus === 'cancelled') {
    throw new UserError('Status pembayaran belum bisa dicek. Coba batalkan lagi sebentar.');
  }
  if (!checked && finalStatus === 'expired' && now() < Number(dep.expires_at) + DEPOSIT_GRACE_MS) return false;
  const res = await tx(async () => {
    if (restoring) return { changes: 0 };
    return run("UPDATE deposits SET status = ? WHERE id = ? AND ref = ? AND status = 'pending'", [finalStatus, dep.id, dep.ref]);
  });
  if (res.changes === 1) {
    depositLastCheck.delete(dep.id);
    if (dep.message_id) tg('deleteMessage', { chat_id: dep.chat_id, message_id: dep.message_id }).catch(() => {});
    const note = finalStatus === 'cancelled' ? 'dibatalkan' : 'kedaluwarsa';
    await sendHtml(dep.chat_id, `Top up <code>${escapeHtml(dep.ref)}</code> ${note}. Saldo tidak berubah.`, kb([backRow('h', 'Menu Utama')])).catch(() => {});
  }
  return false;
}

async function checkDeposit(dep) {
  depositLastCheck.set(dep.id, now());
  if (now() > Number(dep.expires_at)) return closeDeposit(dep, 'expired');
  const st = await checkQris(dep.gateway, dep.provider_tx);
  if (st.settled) return settleDeposit(dep);
  if (st.failed) return closeDeposit(dep, 'expired');
  return false;
}

async function pollDeposits() {
  const rows = await all("SELECT * FROM deposits WHERE status = 'pending' ORDER BY id LIMIT 50");
  for (const dep of rows) {
    if (now() - (depositLastCheck.get(dep.id) || 0) < DEPOSIT_CHECK_MS - 500) continue;
    await checkDeposit(dep).catch((err) => log(`cek top up ${dep.ref} gagal:`, err.message));
  }
  const left = await get("SELECT COUNT(*) AS n FROM deposits WHERE status = 'pending'");
  return Number(left.n) > 0;
}

// Timer hanya hidup selama ada top up yang menunggu.
function schedulePoll(delay = DEPOSIT_CHECK_MS) {
  if (pollTimer || pollRunning) return;
  pollTimer = setTimeout(async () => {
    pollTimer = null;
    pollRunning = true;
    let more = false;
    try {
      more = await pollDeposits();
    } catch (err) {
      log('poll top up gagal:', err.message);
      more = true;
    } finally {
      pollRunning = false;
    }
    if (more) schedulePoll();
  }, delay);
  if (pollTimer.unref) pollTimer.unref();
}

async function startTopup(ctx, amount, gateway) {
  const uid = Number(ctx.from.id);
  const min = Number(setting('topup_min')) || 10000;
  const max = Number(setting('topup_max')) || 1000000;
  if (!Number.isFinite(amount) || amount < min || amount > max) {
    throw new UserError(`Nominal top up harus antara ${rupiah(min)} dan ${rupiah(max)}.`);
  }
  if (!enabledGateways().includes(gateway)) throw new UserError('Metode pembayaran ini sedang tidak aktif.');
  const open = await get("SELECT ref FROM deposits WHERE user_id = ? AND status = 'pending' LIMIT 1", [uid]);
  if (open) throw new UserError(`Masih ada top up yang menunggu pembayaran (${open.ref}). Bayar atau batalkan dulu.`);

  const qr = await createQris(gateway, amount);
  const minutes = Math.max(5, Math.min(60, Number(setting('qr_minutes')) || 15));
  const ref = `TU${now().toString(36).toUpperCase()}${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  const expiresAt = now() + minutes * 60 * 1000;
  const ins = await write(
    "INSERT INTO deposits (ref, user_id, amount, gateway, provider_tx, chat_id, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
    [ref, uid, amount, gateway, qr.providerTx, ctx.chatId, now(), expiresAt]
  );
  const caption = [
    '<b>TOP UP SALDO</b>',
    LINE,
    `Nominal : <b>${rupiah(amount)}</b>`,
    `Metode  : ${GATEWAYS[gateway].label} (QRIS)`,
    `Berlaku : sampai ${wib(expiresAt).slice(11, 16)} WIB`,
    `ID      : <code>${ref}</code>`,
    LINE,
    'Scan QRIS ini dan bayar tepat sesuai nominal.',
    'Saldo masuk otomatis setelah pembayaran terbaca.'
  ].join('\n');
  const markup = kb([[btn('Cek Status', `tu:c:${ins.lastID}`), btn('Batalkan', `tu:x:${ins.lastID}`)]]);
  let sent = null;
  try {
    sent = await tg('sendPhoto', { chat_id: ctx.chatId, photo: qr.qrUrl, caption, parse_mode: 'HTML', reply_markup: markup });
  } catch (err) {
    log('kirim gambar QRIS gagal, kirim link:', err.message);
    sent = await sendHtml(ctx.chatId, `${caption}\n\nGambar QRIS: ${escapeHtml(qr.qrUrl)}`, markup).catch(() => null);
  }
  if (sent && sent.message_id) await write('UPDATE deposits SET message_id = ? WHERE id = ?', [sent.message_id, ins.lastID]);
  schedulePoll();
}

// ── Server ──────────────────────────────────────────────────────────────────

// pkg_count = jumlah paket limit IP; server dengan paket dijual lewat paket.
const SERVER_SELECT = 'SELECT s.*, (SELECT COUNT(*) FROM server_packages p WHERE p.server_id = s.id) AS pkg_count FROM servers s';
const getServer = (id) => get(`${SERVER_SELECT} WHERE s.id = ?`, [Number(id)]);

// Server dijual kalau punya harga dasar atau minimal satu paket limit IP.
const SELLABLE_SQL = '(s.price_day > 0 OR s.price_30 > 0 OR EXISTS (SELECT 1 FROM server_packages p WHERE p.server_id = s.id))';

async function sellableServers(ctx) {
  const servers = await (ctx.admin
    ? all(`${SERVER_SELECT} WHERE s.enabled = 1 ORDER BY s.local DESC, s.id`)
    : all(`${SERVER_SELECT} WHERE s.enabled = 1 AND ${SELLABLE_SQL} ORDER BY s.local DESC, s.id`));
  return servers.filter((server) => serverAccessible(server, ctx));
}

async function activeCount(serverId) {
  const row = await get('SELECT COUNT(*) AS n FROM accounts WHERE server_id = ? AND trial = 0 AND expired_at > ?', [serverId, now()]);
  return Number(row.n) || 0;
}

async function reservedSlots(serverId) {
  const row = await get(`SELECT
    (SELECT COUNT(*) FROM orders WHERE server_id = ? AND kind = 'create' AND status IN ('processing', 'review')) +
    (SELECT COUNT(*) FROM account_operations o JOIN accounts a ON a.id = o.account_id
      WHERE o.kind = 'move' AND o.state IN ('pending', 'review') AND a.server_id != ? AND json_extract(o.data, '$.serverId') = ?) AS n`,
  [serverId, serverId, serverId]);
  return row.n;
}

function serverUsable(server, admin) {
  if (!server || Number(server.enabled) !== 1) return false;
  return admin || Number(server.price_day) > 0 || Number(server.price_30) > 0 || Number(server.pkg_count) > 0;
}

function serverAccessible(server, ctx, protocol) {
  if (!serverUsable(server, ctx.admin) || server.sales_paused || !server.protocols) return false;
  if (!ctx.admin && server.audience !== 'all' && server.audience !== (isReseller(ctx) ? 'reseller' : 'user')) return false;
  return !protocol || (Object.hasOwn(PROTOCOLS, protocol) && server.protocols.split(',').includes(protocol));
}

function trialOpen(ctx) {
  return ctx.admin || (setting('trial_enable') === '1' && (!isReseller(ctx) || setting('reseller_trial_enable') === '1'));
}

function quotaForDays(server, days) {
  const quota = Number(server.quota_gb) || 0;
  return Number(server.quota_daily) === 1 ? quota * days : quota;
}

function orderPrice(plan, reseller, days) {
  const monthly = reseller ? Number(plan.reseller_price_30) || Number(plan.price_30) : Number(plan.price_30);
  return days === 30 && monthly > 0 ? monthly : unitPrice(plan, reseller) * days;
}

function orderPriceText(plan, reseller, days) {
  const unit = unitPrice(plan, reseller);
  const amount = orderPrice(plan, reseller, days);
  const rate = amount === unit * days ? `${rupiah(unit)} x ${days} hari` : 'paket 30 hari';
  return `${rupiah(amount)} (${rate}${reseller ? ', harga reseller' : ''})`;
}

// ── Harga: reseller dan paket limit IP ──────────────────────────────────────
// Harga selalu per hari. Paket (server_packages) menentukan limit IP dan
// harganya sendiri; server tanpa paket memakai harga dasar dan limit IP
// server. Reseller memakai harga reseller kalau diisi (> 0), selain itu harga
// normal, jadi reseller tidak pernah dapat akun gratis karena harga lupa diisi.

function isReseller(ctx) {
  return Boolean(ctx && ctx.user && Number(ctx.user.reseller) === 1);
}

// ── Reseller otomatis dan syarat penjualan ──────────────────────────────────
// Top up sekaligus minimal reseller_auto_topup (0 = mati) menjadikan pengguna
// reseller. Reseller wajib menjual minimal reseller_min_sales akun (buat +
// perpanjang yang berhasil, 0 = tanpa syarat) tiap periode 30 hari sejak jadi
// reseller. Yang belum memenuhi diperingatkan reseller_warn_days hari sebelum
// batas, dan baru diturunkan setelah peringatan itu berumur penuh, jadi tidak
// pernah ada penurunan tanpa peringatan (termasuk saat syarat baru dinyalakan
// admin atau bot sempat mati). Admin bot tidak pernah diturunkan.
const RESELLER_PERIOD_MS = 30 * 86400000;
const RESELLER_SOLD_SQL = "(SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id AND o.status = 'done' AND o.kind IN ('create', 'renew') AND o.created_at >= COALESCE(u.reseller_period_start, 0))";
const RESELLER_TOPUP_SQL = "(SELECT COALESCE(SUM(l.delta),0) FROM ledger l WHERE l.user_id = u.id AND l.kind = 'topup' AND l.created_at >= COALESCE(u.reseller_period_start, 0))";
const RESELLER_ON_SQL = 'UPDATE users SET reseller = 1, reseller_since = ?, reseller_period_start = ?, reseller_warned = 0 WHERE id = ?';

function resellerRules() {
  return {
    topup: Math.max(0, Number(setting('reseller_auto_topup')) || 0),
    minSales: Math.max(0, Number(setting('reseller_min_sales')) || 0),
    minPeriodTopup: Math.max(0, Number(setting('reseller_min_period_topup')) || 0),
    warnDays: Math.min(29, Math.max(1, Number(setting('reseller_warn_days')) || 7))
  };
}

// Batas akhir periode reseller; mundur kalau peringatan terlambat dikirim.
function resellerDeadline(u, rules) {
  const start = Number(u.reseller_period_start) || now();
  const warned = Number(u.reseller_warned) >= start ? Number(u.reseller_warned) : 0;
  return Math.max(start + RESELLER_PERIOD_MS, warned ? warned + rules.warnDays * 86400000 : 0);
}

async function resellerProgress(userId) {
  return get(`SELECT u.*, ${RESELLER_SOLD_SQL} AS sold, ${RESELLER_TOPUP_SQL} AS deposited FROM users u WHERE u.id = ?`, [Number(userId)]);
}

function resellerTargetText(u, rules) {
  if (!rules.minSales || isAdmin(u.id)) return 'tanpa syarat penjualan';
  return `${Number(u.sold) || 0}/${rules.minSales} akun sampai ${wib(resellerDeadline(u, rules)).slice(0, 16)} WIB`;
}

const resellerCheckLock = createMutex();
const checkResellers = () => resellerCheckLock(evaluateResellers);

async function evaluateResellers() {
  const rules = resellerRules();
  const rows = await all(`SELECT u.*, ${RESELLER_SOLD_SQL} AS sold, ${RESELLER_TOPUP_SQL} AS deposited FROM users u WHERE u.reseller = 1`);
  for (const u of rows) {
    const t = now();
    const start = Number(u.reseller_period_start) || 0;
    if (!start) {
      await write('UPDATE users SET reseller_period_start = ?, reseller_warned = 0 WHERE id = ? AND reseller = 1 AND reseller_period_start IS NULL', [t, u.id]);
      continue;
    }
    const sold = Number(u.sold) || 0;
    const deposited = Number(u.deposited) || 0;
    const targets = [
      rules.minSales ? `Penjualan periode ini: <b>${sold}</b> dari minimal <b>${rules.minSales}</b> akun.` : null,
      rules.minPeriodTopup ? `Top up periode ini: <b>${rupiah(deposited)}</b> dari minimal <b>${rupiah(rules.minPeriodTopup)}</b>.` : null
    ].filter(Boolean);
    const end = start + RESELLER_PERIOD_MS;
    const warned = Number(u.reseller_warned) >= start ? Number(u.reseller_warned) : 0;
    if (isAdmin(u.id) || (sold >= rules.minSales && deposited >= rules.minPeriodTopup)) {
      if (t < end) continue;
      const next = t - end >= RESELLER_PERIOD_MS ? t : end;
      const res = await write('UPDATE users SET reseller_period_start = ?, reseller_warned = 0 WHERE id = ? AND reseller = 1 AND reseller_period_start = ?', [next, u.id, start]);
      if (res.changes && targets.length && !isAdmin(u.id)) {
        await sendHtml(u.id, `<b>TARGET RESELLER TERPENUHI</b>\n${LINE}\n${targets.join('\n')}\nStatus reseller Anda berlanjut sampai ${wib(next + RESELLER_PERIOD_MS).slice(0, 16)} WIB.`).catch(() => {});
      }
      continue;
    }
    if (!warned) {
      if (t < end - rules.warnDays * 86400000) continue;
      const deadline = resellerDeadline({ ...u, reseller_warned: t }, rules);
      const delivered = await sendHtml(u.id, [
        '<b>PERINGATAN RESELLER</b>',
        LINE,
        ...targets,
        `Batas: ${wib(deadline).slice(0, 16)} WIB.`,
        `Kalau sampai batas itu belum terpenuhi, status reseller dicabut dan pembelian kembali memakai harga normal. Yang dihitung: pembuatan dan perpanjangan akun yang berhasil.`
      ].join('\n'), kb([[btn('Buat Akun', 'b', 'success'), btn('Perpanjang Akun', 'r', 'success')]])).then(() => true, () => false);
      if (delivered) await write('UPDATE users SET reseller_warned = ? WHERE id = ? AND reseller = 1 AND reseller_period_start = ?', [t, u.id, start]);
      continue;
    }
    if (t < end || t < warned + rules.warnDays * 86400000) continue;
    const res = await write('UPDATE users SET reseller = 0 WHERE id = ? AND reseller = 1 AND reseller_period_start = ?', [u.id, start]);
    if (!res.changes) continue;
    log(`reseller ${u.id} diturunkan: jual ${sold}/${rules.minSales}`);
    await sendHtml(u.id, [
      '<b>STATUS RESELLER DICABUT</b>',
      LINE,
      ...targets,
      'Status reseller dicabut. Pembelian berikutnya memakai harga normal.',
      rules.topup ? `Top up minimal ${rupiah(rules.topup)} sekaligus untuk menjadi reseller lagi.` : 'Hubungi admin untuk menjadi reseller lagi.'
    ].join('\n')).catch(() => {});
    await notifyAdmins(`<b>RESELLER DITURUNKAN</b>\n${LINE}\n${escapeHtml(userLabel(u))}\n${targets.join('\n')}`);
  }
}

function unitPrice(item, reseller) {
  const base = Number(item && item.price_day) || 0;
  const special = Number(item && item.reseller_price_day) || 0;
  return reseller && special > 0 ? special : base;
}

function limitIpText(limit) {
  return Number(limit) > 0 ? `${Number(limit)} IP` : 'Unlimited IP';
}

const serverPackages = (serverId) => all('SELECT * FROM server_packages WHERE server_id = ? ORDER BY limit_ip', [Number(serverId)]);

// Paket pembelian: { packageId, limitIp, price_day, reseller_price_day, label }.
function planFromServer(server, limitIp) {
  const limit = limitIp === undefined || limitIp === null ? Number(server.limit_ip) || 0 : Number(limitIp);
  return { ...server, packageId: 0, ipPackage: null, limitIp: limit, label: limitIpText(limit) };
}

async function planFromPackage(pkg, protocol) {
  const rule = await get('SELECT limit_ip FROM server_ip_rules WHERE package_id = ? AND protocol = ?', [pkg.id, protocol]);
  return { ...pkg, packageId: Number(pkg.id), ipPackage: pkg.limit_ip,
    limitIp: rule ? rule.limit_ip : pkg.limit_ip, label: `Paket ${limitIpText(pkg.limit_ip)}` };
}

// Paket yang dipilih saat membeli. null = paket wajib dipilih dulu / tidak valid.
async function buyPlan(server, packageId, protocol) {
  if (Number(server.pkg_count) > 0) {
    if (!packageId) return null;
    const pkg = await get('SELECT * FROM server_packages WHERE id = ? AND server_id = ?', [Number(packageId), server.id]);
    return pkg ? planFromPackage(pkg, protocol) : null;
  }
  return planFromServer(server);
}

// Perpanjangan mengikuti limit IP akun itu sendiri: paket dengan limit yang
// sama, atau harga dasar server. null = tidak ada harga untuk limit akun ini.
async function renewPlan(server, acc) {
  const limit = acc.limit_ip === undefined || acc.limit_ip === null ? Number(server.limit_ip) || 0 : Number(acc.limit_ip);
  const pkg = await get('SELECT * FROM server_packages WHERE server_id = ? AND limit_ip = ?', [server.id, acc.ip_package ?? limit]);
  if (pkg) return { ...(await planFromPackage(pkg, acc.protocol)), limitIp: limit };
  if (Number(server.price_day) > 0 || Number(server.price_30) > 0) return planFromServer(server, limit);
  return null;
}

// Harga termurah per hari di server ini untuk pembeli ini (daftar server).
async function cheapestPrice(server, reseller, days = 1) {
  if (Number(server.pkg_count) > 0) {
    const prices = (await serverPackages(server.id)).map((pkg) => orderPrice(pkg, reseller, days)).filter((n) => n > 0);
    return prices.length ? Math.min(...prices) : 0;
  }
  return orderPrice(server, reseller, days);
}

// ── Pesanan: buat dan perpanjang ────────────────────────────────────────────

function isUncertain(err) {
  return Boolean(err && err.uncertain);
}

function needsMutationReview(err) {
  // A 503 from the AutoSC API is a protocol that declined the request before
  // creating any account. A proxy 503 without an API response is uncertain.
  return isUncertain(err) || (err.status >= 500 && err.status !== 503);
}

async function placeOrder(ctx, { kind, server, plan, protocol, username, password, days, account }) {
  const uid = Number(account?.user_id ?? ctx.from.id);
  if (!plan) throw new UserError('Paket tidak tersedia. Ulangi pembelian.');
  const amount = ctx.admin ? 0 : orderPrice(plan, isReseller(ctx), days);
  if (!ctx.admin && amount <= 0) throw new UserError('Server ini belum punya harga.');
  if (account && !await remoteAccount(server, account)) throw new UserError('Akun tidak ditemukan di VPS untuk pemilik ini.');
  const orderId = await tx(async () => {
    if (restoring) throw new UserError('Database sedang dipulihkan.');
    const currentServer = await getServer(server.id);
    if (kind === 'create' ? !serverAccessible(currentServer, ctx, protocol) : !serverUsable(currentServer, ctx.admin)) {
      throw new UserError('Server tidak tersedia.');
    }
    if (quotaForDays(currentServer, days) !== quotaForDays(server, days)) throw new UserError('Kuota server berubah. Pilih ulang.');
    if (account) {
      await ensureAccountIdle(account.id);
      const current = await get('SELECT * FROM accounts WHERE id = ?', [account.id]);
      if (!current || current.user_id !== uid || current.server_id !== server.id || current.protocol !== protocol ||
          current.username !== username || current.expired_at !== account.expired_at) throw new UserError('Akun berubah. Buka ulang perpanjangan.');
      await ensureNoPendingRenewal(account);
    }
    if (kind === 'create' && Number(currentServer.max_accounts) > 0) {
      if ((await activeCount(server.id)) + (await reservedSlots(server.id)) >= Number(currentServer.max_accounts)) throw new UserError('Slot server ini sudah penuh. Pilih server lain.');
    }
    const ins = await run(
      "INSERT INTO orders (user_id, server_id, kind, protocol, username, days, amount, limit_ip, ip_package, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'processing', ?, ?)",
      [uid, server.id, kind, protocol, username, days, amount, plan.limitIp, plan.ipPackage ?? null, now(), now()]
    );
    if (amount > 0) {
      await applyBalance(uid, -amount, kind === 'create' ? 'buy' : 'renew', `order:${ins.lastID}`, `${kind === 'create' ? 'Beli' : 'Perpanjang'} ${PROTOCOLS[protocol].label} ${username} ${days} hari`);
    }
    return ins.lastID;
  });

  const owner = { telegram_user_id: uid, telegram_chat_id: kind === 'renew' ? uid : Number(ctx.chatId) };
  const limits = { kuota: quotaForDays(server, days), limitip: Number(plan.limitIp) || 0 };
  let data;
  try {
    if (kind === 'create') {
      data = await scApi(server, 'POST', PROTOCOLS[protocol].create, {
        username,
        ...(protocol === 'ssh' ? { password } : {}),
        expired: days,
        ...limits,
        ...owner
      });
    } else {
      data = await scApi(server, 'POST', `/vps/${PROTOCOLS[protocol].renew}/${encodeURIComponent(username)}/${days}`, { ...limits, ...owner }, 60000, uid);
    }
  } catch (err) {
    if (needsMutationReview(err)) {
      await write("UPDATE orders SET status = 'review', note = ?, updated_at = ? WHERE id = ?", [`timeout: ${err.message}`, now(), orderId]);
      await notifyAdmins([
        '<b>PESANAN PERLU DICEK</b>',
        LINE,
        `Order    : #${orderId} (${kind === 'create' ? 'buat' : 'perpanjang'})`,
        `Pengguna : <code>${uid}</code>`,
        `Server   : ${escapeHtml(server.name)}`,
        `Akun     : ${escapeHtml(PROTOCOLS[protocol].label)} ${escapeHtml(username)} (${days} hari, ${limitIpText(plan.limitIp)})`,
        `Nominal  : ${rupiah(amount)}`,
        'Server tidak menjawab tepat waktu. Cek akunnya, lalu pilih Refund atau Selesai di Menu Admin > Pesanan Bermasalah.'
      ].join('\n'));
      throw new UserError('Server tidak menjawab tepat waktu. Pesanan Anda diteruskan ke admin untuk dicek; saldo tidak hilang.');
    }
    await refundOrder(orderId, `gagal: ${err.message}`);
    throw new UserError(`Gagal: ${err.message}. Saldo sudah dikembalikan.`);
  }

  const expiredRaw = pick(data && data.exp, data && data.expired, data && data.date_exp);
  const expiredAt = accountExpiry(data, now() + Number(days) * VPN_DAY_MS);
  const finalUser = String((data && data.username) || username);
  await tx(async () => {
    if (kind === 'create') {
      await run(
        `INSERT INTO accounts (user_id, server_id, protocol, username, expired, expired_at, trial, limit_ip, ip_package, paid_value, paid_from, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
         ON CONFLICT(server_id, protocol, username) DO UPDATE SET user_id = excluded.user_id, expired = excluded.expired,
         expired_at = excluded.expired_at, trial = 0, limit_ip = excluded.limit_ip, ip_package = excluded.ip_package,
         paid_value = excluded.paid_value, paid_from = excluded.paid_from, created_at = excluded.created_at`,
        [uid, server.id, protocol, finalUser, expiredRaw, expiredAt, plan.limitIp, plan.ipPackage, amount, now(), now()]
      );
    } else {
      const paidValue = (await accountValue(account)) + amount;
      await run('UPDATE accounts SET expired = ?, expired_at = ?, paid_value = ?, paid_from = ? WHERE id = ?', [expiredRaw, expiredAt, paidValue, now(), account.id]);
    }
    await run("UPDATE orders SET status = 'done', updated_at = ? WHERE id = ?", [now(), orderId]);
  });
  if (amount > 0) {
    await notifyAdmins([
      `<b>${kind === 'create' ? 'PENJUALAN AKUN' : 'PERPANJANGAN AKUN'}</b>`,
      LINE,
      `Pengguna : <code>${uid}</code>${isReseller(ctx) ? ' (reseller)' : ''}`,
      `Server   : ${escapeHtml(server.name)}`,
      `Akun     : ${escapeHtml(PROTOCOLS[protocol].label)} ${escapeHtml(finalUser)} (${days} hari, ${limitIpText(plan.limitIp)})`,
      `Nominal  : ${rupiah(amount)}`
    ].join('\n'));
  }
  return { data, amount, expiredRaw, username: finalUser };
}

async function refundOrder(orderId, note) {
  return tx(async () => {
    const order = await get('SELECT * FROM orders WHERE id = ?', [orderId]);
    if (!order || !['processing', 'review'].includes(order.status)) return null;
    await run("UPDATE orders SET status = 'refunded', note = ?, updated_at = ? WHERE id = ?", [String(note || '').slice(0, 300), now(), orderId]);
    if (Number(order.amount) > 0) {
      return applyBalance(order.user_id, Number(order.amount), 'refund', `order:${orderId}`, 'Pengembalian saldo pesanan gagal');
    }
    return 0;
  });
}

// Pesanan yang masih "processing" saat proses mulai berarti bot mati di
// tengah jalan. Hasilnya tidak pasti, jadi diserahkan ke admin.
async function recoverInterruptedOrders() {
  await write("UPDATE account_operations SET state = 'review' WHERE state = 'pending'");
  await write('UPDATE trial_requests SET processing = 0 WHERE processing = 1');
  const rows = await all("SELECT * FROM orders WHERE status = 'processing'");
  if (!rows.length) return;
  await write("UPDATE orders SET status = 'review', note = 'bot berhenti di tengah pesanan', updated_at = ? WHERE status = 'processing'", [now()]);
  await notifyAdmins(`<b>PESANAN PERLU DICEK</b>\n${LINE}\n${rows.length} pesanan terputus karena bot restart. Buka Menu Admin > Pesanan Bermasalah.`);
}

// ── Tampilan pengguna ───────────────────────────────────────────────────────

const pending = new Map();

function setPending(uid, step, data = {}) {
  pending.set(Number(uid), { step, data, at: now() });
}

function takePending(uid) {
  const item = pending.get(Number(uid));
  if (!item) return null;
  if (now() - item.at > PENDING_TTL_MS) {
    pending.delete(Number(uid));
    return null;
  }
  return item;
}

const clearPending = (uid) => pending.delete(Number(uid));

function pendingStep(uid) {
  const item = takePending(uid);
  return item ? item.step : '';
}

// Kontak admin yang bisa dibuka langsung: @username, link t.me, atau nomor
// WhatsApp. Selain itu tombol membuka layar kontak, supaya URL aneh tidak
// membuat Telegram menolak seluruh menu utama.
function contactUrl(raw) {
  const text = String(raw || '').trim();
  let m = text.match(/^@([A-Za-z][A-Za-z0-9_]{3,31})$/);
  if (m) return `https://t.me/${m[1]}`;
  m = text.match(/^(?:https?:\/\/)?(?:t\.me|telegram\.me)\/([A-Za-z0-9_+]{4,64})\/?$/i);
  if (m) return `https://t.me/${m[1]}`;
  m = text.match(/^(?:https?:\/\/)?wa\.me\/(\d{8,15})\/?$/i);
  if (m) return `https://wa.me/${m[1]}`;
  if (/^\+?[\d\s-]{9,20}$/.test(text)) {
    const digits = text.replace(/\D/g, '').replace(/^0/, '62');
    if (digits.length >= 9 && digits.length <= 15) return `https://wa.me/${digits}`;
  }
  return '';
}

function homeKeyboard(admin) {
  const url = contactUrl(setting('contact'));
  return kb([
    setting('vpn_enabled') === '1' ? [btn('Menu VPN', 'vpn', 'primary'), btn('Akun Saya', 'acc', 'primary')] : null,
    [btn('Top Up Saldo', 'tu', 'success'), btn('Riwayat Saldo', 'hist', 'success')],
    [btn('Server dan Harga', 'srv', 'primary'), url ? { text: 'Hubungi Admin', url, style: 'primary' } : btn('Hubungi Admin', 'ct', 'primary')],
    admin ? [btn('Menu Admin', 'a', 'primary')] : null
  ]);
}

async function showVpn(ctx) {
  const rows = [
    [btn('Buat Akun', 'b', 'primary'), btn('Trial Akun', 't', 'primary')],
    [btn('Perpanjang Akun', 'r', 'success'), btn('Cek Masa Aktif', 'vpn:check', 'success')],
    [btn('Hapus Akun Saya', 'vpn:delete', 'danger'), btn('Lihat Akun Saya', 'acc', 'primary')],
    [btn('Pindah Server / Protokol', 'vpn:move', 'success')]
  ];
  if (ctx.admin || isReseller(ctx)) rows.push([btn('Kunci Akun', 'vpn:lock'), btn('Buka Kunci Akun', 'vpn:unlock')], [btn('Statistik Reseller', 'vpn:stats')]);
  return show(ctx, '<b>MENU VPN</b>\nPilih layanan yang ingin digunakan.', kb([...rows, backRow('h', 'Menu Utama')]));
}

async function showContact(ctx) {
  const contact = setting('contact');
  const lines = ['<b>HUBUNGI ADMIN</b>', LINE];
  if (contact) lines.push(`Kontak admin: ${escapeHtml(contact)}`);
  else if (CONFIG.adminIds.length) lines.push(`Kontak admin: ${CONFIG.adminIds.map((id, i) => `<a href="tg://user?id=${id}">Admin ${i + 1}</a>`).join(', ')}`);
  else lines.push('Admin belum mengisi kontak.');
  lines.push('', `Sebutkan ID Telegram Anda saat menghubungi admin: <code>${Number(ctx.from.id)}</code>`);
  return show(ctx, lines.join('\n'), kb([backRow('h', 'Menu Utama')]));
}

// Layar utama: satu kutipan Telegram, jadi garis sampingnya utuh dari atas ke
// bawah. Karakter garis tegak (┃ ├ ╰) tidak dipakai karena Telegram memberi
// jarak antarbaris sehingga garisnya selalu patah. Bagian ditandai ◆ dan sisa
// masa aktif digambar dengan bar ▰▱ (simbol geometri, bukan emoji).
const HOME_DAYS = ['Minggu', 'Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu'];
const HOME_MONTHS = ['Januari', 'Februari', 'Maret', 'April', 'Mei', 'Juni', 'Juli', 'Agustus',
  'September', 'Oktober', 'November', 'Desember'];
const HOME_ACCOUNTS = 3;

const wibParts = (ms) => new Date(Number(ms) + 7 * 3600 * 1000);
const pad2 = (n) => String(n).padStart(2, '0');

function homeDate(ms = now()) {
  const d = wibParts(ms);
  return `${HOME_DAYS[d.getUTCDay()]}, ${d.getUTCDate()} ${HOME_MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} • ` +
    `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())} WIB`;
}

function homeShortDate(ms) {
  const d = wibParts(ms);
  return `${d.getUTCDate()} ${HOME_MONTHS[d.getUTCMonth()].slice(0, 3)}`;
}

function homeGreeting(ms = now()) {
  const hour = wibParts(ms).getUTCHours();
  if (hour >= 4 && hour < 11) return 'Selamat pagi';
  if (hour >= 11 && hour < 15) return 'Selamat siang';
  if (hour >= 15 && hour < 18) return 'Selamat sore';
  return 'Selamat malam';
}

// Bar 10 kotak. Nilai di atas nol selalu mendapat minimal satu kotak terisi.
function homeBar(value, total, width = 10) {
  const ratio = total > 0 ? Math.min(1, Math.max(0, Number(value) / total)) : 0;
  const filled = ratio > 0 ? Math.max(1, Math.round(ratio * width)) : 0;
  return '▰'.repeat(filled) + '▱'.repeat(width - filled);
}

function homeRemaining(expiredAt, time = now()) {
  const left = Number(expiredAt) - time;
  const days = Math.floor(left / VPN_DAY_MS);
  const text = days >= 1 ? `${days} hari lagi` : `${Math.max(1, Math.ceil(left / 3600000))} jam lagi`;
  return { bar: homeBar(left, 30 * VPN_DAY_MS), text: days < 3 ? `<b>${text}</b>` : text };
}

// Harga termurah untuk pembeli ini: harian kalau ada, kalau tidak paket 30 hari.
async function homeStartPrice(servers, reseller) {
  const lowest = async (days) => {
    const prices = (await Promise.all(servers.map((s) => cheapestPrice(s, reseller, days)))).filter((n) => n > 0);
    return prices.length ? Math.min(...prices) : 0;
  };
  const daily = await lowest(1);
  if (daily) return `${rupiah(daily)}/hari`;
  const monthly = await lowest(30);
  return monthly ? `${rupiah(monthly)}/30 hari` : 'belum ada';
}

async function homeTrialText(ctx, uid) {
  if (!trialOpen(ctx)) return 'tidak tersedia';
  const limit = ctx.admin ? 0 : Number(setting(isReseller(ctx) ? 'reseller_trial_per_day' : 'trial_per_day'));
  if (!(limit > 0)) return 'tanpa batas';
  const dayStart = wibDayStart();
  const used = await get(`SELECT
    (SELECT COUNT(*) FROM accounts WHERE user_id = ? AND trial = 1 AND created_at >= ?) +
    (SELECT COUNT(*) FROM trial_requests WHERE user_id = ? AND created_at >= ?) AS n`, [uid, dayStart, uid, dayStart]);
  const left = Math.max(0, limit - (Number(used.n) || 0));
  return left ? `sisa ${left} dari ${limit} hari ini` : `habis hari ini (${limit}x per hari)`;
}

function homeSection(title, rows) {
  return [`<b>◆ ${title}</b>`, ...rows.filter((row) => row !== null && row !== undefined)].join('\n');
}

async function showHome(ctx) {
  clearPending(ctx.from.id);
  const uid = Number(ctx.from.id);
  const time = now();
  const user = await resellerProgress(uid);
  const rules = resellerRules();
  const reseller = Boolean(user && Number(user.reseller) === 1);
  const vpnOn = setting('vpn_enabled') === '1';

  const profile = [
    `Status › <b>${ctx.admin ? 'ADMIN' : reseller ? 'RESELLER' : 'MEMBER'}</b>${reseller ? ' · harga khusus' : ''}`,
    `Saldo › <code>${rupiah(user ? user.saldo : 0)}</code>`,
    `ID › <code>${uid}</code>`
  ];
  if (reseller && !ctx.admin && (rules.minSales || rules.minPeriodTopup)) {
    const sold = Number(user.sold) || 0;
    const deposited = Number(user.deposited) || 0;
    if (rules.minSales) profile.push(`Jual ${homeBar(sold, rules.minSales)} ${sold}/${rules.minSales} akun`);
    if (rules.minPeriodTopup) profile.push(`Top up ${homeBar(deposited, rules.minPeriodTopup)} ${rupiah(deposited)}/${rupiah(rules.minPeriodTopup)}`);
    const deadline = resellerDeadline(user, rules);
    const daysLeft = Math.max(0, Math.ceil((deadline - time) / VPN_DAY_MS));
    profile.push(`Batas › ${homeShortDate(deadline)} (${daysLeft ? `${daysLeft} hari lagi` : 'hari ini'})`);
  }
  const sections = [homeSection('PROFIL', profile)];

  if (vpnOn) {
    const count = Number((await get('SELECT COUNT(*) AS n FROM accounts WHERE user_id = ? AND trial = 0 AND expired_at > ?', [uid, time])).n) || 0;
    const rows = count ? await all(`SELECT a.protocol, a.username, a.expired_at, COALESCE(s.name, '-') AS server_name
      FROM accounts a LEFT JOIN servers s ON s.id = a.server_id
      WHERE a.user_id = ? AND a.trial = 0 AND a.expired_at > ? ORDER BY a.expired_at ASC, a.id ASC LIMIT ?`, [uid, time, HOME_ACCOUNTS]) : [];
    const lines = [];
    for (const row of rows) {
      const left = homeRemaining(row.expired_at, time);
      lines.push(`▸ ${escapeHtml(PROTOCOLS[row.protocol]?.label || row.protocol)} ${escapeHtml(row.username)} · ${escapeHtml(row.server_name)}`);
      lines.push(`   ${left.bar} ${left.text}`);
    }
    if (count > rows.length) lines.push(`+${count - rows.length} akun lain, lihat di Akun Saya`);
    if (!count) lines.push('Belum ada akun aktif.', trialOpen(ctx) ? 'Coba trial gratis dulu lewat Menu VPN.' : 'Buat akun lewat Menu VPN.');
    sections.push(homeSection(`AKUN VPN SAYA${count ? ` · ${count} aktif` : ''}`, lines));

    const servers = await sellableServers(ctx);
    sections.push(homeSection('INFO TOKO', [
      `Harga mulai › <b>${await homeStartPrice(servers, reseller)}</b>`,
      `Server › ${servers.length} tersedia`,
      `Trial gratis › ${await homeTrialText(ctx, uid)}`
    ]));
  }

  const info = setting('info_text');
  if (info) sections.push(homeSection('INFO', [escapeHtml(info)]));
  if (!reseller && !ctx.admin && rules.topup) {
    sections.push(homeSection('JADI RESELLER', [`Top up <b>${rupiah(rules.topup)}</b> sekaligus,`, 'otomatis dapat harga reseller.']));
  }

  const name = user && user.name ? `, ${escapeHtml(user.name)}` : '';
  const text = [
    `<b>${escapeHtml(storeName().toUpperCase())}</b>`,
    `<i>${homeGreeting(time)}${name}</i>`,
    '',
    `<blockquote>${sections.join('\n\n')}</blockquote>`,
    '',
    `<i>${homeDate(time)}</i>`
  ].join('\n');
  return show(ctx, text, homeKeyboard(ctx.admin));
}

async function showServerList(ctx) {
  const servers = await sellableServers({ ...ctx, admin: false });
  const reseller = isReseller(ctx);
  const lines = [`<b>DAFTAR SERVER DAN HARGA${reseller ? ' RESELLER' : ''}</b>`, LINE];
  if (!servers.length) lines.push('Belum ada server yang dijual.');
  for (const [i, s] of servers.entries()) {
    const used = await activeCount(s.id);
    lines.push(`${i + 1}. <b>${escapeHtml(s.name)}</b>`);
    if (Number(s.pkg_count) > 0) {
      lines.push('   Paket    :');
      for (const pkg of await serverPackages(s.id)) {
        const price = unitPrice(pkg, reseller);
        lines.push(`   - ${limitIpText(pkg.limit_ip)}: ${rupiah(price)} / hari (${rupiah(orderPrice(pkg, reseller, 30))} / 30 hari)`);
      }
      lines.push(`   Quota    : ${Number(s.quota_gb) > 0 ? `${s.quota_gb} GB${s.quota_daily ? '/hari' : ''}` : 'Unlimited'}`);
    } else {
      const price = unitPrice(s, reseller);
      lines.push(`   Harga    : ${price > 0 ? `${rupiah(price)} / hari · ` : ''}${rupiah(orderPrice(s, reseller, 30))} / 30 hari`);
      lines.push(`   Quota    : ${Number(s.quota_gb) > 0 ? `${s.quota_gb} GB${s.quota_daily ? '/hari' : ''}` : 'Unlimited'} | Limit IP: ${Number(s.limit_ip) > 0 ? s.limit_ip : 'Unlimited'}`);
    }
    lines.push(`   Slot     : ${Number(s.max_accounts) > 0 ? `${used}/${s.max_accounts}` : `${used} terpakai`}`);
  }
  lines.push(LINE, 'Layanan: SSH/UDP (ZIVPN, UDP Custom), VMess, VLESS, Trojan.');
  return show(ctx, lines.join('\n'), kb([backRow()]));
}

async function chooseServer(ctx, mode, protocol) {
  if (mode === 't' && !trialOpen(ctx)) {
    return show(ctx, 'Trial gratis sedang tidak tersedia.', kb([backRow()]));
  }
  const available = (await sellableServers(ctx)).filter((s) => mode !== 't' || Number(s.trial_enabled) === 1);
  const servers = available.filter((s) => serverAccessible(s, ctx, protocol));
  if (!servers.length) return show(ctx, 'Belum ada server yang tersedia. Hubungi admin.', kb([backRow()]));
  const title = mode === 'b' ? 'BUAT AKUN' : 'TRIAL GRATIS';
  if (!protocol) {
    const buttons = Object.entries(PROTOCOLS).filter(([key]) => available.some((s) => serverAccessible(s, ctx, key)))
      .map(([key, item]) => btn(item.label, `${mode}:f:${key}`));
    return show(ctx, `<b>${title}</b>\n${LINE}\nPilih layanan:`, kb([...pairs(buttons), backRow('vpn')]));
  }
  const buttons = [];
  for (const s of servers) {
    let label = s.name;
    if (mode === 'b') {
      const price = await cheapestPrice(s, isReseller(ctx));
      const prefix = Number(s.pkg_count) > 1 ? 'mulai ' : '';
      const monthly = price ? 0 : await cheapestPrice(s, isReseller(ctx), 30);
      const rate = price ? `${rupiah(price)}/hari` : `${rupiah(monthly)}/30 hari`;
      label = `${s.name} - ${prefix}${rate}`;
    }
    buttons.push(btn(label, `${mode}:p:${s.id}:${protocol}`));
  }
  return show(ctx, `<b>${title}</b>\n${LINE}\nPilih server:`, kb([...buttons.map((b) => [b]), backRow(mode)]));
}

async function chooseProtocol(ctx, mode, serverId) {
  const server = await getServer(serverId);
  if (!serverAccessible(server, ctx) || (mode === 't' && Number(server.trial_enabled) !== 1)) return show(ctx, 'Server tidak tersedia.', kb([backRow(mode)]));
  const buttons = Object.keys(PROTOCOLS).filter((p) => serverAccessible(server, ctx, p)).map((p) => btn(PROTOCOLS[p].label, `${mode}:p:${server.id}:${p}`));
  const lines = [`<b>${mode === 'b' ? 'BUAT AKUN' : 'TRIAL GRATIS'}</b>`, LINE, `Server : ${escapeHtml(server.name)}`];
  if (mode === 'b') {
    const price = await cheapestPrice(server, isReseller(ctx));
    const prefix = Number(server.pkg_count) > 1 ? 'mulai ' : '';
    lines.push(`Harga  : ${ctx.admin ? 'gratis (admin)' : `${prefix}${rupiah(price)} / hari`}`);
  }
  else lines.push('Masa aktif trial: 60 menit.');
  lines.push(LINE, 'Pilih layanan:');
  return show(ctx, lines.join('\n'), kb([...pairs(buttons), backRow(mode)]));
}

const USERNAME_RE = /^[a-z][a-z0-9]{2,15}$/;
const PASSWORD_RE = /^[A-Za-z0-9]{4,20}$/;

async function askUsername(ctx, serverId, protocol) {
  const server = await getServer(serverId);
  if (!protocol || !serverAccessible(server, ctx, protocol)) return show(ctx, 'Pilihan tidak valid.', kb([backRow('b')]));
  setPending(ctx.from.id, 'buy_user', { serverId: server.id, protocol });
  return show(ctx, [
    `<b>BUAT AKUN ${escapeHtml(PROTOCOLS[protocol].label.toUpperCase())}</b>`,
    LINE,
    `Server : ${escapeHtml(server.name)}`,
    LINE,
    'Kirim username akun:',
    '- 3 sampai 16 karakter',
    '- huruf kecil dan angka, diawali huruf',
    '',
    'Ketik /batal untuk membatalkan.'
  ].join('\n'), kb([backRow('b', 'Batal')]));
}

function durationKeyboard(prefix, unit, admin, extra = '', monthly = 0) {
  const buttons = [];
  for (const days of DURATIONS) {
    const amount = days === 30 && monthly > 0 ? monthly : Number(unit) * days;
    if (admin || amount > 0) buttons.push(btn(admin ? `${days} hari` : `${days} hari - ${rupiah(amount)}`, `${prefix}${extra}${days}`));
  }
  return pairs(buttons);
}

function buyHeader(server, order) {
  const lines = [
    `<b>BUAT AKUN ${escapeHtml(PROTOCOLS[order.protocol].label.toUpperCase())}</b>`,
    LINE,
    `Server   : ${escapeHtml(server.name)}`,
    `Username : <code>${escapeHtml(order.username)}</code>`
  ];
  if (order.protocol === 'ssh') lines.push(`Password : <code>${escapeHtml(order.password)}</code>`);
  return lines;
}

// Server dengan paket limit IP: paket dipilih dulu, baru masa aktif.
async function askPackage(ctx, order) {
  const server = await getServer(order.serverId);
  if (!serverAccessible(server, ctx, order.protocol)) return show(ctx, 'Server tidak tersedia.', kb([backRow('vpn')]));
  const packages = await serverPackages(server.id);
  const reseller = isReseller(ctx);
  setPending(ctx.from.id, 'buy_pkg', order);
  const buttons = packages.map((pkg) => btn(
    ctx.admin ? limitIpText(pkg.limit_ip) : `${limitIpText(pkg.limit_ip)} - ${rupiah(unitPrice(pkg, reseller))}/hari`,
    `b:k:${pkg.id}`
  ));
  const lines = [...buyHeader(server, order), LINE, 'Pilih paket limit IP (jumlah perangkat yang boleh login bersamaan):'];
  return reply(ctx, lines.join('\n'), kb([...buttons.map((b) => [b]), backRow('h', 'Batal')]));
}

async function askDuration(ctx, order) {
  const server = await getServer(order.serverId);
  if (!serverAccessible(server, ctx, order.protocol)) return show(ctx, 'Server tidak tersedia.', kb([backRow('vpn')]));
  if (Number(server.pkg_count) > 0 && !order.packageId) return askPackage(ctx, order);
  const plan = await buyPlan(server, order.packageId, order.protocol);
  if (!plan) return show(ctx, 'Paket tidak tersedia. Ulangi dari Buat Akun.', kb([backRow()]));
  setPending(ctx.from.id, 'buy_days', order);
  const lines = buyHeader(server, order);
  if (Number(server.pkg_count) > 0) lines.push(`Paket    : ${escapeHtml(plan.label)}`);
  lines.push(LINE, 'Pilih masa aktif:');
  const send = ctx.cb ? show : reply;
  return send(ctx, lines.join('\n'), kb([...durationKeyboard('b:d:', unitPrice(plan, isReseller(ctx)), ctx.admin, '', orderPrice(plan, isReseller(ctx), 30)), backRow('vpn', 'Batal')]));
}

// Pesan "sedang diproses" menggantikan menu; kalau langkah berikutnya gagal,
// galatnya dikirim sebagai pesan (bukan notifikasi kecil yang mudah terlewat).
function progress(ctx, text) {
  ctx.progress = true;
  return show(ctx, text, kb([]));
}

async function confirmBuy(ctx, days) {
  if (!DURATIONS.includes(days)) return show(ctx, 'Pilihan masa aktif tidak valid.', kb([backRow()]));
  const item = takePending(ctx.from.id);
  if (!item || item.step !== 'buy_days') return show(ctx, 'Sesi pembelian sudah habis. Ulangi dari Buat Akun.', kb([backRow()]));
  const order = { ...item.data, days };
  const server = await getServer(order.serverId);
  if (!serverAccessible(server, ctx, order.protocol)) return show(ctx, 'Server tidak tersedia.', kb([backRow('vpn')]));
  const plan = await buyPlan(server, order.packageId, order.protocol);
  if (!plan) return show(ctx, 'Paket tidak tersedia. Ulangi dari Buat Akun.', kb([backRow()]));
  const user = await get('SELECT saldo FROM users WHERE id = ?', [Number(ctx.from.id)]);
  const amount = ctx.admin ? 0 : orderPrice(plan, isReseller(ctx), days);
  if (!ctx.admin && amount <= 0) return askDuration(ctx, order);
  const quota = quotaForDays(server, days);
  setPending(ctx.from.id, 'buy_confirm', { ...order, amount, quota, limitIp: plan.limitIp });
  const lines = [
    '<b>KONFIRMASI PEMBELIAN</b>',
    LINE,
    `Server   : ${escapeHtml(server.name)}`,
    `Layanan  : ${escapeHtml(PROTOCOLS[order.protocol].label)}`,
    `Username : <code>${escapeHtml(order.username)}</code>`,
    `Durasi   : ${days} hari`,
    `Quota    : ${quota > 0 ? `${quota} GB` : 'Unlimited'}`,
    `Limit IP : ${Number(plan.limitIp) > 0 ? plan.limitIp : 'Unlimited'}`,
    `Harga    : ${ctx.admin ? 'gratis (admin)' : orderPriceText(plan, isReseller(ctx), days)}`
  ];
  if (!ctx.admin) {
    lines.push(`Saldo    : ${rupiah(user.saldo)} -> ${rupiah(user.saldo - amount)}`);
    if (user.saldo < amount) {
      clearPending(ctx.from.id);
      lines.push(LINE, `Saldo kurang ${rupiah(amount - user.saldo)}. Silakan top up dulu.`);
      return show(ctx, lines.join('\n'), kb([[btn('Top Up Saldo', 'tu')], backRow()]));
    }
  }
  return show(ctx, lines.join('\n'), kb([[btn('Ya, Buat Akun', 'b:y'), btn('Batal', 'h', '')]]));
}

async function executeBuy(ctx) {
  const item = takePending(ctx.from.id);
  clearPending(ctx.from.id);
  if (!item || item.step !== 'buy_confirm') return show(ctx, 'Sesi pembelian sudah habis. Ulangi dari Buat Akun.', kb([backRow()]));
  const order = item.data;
  const server = await getServer(order.serverId);
  if (!serverAccessible(server, ctx, order.protocol)) return show(ctx, 'Server tidak tersedia.', kb([backRow('vpn')]));
  const plan = await buyPlan(server, order.packageId, order.protocol);
  if (!plan) return show(ctx, 'Paket tidak tersedia. Ulangi dari Buat Akun.', kb([backRow()]));
  await progress(ctx, `Membuat akun <code>${escapeHtml(order.username)}</code> di ${escapeHtml(server.name)}...`);
  if (order.amount !== (ctx.admin ? 0 : orderPrice(plan, isReseller(ctx), order.days)) ||
      order.quota !== quotaForDays(server, order.days) || order.limitIp !== plan.limitIp) {
    return show(ctx, 'Pengaturan paket berubah. Silakan pilih ulang.', kb([[btn('Buat Akun', 'b')], backRow('vpn')]));
  }
  const result = await placeOrder(ctx, { kind: 'create', server, plan, protocol: order.protocol, username: order.username, password: order.password, days: order.days });
  await sendAccountMessage(ctx.chatId, formatAccountMessage(order.protocol, result.data, { username: result.username, quota: order.quota, limitip: plan.limitIp }), kb([backRow('vpn', 'Menu VPN')]));
  await show(ctx, `Akun <code>${escapeHtml(result.username)}</code> berhasil dibuat.${result.amount > 0 ? ` Saldo terpotong ${rupiah(result.amount)}.` : ''}`, kb([]));
}

async function executeTrial(ctx, serverId, protocol) {
  if (!trialOpen(ctx)) return show(ctx, 'Trial gratis sedang tidak tersedia.', kb([backRow('vpn')]));
  const server = await getServer(serverId);
  if (!protocol || !serverAccessible(server, ctx, protocol) || Number(server.trial_enabled) !== 1) return show(ctx, 'Trial tidak tersedia di server ini.', kb([backRow('t')]));
  const uid = Number(ctx.from.id);
  const limit = ctx.admin ? 0 : Number(setting(isReseller(ctx) ? 'reseller_trial_per_day' : 'trial_per_day'));
  const requestId = await tx(async () => {
    if (restoring) throw new UserError('Database sedang dipulihkan.');
    const current = await getServer(server.id);
    if (!serverAccessible(current, ctx, protocol) || Number(current.trial_enabled) !== 1) throw new UserError('Trial tidak tersedia di server ini.');
    const dayStart = wibDayStart();
    if (limit > 0) {
      const used = await get(`SELECT
        (SELECT COUNT(*) FROM accounts WHERE user_id = ? AND trial = 1 AND created_at >= ?) +
        (SELECT COUNT(*) FROM trial_requests WHERE user_id = ? AND created_at >= ?) AS n`, [uid, dayStart, uid, dayStart]);
      if (used.n >= limit) return null;
    }
    const row = await run('INSERT INTO trial_requests (user_id, created_at, server_id, processing) VALUES (?, ?, ?, 1)', [uid, now(), server.id]);
    return row.lastID;
  });
  if (!requestId) return show(ctx, `Jatah trial hari ini sudah habis (${limit}x per hari). Coba lagi besok.`, kb([backRow('vpn')]));
  let data;
  try {
    await progress(ctx, `Membuat akun trial ${escapeHtml(PROTOCOLS[protocol].label)} di ${escapeHtml(server.name)}...`);
    data = await scApi(server, 'POST', PROTOCOLS[protocol].trial, {
      username: '', kuota: Number(setting('trial_quota_gb')), limitip: 1, telegram_user_id: uid, telegram_chat_id: Number(ctx.chatId)
    });
    const username = String((data && data.username) || '');
    if (!username) throw new UserError('Server belum mengirim detail trial. Hubungi admin untuk memeriksa akun.');
    const expiredRaw = pick(data.exp, data.expired);
    await tx(async () => {
      await run(`INSERT INTO accounts (user_id, server_id, protocol, username, expired, expired_at, trial, limit_ip, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?) ON CONFLICT(server_id, protocol, username)
        DO UPDATE SET user_id = excluded.user_id, expired = excluded.expired, expired_at = excluded.expired_at,
        trial = 1, limit_ip = 1, ip_package = NULL, paid_value = NULL, paid_from = NULL, created_at = excluded.created_at`,
      [uid, server.id, protocol, username, expiredRaw, accountExpiry(data, now() + 3600000), now()]);
      await run('DELETE FROM trial_requests WHERE id = ?', [requestId]);
    });
  } catch (err) {
    if (data !== undefined || needsMutationReview(err)) await write('UPDATE trial_requests SET processing = 0 WHERE id = ?', [requestId]);
    else await write('DELETE FROM trial_requests WHERE id = ?', [requestId]);
    throw new UserError(`Gagal membuat trial: ${err.message}`);
  }
  await sendAccountMessage(ctx.chatId, formatAccountMessage(protocol, data, { trial: true, limitip: 1 }), kb([backRow('vpn', 'Menu VPN')]));
  await show(ctx, 'Akun trial berhasil dibuat.', kb([]));
}

function accountStatus(acc) {
  if (Number(acc.trial) === 1) return Number(acc.expired_at) > now() ? 'TRIAL' : 'TRIAL HABIS';
  return Number(acc.expired_at) > now() ? 'AKTIF' : 'EXPIRED';
}

async function showMyAccounts(ctx, filter = 'all', rawPage = 0) {
  const page = Number.isSafeInteger(Number(rawPage)) ? Math.max(0, Math.min(Number(rawPage), 10000)) : 0;
  const validFilter = ['all', 'active', 'expired'].includes(filter) ? filter : 'all';
  const rows = await all(`SELECT a.*, COALESCE(s.name, 'Server dihapus') AS server_name FROM accounts a LEFT JOIN servers s ON s.id = a.server_id
    WHERE a.user_id = ? AND (? = 'all' OR (? = 'active' AND a.expired_at > ?) OR (? = 'expired' AND a.expired_at <= ?))
    ORDER BY a.expired_at DESC, a.id DESC LIMIT 11 OFFSET ?`,
  [Number(ctx.from.id), validFilter, validFilter, now(), validFilter, now(), page * 10]);
  const lines = ['<b>AKUN SAYA</b>', LINE];
  if (!rows.length) lines.push('Belum ada akun.');
  for (const acc of rows.slice(0, 10)) {
    lines.push(`<b>${escapeHtml(PROTOCOLS[acc.protocol] ? PROTOCOLS[acc.protocol].label : acc.protocol)}</b> <code>${escapeHtml(acc.username)}</code> - ${accountStatus(acc)}`);
    lines.push(`   ${escapeHtml(acc.server_name)} | exp ${escapeHtml(acc.expired || wib(acc.expired_at))}`);
  }
  const nav = [];
  if (page > 0) nav.push(btn('Sebelumnya', `acc:${validFilter}:${page - 1}`));
  if (rows.length > 10) nav.push(btn('Selanjutnya', `acc:${validFilter}:${page + 1}`));
  return show(ctx, lines.join('\n'), kb([
    [btn('Semua', 'acc:all'), btn('Aktif', 'acc:active'), btn('Expired', 'acc:expired')],
    nav.length ? nav : null, [btn('Perpanjang Akun', 'r')], backRow('vpn')
  ]));
}

async function chooseRenewAccount(ctx) {
  const rows = await all(`SELECT a.*, s.name AS server_name FROM accounts a JOIN servers s ON s.id = a.server_id
    WHERE a.user_id = ? AND a.trial = 0 AND a.expired_at > ? ORDER BY a.expired_at DESC LIMIT 20`,
  [Number(ctx.from.id), now() - 30 * VPN_DAY_MS]);
  if (!rows.length) return show(ctx, 'Belum ada akun yang bisa diperpanjang.', kb([[btn('Buat Akun', 'b')], backRow()]));
  const buttons = rows.map((acc) => btn(`${PROTOCOLS[acc.protocol] ? PROTOCOLS[acc.protocol].label : acc.protocol} ${acc.username} (${acc.server_name})`, `r:a:${acc.id}`));
  return show(ctx, `<b>PERPANJANG AKUN</b>\n${LINE}\nPilih akun:`, kb([...buttons.map((b) => [b]), backRow()]));
}

async function ownedAccount(ctx, accountId) {
  const acc = await get('SELECT * FROM accounts WHERE id = ?', [Number(accountId)]);
  if (!acc || (Number(acc.user_id) !== Number(ctx.from.id) && !ctx.admin) || Number(acc.trial) === 1) return null;
  return acc;
}

const VPN_DAY_MS = 86400000;
const accountOperation = (id) => get("SELECT id FROM account_operations WHERE account_id = ? AND state IN ('pending', 'review')", [id]);

async function ensureAccountIdle(id) {
  if (await accountOperation(id)) throw new UserError('Perubahan akun sebelumnya masih menunggu pemeriksaan admin.');
}

async function ensureNoPendingRenewal(account) {
  const row = await get(`SELECT id FROM orders WHERE user_id = ? AND server_id = ? AND protocol = ? AND username = ?
    AND kind = 'renew' AND status IN ('processing','review') LIMIT 1`,
  [account.user_id, account.server_id, account.protocol, account.username]);
  if (row) throw new UserError('Perpanjangan akun masih menunggu pemeriksaan.');
}

function accountExpiry(account, fallback = NaN) {
  if (Number.isSafeInteger(account?.expires_at) && account.expires_at > 0) return account.expires_at;
  return parseExpiry(pick(account?.date_exp, account?.exp, account?.expired), fallback);
}

async function accountValue(account, time = now(), effectiveExpiry = account.expired_at) {
  const left = Math.max(0, effectiveExpiry - time);
  if (!left) return 0;
  if (account.paid_value !== null && account.paid_from !== null) {
    const window = Number(account.expired_at) - Number(account.paid_from);
    return window > 0 ? Math.min(account.paid_value, Math.floor(account.paid_value * left / window)) : 0;
  }
  // A legacy account has no stored prepaid value. Use its recorded purchase
  // or renewal as evidence, capped to the amount actually paid for that order.
  const order = await get(`SELECT days, amount FROM orders WHERE user_id = ? AND server_id = ? AND protocol = ? AND username = ?
    AND status = 'done' AND kind IN ('create', 'renew') AND updated_at >= ?
    ORDER BY id DESC LIMIT 1`, [account.user_id, account.server_id, account.protocol, account.username, account.created_at - 5000]);
  return order && order.days > 0 ? Math.min(order.amount, Math.floor(order.amount * left / (order.days * VPN_DAY_MS))) : 0;
}

async function remoteOwnerAccounts(server, ownerId, extra = '') {
  let data;
  try {
    data = await scApi(server, 'GET', `/vps/my-accounts?telegram_user_id=${ownerId}&include_inactive=1${extra}`, undefined, 15000);
  } catch (err) {
    log(`cek akun server #${server.id} gagal:`, err.message);
    if (err.status === 401 || err.status === 403) throw new UserError('API server menolak akses bot. Hubungi admin untuk memeriksa akses VPS.');
    if (err.status === 404) throw new UserError('API pengecekan akun belum tersedia. Minta admin memeriksa versi AutoSC di VPS.');
    throw new UserError('Data akun gagal dibaca dari VPS. Coba lagi atau hubungi admin jika berulang.');
  }
  if (!data || !Array.isArray(data.accounts) || Number(data.telegram_user_id) !== Number(ownerId)) {
    throw new UserError('Server belum mendukung pengecekan akun berdasarkan pemilik.');
  }
  return data.accounts;
}

async function remoteAccount(server, account) {
  // include_usage selects a single account, including on older AutoSC APIs.
  const scope = `&include_usage=1&type=${encodeURIComponent(account.protocol)}&username=${encodeURIComponent(account.username)}`;
  const accounts = await remoteOwnerAccounts(server, account.user_id, scope);
  return accounts.find((row) => row.type === account.protocol && String(row.username).toLowerCase() === account.username.toLowerCase()) || null;
}

function accountEndpoint(action, account) {
  return `/vps/${action}${account.protocol === 'ssh' ? 'sshvpn' : account.protocol}/${encodeURIComponent(account.username)}`;
}

const VPN_ACTIONS = {
  check: 'Cek Masa Aktif', delete: 'Hapus Akun Saya', move: 'Pindah Server / Protokol', lock: 'Kunci Akun', unlock: 'Buka Kunci Akun'
};

async function vpnAccountList(ctx, action, rawPage) {
  const page = Math.max(0, Math.min(10000, Number(rawPage) || 0));
  const id = Number(ctx.from.id);
  const rows = await all(`SELECT a.*, s.name AS server_name FROM accounts a JOIN servers s ON s.id = a.server_id
    WHERE a.user_id = ? AND (? = 'check' OR (a.trial = 0 AND a.expired_at > ?))
    ORDER BY a.expired_at DESC, a.id DESC LIMIT 11 OFFSET ?`, [id, action, now(), page * 10]);
  const buttons = rows.slice(0, 10).map((a) => [btn(`${PROTOCOLS[a.protocol]?.label || a.protocol} ${a.username} · ${a.server_name}`, `vpn:${action}:a:${a.id}`)]);
  const nav = [];
  if (page > 0) nav.push(btn('Sebelumnya', `vpn:${action}:l:${page - 1}`));
  if (rows.length > 10) nav.push(btn('Selanjutnya', `vpn:${action}:l:${page + 1}`));
  if (nav.length) buttons.push(nav);
  if (action === 'check') buttons.push([btn('Cari di Server', 'vpn:lookup')]);
  return show(ctx, `<b>${VPN_ACTIONS[action].toUpperCase()}</b>\n${LINE}\n${rows.length ? 'Pilih akun Anda.' : 'Belum ada akun untuk ditampilkan.'}`, kb([...buttons, backRow('vpn')]));
}

async function lookupVpnAccount(ctx, serverId) {
  if (!serverId) {
    const servers = await sellableServers(ctx);
    return show(ctx, servers.length ? 'Pilih server akun Anda.' : 'Belum ada server yang tersedia.',
      kb([...pairs(servers.map((s) => btn(s.name, `vpn:lookup:${s.id}`))), backRow('vpn:check')]));
  }
  const server = await getServer(serverId);
  if (!serverAccessible(server, ctx)) throw new UserError('Server tidak tersedia.');
  setPending(ctx.from.id, 'vpn_lookup', { serverId: server.id });
  return show(ctx, 'Kirim username akun Anda.', kb([backRow('vpn:lookup', 'Batal')]));
}

// Tarif per hari saat pindah akun: harga harian, atau harga 30 hari dibagi 30
// kalau lebih murah atau harga harian kosong. Nilai sisa akun dihitung dari
// uang yang benar-benar dibayar, jadi pembeli paket 30 hari yang pindah ke
// server berharga sama tidak kena selisih hanya karena tarif hariannya lebih
// mahal dari tarif paket.
function moveDayPrice(plan, reseller) {
  const daily = unitPrice(plan, reseller);
  const monthly = reseller ? Number(plan?.reseller_price_30) || Number(plan?.price_30) : Number(plan?.price_30);
  const fromMonthly = monthly > 0 ? Math.floor(monthly / 30) : 0;
  if (daily > 0 && fromMonthly > 0) return Math.min(daily, fromMonthly);
  return daily || fromMonthly;
}

// Paket limit IP yang dibeli untuk akun ini (2 untuk paket 2 IP).
function accountIpTier(account, source) {
  return Number(account.ip_package ?? account.limit_ip ?? source?.limitip) || 0;
}

async function serverSlotsFull(server) {
  return Number(server.max_accounts) > 0 &&
    (await activeCount(server.id)) + (await reservedSlots(server.id)) >= Number(server.max_accounts);
}

// Paket tujuan untuk akun ini, atau alasan server itu tidak bisa dituju.
// Pindah antar server wajib ke paket limit IP yang sama: server berpaket harus
// punya paket itu, dan server tanpa paket hanya kalau limit IP bawaannya sama
// (harga dasarnya memang untuk limit itu). Ganti protokol di server yang sama
// dan pindah oleh admin tidak dikenai syarat harga dan paket.
async function moveDestination(ctx, account, source, target, protocol) {
  const sameServer = target.id === account.server_id;
  const tier = accountIpTier(account, source);
  const plan = await renewPlan(target, { ...account, protocol });
  const noPackage = { label: `tidak menjual ${limitIpText(tier)}`, problem: `Server tujuan tidak menjual paket ${limitIpText(tier)}. Pilih server lain.` };
  if (!plan) return noPackage;
  if (!sameServer && await serverSlotsFull(target)) {
    return { label: 'penuh', problem: 'Slot server tujuan sudah penuh. Pilih server lain.' };
  }
  if (!sameServer && !ctx.admin) {
    if (!plan.packageId && (Number(target.pkg_count) > 0 || (Number(target.limit_ip) || 0) !== tier)) return noPackage;
    if (!moveDayPrice(plan, isReseller(ctx))) {
      return { label: 'harga belum diatur', problem: 'Belum ada harga untuk paket akun ini di server tujuan.' };
    }
  }
  const pkg = plan.packageId && await get('SELECT * FROM server_packages WHERE id = ?', [plan.packageId]);
  const targetPlan = pkg ? await planFromPackage(pkg, protocol) : planFromServer(target, account.limit_ip ?? source.limitip);
  return { label: '', problem: '', plan: targetPlan };
}

// Rincian hitungan di layar konfirmasi pindah.
function moveQuoteLines(quote, targetName) {
  const lines = [
    `Tujuan: ${escapeHtml(targetName)} · ${PROTOCOLS[quote.protocol].label}`,
    `Limit IP: ${limitIpText(quote.limitIp)}${quote.ipPackage != null && Number(quote.ipPackage) !== Number(quote.limitIp) ? ` (paket ${limitIpText(quote.ipPackage)})` : ''}`,
    `Sisa masa aktif: ${quote.days} hari (tanggal habis tetap)`,
    `Nilai sisa akun: ${rupiah(quote.sourceValue)}`
  ];
  lines.push(quote.priced
    ? `Harga tujuan: ${rupiah(quote.price)}/hari x ${quote.days} hari = ${rupiah(quote.value)}`
    : 'Biaya pindah: gratis');
  return lines;
}

async function moveTarget(ctx, account, source, serverId, protocol) {
  const target = await getServer(serverId);
  if (!protocol || !serverAccessible(target, ctx, protocol) ||
      (Number(account.server_id) === target.id && account.protocol === protocol)) throw new UserError('Tujuan pindah tidak tersedia.');
  const result = await moveDestination(ctx, account, source, target, protocol);
  if (result.problem) throw new UserError(result.problem);
  return { target, plan: result.plan };
}

async function ensureMoveDestinationIdle(account, serverId, protocol) {
  const existing = await get(`SELECT a.id FROM accounts a
    WHERE a.server_id = ? AND a.protocol = ? AND a.username = ? COLLATE NOCASE AND a.id <> ?
      AND (a.expired_at > ? OR EXISTS (SELECT 1 FROM account_operations o
        WHERE o.account_id = a.id AND o.state IN ('pending', 'review')))
    UNION ALL
    SELECT id FROM orders WHERE server_id = ? AND protocol = ? AND username = ? COLLATE NOCASE
      AND status IN ('processing', 'review') LIMIT 1`,
  [serverId, protocol, account.username, account.id, now(), serverId, protocol, account.username]);
  if (existing) throw new UserError('Nama akun masih aktif atau sedang diproses di tujuan. Pilih server atau protokol lain.');
}

async function accountChangeQuote(ctx, action, account, source, serverId, protocol, time = now()) {
  const sourceExpiry = accountExpiry(source);
  // Older Bot Panel versions recorded VPS-local dates as WIB.
  const storedExpiry = account.expired === source.date_exp ? sourceExpiry : account.expired_at;
  const effectiveExpiry = Math.min(sourceExpiry, storedExpiry);
  const days = Math.floor((effectiveExpiry - now()) / VPN_DAY_MS);
  if (!Number.isFinite(days) || days < 2) throw new UserError('Minimal sisa masa aktif 2 hari.');
  if (action === 'delete' && !ctx.admin && !isReseller(ctx) && now() - account.created_at < VPN_DAY_MS) {
    throw new UserError('Akun harus berusia minimal 24 jam sebelum bisa dihapus.');
  }
  const credit = await accountValue({ ...account, expired_at: storedExpiry }, time, effectiveExpiry);
  const sourceTerms = { sourceExpiry, sourceStatus: source.status, expiredAt: effectiveExpiry,
    paidValue: account.paid_value, paidFrom: account.paid_from };
  if (action === 'delete') return { ...sourceTerms, debit: 0, credit };
  const { target, plan } = await moveTarget(ctx, account, source, serverId, protocol);
  await ensureMoveDestinationIdle(account, target.id, protocol);
  if (await remoteAccount(target, { ...account, protocol })) throw new UserError('Nama akun sudah tersedia di tujuan. Pilih server atau protokol lain.');
  const pricedMove = !ctx.admin && target.id !== account.server_id;
  const price = pricedMove ? moveDayPrice(plan, isReseller(ctx)) : 0;
  const value = pricedMove ? price * days : credit;
  let quota = quotaForDays(target, days);
  if (Number(source.quota) > 0) {
    if (!Number.isFinite(source.used_bytes)) throw new UserError('Update AutoSC sumber agar sisa kuota bisa diverifikasi sebelum pindah.');
    const remainingQuota = Math.floor(source.quota - source.used_bytes / (1024 ** 3));
    if (remainingQuota < 1) throw new UserError('Sisa kuota kurang dari 1 GB. Pindah akun belum tersedia.');
    quota = quota > 0 ? Math.min(quota, remainingQuota) : remainingQuota;
  }
  return {
    ...sourceTerms, serverId: target.id, protocol, username: account.username, limitIp: plan.limitIp, ipPackage: plan.ipPackage,
    quota, price, value, days, sourceValue: credit, priced: pricedMove,
    debit: Math.max(0, value - credit), credit: Math.max(0, credit - value)
  };
}

async function finalizeAccountChange(operation, account, quote, succeeded, destination) {
  return tx(async () => {
    const result = await run("UPDATE account_operations SET state = ? WHERE id = ? AND state IN ('pending','review')", [succeeded ? 'done' : 'cancelled', operation.id]);
    if (!result.changes) return;
    if (succeeded && operation.kind === 'delete') await run('DELETE FROM accounts WHERE id = ? AND user_id = ?', [account.id, account.user_id]);
    if (succeeded && operation.kind === 'move') {
      await ensureMoveDestinationIdle(account, quote.serverId, quote.protocol);
      await run(`DELETE FROM accounts WHERE server_id = ? AND protocol = ? AND username = ? COLLATE NOCASE
        AND id <> ? AND COALESCE(expired_at, 0) <= ?`, [quote.serverId, quote.protocol, account.username, account.id, now()]);
      await run(`UPDATE accounts SET server_id = ?, protocol = ?, expired = ?, expired_at = ?,
        limit_ip = ?, ip_package = ?, paid_value = ?, paid_from = ? WHERE id = ? AND user_id = ?`,
      [quote.serverId, quote.protocol, destination.date_exp, accountExpiry(destination), quote.limitIp, quote.ipPackage,
        quote.value, now(), account.id, account.user_id]);
    }
    const refund = succeeded ? quote.credit : quote.debit;
    if (refund > 0) await applyBalance(account.user_id, refund, succeeded ? 'account_credit' : 'account_refund', `vpn:${operation.id}`, 'Penyesuaian saldo akun VPN');
  });
}

function verifiedDestination(destination, quote) {
  return destination && String(destination.status).trim().toUpperCase() === 'AKTIF' &&
    Math.abs(accountExpiry(destination) - quote.expiredAt) <= 120000 &&
    destination.limitip != null && destination.quota != null &&
    Number(destination.limitip) === Number(quote.limitIp) && Number(destination.quota) === Number(quote.quota);
}

function moveCredentials(data, quote) {
  const secret = quote.protocol === 'ssh' ? data?.password : pick(data?.uuid, data?.password);
  return typeof data?.username === 'string' && data.username.toLowerCase() === quote.username.toLowerCase() &&
    Boolean(data.hostname && secret && (quote.protocol === 'ssh' || data.link?.tls || data.link?.none));
}

async function deleteSourceAccount(source, account, quote, onDeleted = () => {}) {
  const row = await remoteAccount(source, account);
  if (!row || (quote.sourceExpiry !== undefined && accountExpiry(row) !== quote.sourceExpiry) ||
      (quote.sourceStatus !== undefined && row.status !== quote.sourceStatus)) throw new Error('Akun sumber berubah sebelum dihapus.');
  await scApi(source, 'DELETE', accountEndpoint('delete', account), undefined, 60000, account.user_id);
  onDeleted();
  if (await remoteAccount(source, account)) throw new Error('Akun sumber masih terdaftar di server.');
}

async function executeAccountChange(ctx, action, account, source, quote) {
  const operation = await tx(async () => {
    if (restoring) throw new UserError('Database sedang dipulihkan.');
    await ensureAccountIdle(account.id);
    await ensureNoPendingRenewal(account);
    const current = await get('SELECT * FROM accounts WHERE id = ?', [account.id]);
    if (!current || current.user_id !== account.user_id || current.server_id !== account.server_id ||
        current.protocol !== account.protocol || current.expired_at !== account.expired_at ||
        current.paid_value !== account.paid_value || current.paid_from !== account.paid_from) throw new UserError('Akun berubah. Buka ulang konfirmasi.');
    if (action === 'move') {
      const target = await getServer(quote.serverId);
      if (!target || !serverAccessible(target, ctx, quote.protocol)) throw new UserError('Server tujuan tidak tersedia.');
      await ensureMoveDestinationIdle(account, target.id, quote.protocol);
      if (target.id !== account.server_id && target.max_accounts > 0 &&
          (await activeCount(target.id)) + (await reservedSlots(target.id)) >= target.max_accounts) throw new UserError('Slot server tujuan penuh.');
    }
    const row = await run("INSERT INTO account_operations(account_id, user_id, kind, state, data, created_at) VALUES (?, ?, ?, 'pending', ?, ?)",
      [account.id, account.user_id, action, JSON.stringify(quote), now()]);
    if (quote.debit > 0) await applyBalance(account.user_id, -quote.debit, 'account_move', `vpn:${row.lastID}`, 'Selisih harga pindah akun VPN');
    return { id: row.lastID, kind: action };
  });
  let created = false;
  let deleted = false;
  let data;
  let destination;
  try {
    if (action === 'move') {
      const target = await getServer(quote.serverId);
      const password = crypto.randomBytes(8).toString('hex');
      data = await scApi(target, 'POST', PROTOCOLS[quote.protocol].create, {
        username: quote.username, ...(quote.protocol === 'ssh' ? { password } : {}),
        expired: (quote.expiredAt - now()) / VPN_DAY_MS, kuota: quote.quota, limitip: quote.limitIp,
        telegram_user_id: account.user_id, telegram_chat_id: Number(ctx.chatId)
      });
      created = true;
      destination = await remoteAccount(target, { ...account, protocol: quote.protocol });
      if (!verifiedDestination(destination, quote) || !moveCredentials(data, quote)) {
        throw new Error('Akun tujuan atau detail koneksinya belum terverifikasi.');
      }
    }
    await deleteSourceAccount(source, account, quote, () => { deleted = true; });
    await finalizeAccountChange(operation, account, quote, true, destination);
  } catch (err) {
    if (!created && !deleted && !needsMutationReview(err)) {
      await finalizeAccountChange(operation, account, quote, false);
      throw new UserError(`Perubahan gagal: ${err.message}`);
    }
    await write("UPDATE account_operations SET state = 'review', note = ? WHERE id = ?", [String(err.message).slice(0, 200), operation.id]);
    await notifyAdmins(`<b>OPERASI VPN PERLU DICEK</b>\n#${operation.id} · ${VPN_ACTIONS[action]} · <code>${escapeHtml(account.username)}</code>\nBuka Menu Admin > Operasi VPN.`);
    throw new UserError(`Operasi #${operation.id} perlu diperiksa admin. Jangan ulangi sebelum ada konfirmasi.`);
  }
  if (data) await sendAccountMessage(ctx.chatId, formatAccountMessage(quote.protocol, data, { quota: quote.quota, limitip: quote.limitIp }), kb([backRow('vpn', 'Menu VPN')]));
  return show(ctx, `${action === 'move' ? 'Akun berhasil dipindah.' : 'Akun berhasil dihapus.'}${quote.credit ? ` Masuk ke saldo: ${rupiah(quote.credit)}.` : ''}`, kb([backRow('vpn')]));
}

async function handleVpnAccount(ctx, parts) {
  const [, action, step, id, targetId, protocol] = parts;
  if (!Object.hasOwn(VPN_ACTIONS, action)) return showVpn(ctx);
  if (['lock', 'unlock'].includes(action) && !ctx.admin && !isReseller(ctx)) return answer(ctx, 'Khusus reseller.', true);
  if (!step || step === 'l') return vpnAccountList(ctx, action, id);
  const account = await get('SELECT * FROM accounts WHERE id = ? AND user_id = ?', [Number(id), Number(ctx.from.id)]);
  if (!account || !Object.hasOwn(PROTOCOLS, account.protocol) || (account.trial && action !== 'check')) throw new UserError('Akun tidak ditemukan.');
  const server = await getServer(account.server_id);
  if (!server) throw new UserError('Server akun tidak ditemukan.');
  const source = await remoteAccount(server, account);
  if (!source) throw new UserError('Akun sudah tidak tersedia di server.');
  if (action === 'check') {
    const remaining = Math.max(0, Math.ceil((accountExpiry(source, account.expired_at) - now()) / VPN_DAY_MS));
    return show(ctx, [
      '<b>MASA AKTIF AKUN</b>', LINE,
      `Akun: <code>${escapeHtml(account.username)}</code> · ${PROTOCOLS[account.protocol].label}`,
      `Server: ${escapeHtml(server.name)}`,
      `Status: ${escapeHtml(source.status || '-')}`,
      `Expired: ${escapeHtml(source.date_exp || '-')}`,
      `Sisa: ${remaining} hari`
    ].join('\n'), kb([backRow('vpn:check')]));
  }
  await ensureAccountIdle(account.id);
  if (['lock', 'unlock'].includes(action)) {
    if (step !== 'a') return vpnAccountList(ctx, action, 0);
    await scApi(server, 'PATCH', accountEndpoint(action, account), {}, 60000, account.user_id);
    return show(ctx, action === 'lock' ? 'Akun berhasil dikunci.' : 'Kunci akun dibuka.', kb([backRow('vpn')]));
  }
  if (step === 'a' && action === 'move') {
    const servers = await sellableServers(ctx);
    const buttons = [];
    const blocked = [];
    for (const target of servers) {
      const protocols = Object.keys(PROTOCOLS).filter((p) => serverAccessible(target, ctx, p) &&
        !(target.id === account.server_id && p === account.protocol));
      if (!protocols.length) continue;
      // Slot, paket limit IP, dan harga tidak bergantung pada protokol.
      const check = await moveDestination(ctx, account, source, target, protocols[0]);
      if (check.problem) {
        blocked.push(`${escapeHtml(target.name)} (${check.label})`);
        continue;
      }
      for (const p of protocols) buttons.push(btn(`${target.name} · ${PROTOCOLS[p].label}`, `vpn:move:q:${id}:${target.id}:${p}`));
    }
    const lines = [
      buttons.length ? 'Pilih server dan protokol tujuan.' : 'Belum ada tujuan yang tersedia.',
      `Paket akun: ${limitIpText(accountIpTier(account, source))}. Pindah server hanya ke paket limit IP yang sama.`
    ];
    if (blocked.length) lines.push(`Tidak bisa dituju: ${blocked.join(', ')}.`);
    return show(ctx, lines.join('\n'), kb([...pairs(buttons), backRow('vpn:move')]));
  }
  if (!(step === 'y' || (action === 'delete' ? step === 'a' : step === 'q'))) return showVpn(ctx);
  if (action === 'move' && String(source.status).toUpperCase() !== 'AKTIF') throw new UserError('Akun harus aktif sebelum dipindahkan.');
  const uid = Number(ctx.from.id);
  if (step !== 'y') {
    const quotedAt = now();
    const quote = await accountChangeQuote(ctx, action, account, source, targetId, protocol, quotedAt);
    const callback = `vpn:${action}:y:${id}${action === 'move' ? `:${targetId}:${protocol}` : ''}`;
    setPending(uid, 'vpn_confirm', { callback, quote, quotedAt });
    return show(ctx, [
      `<b>${action === 'move' ? 'KONFIRMASI PINDAH' : 'KONFIRMASI HAPUS'}</b>`, LINE,
      `Akun: <code>${escapeHtml(account.username)}</code> · ${escapeHtml(server.name)}`,
      ...(action === 'move' ? moveQuoteLines(quote, (await getServer(quote.serverId)).name) : ['Akun akan dihapus dari server.']),
      `Potong saldo: ${rupiah(quote.debit)} · Kembali ke saldo: ${rupiah(quote.credit)}`
    ].join('\n'), kb([[btn(action === 'move' ? 'Ya, Pindah Akun' : 'Ya, Hapus Akun', callback, action === 'move' ? 'success' : 'danger')], backRow('vpn', 'Batal')]));
  }
  const pending = takePending(uid);
  clearPending(uid);
  if (pending?.step !== 'vpn_confirm' || pending.data.callback !== ctx.cb.data) throw new UserError('Konfirmasi sudah habis. Pilih akun lagi.');
  const snapshot = pending.data.quote;
  const quote = await accountChangeQuote(ctx, action, account, source, targetId, protocol, pending.data.quotedAt);
  if (Object.keys(snapshot).some((key) => snapshot[key] !== quote[key])) {
    return show(ctx, 'Sisa masa aktif atau pengaturan berubah. Buka ulang konfirmasi.', kb([backRow(`vpn:${action}`)]));
  }
  return executeAccountChange(ctx, action, account, server, quote);
}

async function showVpnOperations(ctx, id) {
  const rows = await all(`SELECT o.*, a.username, s.name AS server_name FROM account_operations o
    LEFT JOIN accounts a ON a.id = o.account_id LEFT JOIN servers s ON s.id = a.server_id
    WHERE o.state = 'review' ${id ? 'AND o.id = ?' : ''} ORDER BY o.id LIMIT 15`, id ? [id] : []);
  const lines = ['<b>OPERASI VPN</b>', LINE];
  const buttons = [];
  for (const row of rows) {
    lines.push(`#${row.id} ${VPN_ACTIONS[row.kind]} · ${escapeHtml(row.username || '-')} · ${escapeHtml(row.server_name || '-')}`);
    if (id) lines.push(escapeHtml(row.note || 'Bot terhenti saat operasi berlangsung.'));
    buttons.push([btn(id ? 'Cek dan Selesaikan' : `Lihat #${row.id}`, id ? `a:vpnop:${row.id}:check` : `a:vpnop:${row.id}`)]);
  }
  if (!rows.length) lines.push('Belum ada operasi yang perlu dicek.');
  return show(ctx, lines.join('\n'), kb([...buttons, backRow(id ? 'a:vpnop' : 'a')]));
}

async function resolveVpnOperation(ctx, id) {
  const operation = await get("SELECT * FROM account_operations WHERE id = ? AND state = 'review'", [id]);
  if (!operation) return showVpnOperations(ctx);
  if (now() - operation.created_at < 180000) throw new UserError('Tunggu 3 menit untuk memastikan request lama selesai di server.');
  const claimed = await tx(async () => {
    if (restoring) throw new UserError('Database sedang dipulihkan.');
    return run("UPDATE account_operations SET state = 'pending' WHERE id = ? AND state = 'review'", [id]);
  });
  if (!claimed.changes) return showVpnOperations(ctx);
  try {
    const account = await get('SELECT * FROM accounts WHERE id = ? AND user_id = ?', [operation.account_id, operation.user_id]);
    if (!account) throw new UserError('Catatan sumber tidak ditemukan.');
    const server = await getServer(account.server_id);
    if (!server) throw new UserError('Server sumber tidak ditemukan.');
    const source = await remoteAccount(server, account);
    const quote = JSON.parse(operation.data);
    if (operation.kind === 'delete') {
      await finalizeAccountChange(operation, account, quote, !source);
    } else {
      const target = await getServer(quote.serverId);
      if (!target) throw new UserError('Server tujuan tidak ditemukan.');
      const destination = await remoteAccount(target, { ...account, protocol: quote.protocol, username: quote.username });
      if (source && !destination) {
        await finalizeAccountChange(operation, account, quote, false);
      } else if (verifiedDestination(destination, quote)) {
        const detail = await scApi(target, 'GET',
          `/vps/account-detail/${quote.protocol}/${encodeURIComponent(quote.username)}?telegram_user_id=${account.user_id}`, undefined, 15000).catch(() => null);
        const hasCredentials = moveCredentials(detail, quote);
        if (source) {
          if (!hasCredentials || quote.sourceExpiry === undefined) throw new UserError('Periksa akun sumber dan detail koneksi tujuan secara manual.');
          await deleteSourceAccount(server, account, quote);
        }
        await finalizeAccountChange(operation, account, quote, true, destination);
        if (hasCredentials) await sendAccountMessage(account.user_id, formatAccountMessage(quote.protocol, detail, { quota: quote.quota, limitip: quote.limitIp }), kb([backRow('vpn', 'Menu VPN')])).catch(() => {});
      } else {
        throw new UserError('Periksa akun sumber dan tujuan di server terlebih dahulu. Selesaikan pemindahan atau batalkan akun tujuan, lalu cek lagi.');
      }
    }
  } catch (err) {
    await write("UPDATE account_operations SET state = 'review', note = ? WHERE id = ? AND state = 'pending'", [String(err.message).slice(0, 200), id]);
    if (err instanceof UserError) throw err;
    throw new UserError('Operasi belum bisa diverifikasi. Periksa catatan operasi sebelum mencoba lagi.');
  }
  return showVpnOperations(ctx);
}

async function chooseRenewDays(ctx, accountId) {
  const acc = await ownedAccount(ctx, accountId);
  if (!acc) return show(ctx, 'Akun tidak ditemukan.', kb([backRow('r')]));
  const server = await getServer(acc.server_id);
  if (!serverUsable(server, ctx.admin)) return show(ctx, 'Server akun ini sedang tidak menerima perpanjangan.', kb([backRow('r')]));
  const plan = await renewPlan(server, acc);
  if (!plan && !ctx.admin) return show(ctx, 'Paket limit IP akun ini sudah tidak dijual. Hubungi admin.', kb([backRow('r')]));
  const usePlan = plan || planFromServer(server, acc.limit_ip);
  return show(ctx, [
    '<b>PERPANJANG AKUN</b>',
    LINE,
    `Akun     : ${escapeHtml(PROTOCOLS[acc.protocol].label)} <code>${escapeHtml(acc.username)}</code>`,
    `Server   : ${escapeHtml(server.name)}`,
    `Limit IP : ${Number(usePlan.limitIp) > 0 ? usePlan.limitIp : 'Unlimited'}`,
    `Exp      : ${escapeHtml(acc.expired || wib(acc.expired_at))}`,
    LINE,
    'Pilih tambahan masa aktif:'
  ].join('\n'), kb([...durationKeyboard('r:d:', unitPrice(usePlan, isReseller(ctx)), ctx.admin, `${acc.id}:`, orderPrice(usePlan, isReseller(ctx), 30)), backRow('r')]));
}

async function confirmRenew(ctx, accountId, days) {
  const acc = await ownedAccount(ctx, accountId);
  if (!acc) return show(ctx, 'Akun tidak ditemukan.', kb([backRow('r')]));
  const server = await getServer(acc.server_id);
  if (!serverUsable(server, ctx.admin)) return show(ctx, 'Server akun ini sedang tidak menerima perpanjangan.', kb([backRow('r')]));
  const plan = await renewPlan(server, acc);
  if (!plan && !ctx.admin) return show(ctx, 'Paket limit IP akun ini sudah tidak dijual. Hubungi admin.', kb([backRow('r')]));
  const usePlan = plan || planFromServer(server, acc.limit_ip);
  const user = await get('SELECT saldo FROM users WHERE id = ?', [Number(ctx.from.id)]);
  const amount = ctx.admin ? 0 : orderPrice(usePlan, isReseller(ctx), days);
  if (!ctx.admin && amount <= 0) return chooseRenewDays(ctx, accountId);
  const lines = [
    '<b>KONFIRMASI PERPANJANGAN</b>',
    LINE,
    `Akun     : ${escapeHtml(PROTOCOLS[acc.protocol].label)} <code>${escapeHtml(acc.username)}</code>`,
    `Server   : ${escapeHtml(server.name)}`,
    `Limit IP : ${Number(usePlan.limitIp) > 0 ? usePlan.limitIp : 'Unlimited'}`,
    `Tambah   : ${days} hari`,
    `Harga    : ${ctx.admin ? 'gratis (admin)' : orderPriceText(usePlan, isReseller(ctx), days)}`
  ];
  if (!ctx.admin) {
    lines.push(`Saldo    : ${rupiah(user.saldo)} -> ${rupiah(user.saldo - amount)}`);
    if (user.saldo < amount) {
      lines.push(LINE, `Saldo kurang ${rupiah(amount - user.saldo)}. Silakan top up dulu.`);
      return show(ctx, lines.join('\n'), kb([[btn('Top Up Saldo', 'tu')], backRow('r')]));
    }
  }
  // Tombol konfirmasi hanya berlaku sekali: klik ganda tidak memotong saldo dua kali.
  setPending(ctx.from.id, 'renew_confirm', { accountId: acc.id, days, amount, quota: quotaForDays(server, days) });
  return show(ctx, lines.join('\n'), kb([[btn('Ya, Perpanjang', `r:y:${acc.id}:${days}`), btn('Batal', 'r', '')]]));
}

async function executeRenew(ctx, accountId, days) {
  const item = takePending(ctx.from.id);
  clearPending(ctx.from.id);
  if (!item || item.step !== 'renew_confirm' || Number(item.data.accountId) !== Number(accountId) || Number(item.data.days) !== Number(days)) {
    return show(ctx, 'Sesi perpanjangan sudah habis. Ulangi dari Perpanjang Akun.', kb([backRow('r')]));
  }
  const acc = await ownedAccount(ctx, accountId);
  if (!acc) return show(ctx, 'Akun tidak ditemukan.', kb([backRow('r')]));
  const server = await getServer(acc.server_id);
  if (!serverUsable(server, ctx.admin)) return show(ctx, 'Server akun ini sedang tidak menerima perpanjangan.', kb([backRow('r')]));
  const plan = (await renewPlan(server, acc)) || (ctx.admin ? planFromServer(server, acc.limit_ip) : null);
  if (!plan) return show(ctx, 'Paket limit IP akun ini sudah tidak dijual. Hubungi admin.', kb([backRow('r')]));
  if (item.data.amount !== (ctx.admin ? 0 : orderPrice(plan, isReseller(ctx), days)) || item.data.quota !== quotaForDays(server, days)) {
    return show(ctx, 'Pengaturan paket berubah. Silakan pilih ulang.', kb([backRow('r')]));
  }
  await progress(ctx, `Memperpanjang <code>${escapeHtml(acc.username)}</code>...`);
  const result = await placeOrder(ctx, { kind: 'renew', server, plan, protocol: acc.protocol, username: acc.username, days, account: acc });
  await show(ctx, [
    '<b>PERPANJANGAN BERHASIL</b>',
    LINE,
    `Akun      : ${escapeHtml(PROTOCOLS[acc.protocol].label)} <code>${escapeHtml(acc.username)}</code>`,
    `Server    : ${escapeHtml(server.name)}`,
    `Expired   : ${escapeHtml(result.expiredRaw || '-')}`,
    `Terpotong : ${rupiah(result.amount)}`
  ].join('\n'), kb([backRow('h', 'Menu Utama')]));
}

async function showTopup(ctx) {
  const gateways = enabledGateways();
  if (!gateways.length) {
    const contact = setting('contact');
    return show(ctx, `<b>TOP UP SALDO</b>\n${LINE}\nTop up otomatis belum aktif.${contact ? ` Hubungi admin: ${escapeHtml(contact)}` : ' Hubungi admin.'}`, kb([backRow()]));
  }
  const min = Number(setting('topup_min')) || 10000;
  const max = Number(setting('topup_max')) || 1000000;
  const presets = TOPUP_PRESETS.filter((n) => n >= min && n <= max);
  const buttons = presets.map((n) => btn(rupiah(n), `tu:a:${n}`));
  return show(ctx, [
    '<b>TOP UP SALDO</b>',
    LINE,
    `Metode  : ${gateways.map((gw) => GATEWAYS[gw].label).join(', ')} (QRIS)`,
    `Minimal : ${rupiah(min)}`,
    `Maksimal: ${rupiah(max)}`,
    LINE,
    ...(resellerRules().topup && !isReseller(ctx) ? [`Top up minimal ${rupiah(resellerRules().topup)} sekaligus: otomatis jadi reseller dengan harga lebih murah.`, LINE] : []),
    'Pilih nominal:'
  ].join('\n'), kb([...pairs(buttons), [btn('Nominal Lain', 'tu:o')], backRow()]));
}

async function chooseGateway(ctx, amount) {
  const gateways = enabledGateways();
  if (!gateways.length) return showTopup(ctx);
  const min = Number(setting('topup_min')) || 10000;
  const max = Number(setting('topup_max')) || 1000000;
  if (!Number.isFinite(amount) || amount < min || amount > max) {
    throw new UserError(`Nominal top up harus antara ${rupiah(min)} dan ${rupiah(max)}.`);
  }
  if (gateways.length === 1) return startTopup(ctx, amount, gateways[0]);
  return show(ctx, `<b>TOP UP ${rupiah(amount)}</b>\n${LINE}\nPilih metode pembayaran:`,
    kb([gateways.map((gw) => btn(`Bayar ${GATEWAYS[gw].label}`, `tu:g:${gw}:${amount}`)), backRow('tu')]));
}

async function showHistory(ctx) {
  const rows = await all('SELECT * FROM ledger WHERE user_id = ? ORDER BY id DESC LIMIT 15', [Number(ctx.from.id)]);
  const labels = { topup: 'Top up', buy: 'Beli akun', renew: 'Perpanjang', refund: 'Refund', admin: 'Admin' };
  const lines = ['<b>RIWAYAT SALDO</b>', LINE];
  if (!rows.length) lines.push('Belum ada transaksi.');
  for (const r of rows) {
    lines.push(`${wib(r.created_at).slice(0, 16)} ${labels[r.kind] || r.kind} ${r.delta > 0 ? '+' : ''}${rupiah(r.delta)}`);
    if (r.note) lines.push(`   ${escapeHtml(r.note)}`);
  }
  return show(ctx, lines.join('\n'), kb([backRow()]));
}

// ── Menu admin ──────────────────────────────────────────────────────────────

async function showAdmin(ctx) {
  clearPending(ctx.from.id);
  const day = wibDayStart();
  const s = await get(
    `SELECT (SELECT COUNT(*) FROM users) AS users,
            (SELECT COALESCE(SUM(saldo), 0) FROM users) AS saldo,
            (SELECT COUNT(*) FROM servers) AS servers,
            (SELECT COUNT(*) FROM servers s WHERE s.enabled = 1 AND ${SELLABLE_SQL}) AS live,
            (SELECT COUNT(*) FROM users WHERE reseller = 1) AS resellers,
            (SELECT COALESCE(SUM(delta), 0) FROM ledger WHERE kind = 'topup' AND created_at >= ?) AS topup,
            (SELECT COUNT(*) FROM ledger WHERE kind = 'topup' AND created_at >= ?) AS topup_n,
            (SELECT COALESCE(-SUM(delta), 0) FROM ledger WHERE kind IN ('buy', 'renew', 'refund') AND created_at >= ?) AS sales,
            (SELECT COUNT(*) FROM orders WHERE status = 'done' AND created_at >= ?) AS sales_n,
            (SELECT COUNT(*) FROM orders WHERE status = 'review') AS review`,
    [day, day, day, day]
  );
  const text = [
    '<b>MENU ADMIN</b>',
    LINE,
    `Pengguna       : ${s.users} (reseller ${s.resellers})`,
    `Saldo beredar  : ${rupiah(s.saldo)}`,
    `Server         : ${s.servers} (dijual ${s.live})`,
    `Top up hari ini: ${rupiah(s.topup)} (${s.topup_n}x)`,
    `Jual hari ini  : ${rupiah(s.sales)} (${s.sales_n} pesanan)`,
    `Perlu dicek    : ${s.review} pesanan`,
    LINE,
    `Payment        : ${enabledGateways().map((gw) => GATEWAYS[gw].label).join(', ') || 'belum aktif'}`
  ].join('\n');
  return show(ctx, text, kb([
    [btn('Kelola Server', 'a:sv'), btn('Kelola Pengguna', 'a:u')],
    [btn('Kelola Reseller', 'a:rs'), btn('Payment Gateway', 'a:pg')],
    [btn('Pengaturan Bot', 'a:cfg'), btn('Broadcast', 'a:bc')],
    [btn('Pengaturan Trial VPN', 'a:trial')],
    [btn('Backup & Restore', 'a:bk'), btn(`Pesanan Bermasalah (${s.review})`, 'a:or')],
    [btn('Operasi VPN', 'a:vpnop')],
    backRow('h', 'Menu Utama')
  ]));
}

async function showAdminServers(ctx) {
  clearPending(ctx.from.id);
  const servers = await all(`${SERVER_SELECT} ORDER BY s.local DESC, s.id`);
  const lines = ['<b>KELOLA SERVER</b>', LINE];
  for (const s of servers) {
    const state = Number(s.enabled) !== 1 ? 'NONAKTIF' : (s.sales_paused ? 'PENUH' : (serverUsable(s, false) ? 'DIJUAL' : 'HARGA KOSONG'));
    lines.push(`#${s.id} <b>${escapeHtml(s.name)}</b>${Number(s.local) === 1 ? ' (server ini)' : ''} - ${state}`);
    lines.push(`   ${escapeHtml(s.domain)} | ${Number(s.pkg_count) > 0 ? `${s.pkg_count} paket limit IP` : `${rupiah(s.price_day)}/hari`}`);
  }
  lines.push(LINE, 'Server baru didaftarkan dengan domain + Auth Token SC-nya (menu Tools > Informasi Key Script di VPS itu).');
  const buttons = servers.map((s) => btn(`#${s.id} ${s.name}`, `a:sv:${s.id}`));
  return show(ctx, lines.join('\n'), kb([
    ...pairs(buttons), [btn('Tambah Server', 'a:sva')],
    [btn('Tambah Server User', 'a:sva:user'), btn('Tambah Server Reseller', 'a:sva:reseller')], backRow('a')
  ]));
}

async function showAdminServer(ctx, id) {
  clearPending(ctx.from.id);
  const s = await getServer(id);
  if (!s) return show(ctx, 'Server tidak ditemukan.', kb([backRow('a:sv')]));
  const used = await activeCount(s.id);
  const local = Number(s.local) === 1;
  const text = [
    `<b>SERVER #${s.id}</b>${local ? ' (server ini)' : ''}`,
    LINE,
    `Nama      : ${escapeHtml(s.name)}`,
    `Domain    : ${escapeHtml(s.domain)}`,
    `Token     : ${local ? 'otomatis (lokal)' : escapeHtml(maskSecret(s.token))}`,
    `Harga     : ${rupiah(s.price_day)} / hari${Number(s.pkg_count) > 0 ? ' (tidak dipakai, server ini dijual per paket)' : ''}`,
    `Reseller  : ${Number(s.reseller_price_day) > 0 ? `${rupiah(s.reseller_price_day)} / hari` : 'sama dengan harga normal'}`,
    `Kuota     : ${Number(s.quota_gb) > 0 ? `${s.quota_gb} GB${s.quota_daily ? '/hari' : ' per pembelian'}` : 'Unlimited'}`,
    `Limit IP  : ${Number(s.pkg_count) > 0 ? 'mengikuti paket' : (Number(s.limit_ip) > 0 ? s.limit_ip : 'Unlimited')}`,
    `Paket IP  : ${Number(s.pkg_count) > 0 ? `${s.pkg_count} paket` : 'belum ada (pakai harga dan limit IP di atas)'}`,
    `Maks akun : ${Number(s.max_accounts) > 0 ? `${s.max_accounts} (terpakai ${used})` : `tanpa batas (terpakai ${used})`}`,
    `Bandwidth : ${s.bandwidth_limit_gb ? `${s.bandwidth_limit_gb} GB/bulan` : 'tanpa batas pemantauan'}`,
    `Akses     : ${{ all: 'Semua pengguna', user: 'User biasa', reseller: 'Reseller' }[s.audience]}`,
    `Protokol  : ${escapeHtml(s.protocols || '-')}`,
    `Trial     : ${s.trial_enabled ? 'AKTIF' : 'NONAKTIF'}`,
    `30 hari   : ${s.price_30 ? rupiah(s.price_30) : 'Harga harian'} | reseller ${s.reseller_price_30 ? rupiah(s.reseller_price_30) : 'Harga normal'}`,
    `Status    : ${Number(s.enabled) === 1 ? 'AKTIF' : 'NONAKTIF'}${serverUsable(s, false) ? '' : ' (tidak tampil ke pembeli sampai harga atau paket diisi)'}`
  ].join('\n');
  return show(ctx, text, kb([
    [btn('Ubah Harga', `a:se:${s.id}:price_day`), btn('Harga Reseller', `a:se:${s.id}:reseller_price_day`)],
    [btn('Harga 30 Hari', `a:se:${s.id}:price_30`), btn('Reseller 30 Hari', `a:se:${s.id}:reseller_price_30`)],
    [btn(`Paket Limit IP (${s.pkg_count})`, `a:pk:${s.id}`), btn('Ubah Quota', `a:se:${s.id}:quota_gb`)],
    [btn('Ubah Limit IP', `a:se:${s.id}:limit_ip`), btn('Ubah Maks Akun', `a:se:${s.id}:max_accounts`)],
    [btn('Ubah Nama', `a:se:${s.id}:name`), local ? null : btn('Ganti Token', `a:se:${s.id}:token`)].filter(Boolean),
    local ? null : [btn('Edit Domain', `a:se:${s.id}:domain`)],
    [btn('Akses User/Reseller', `a:access:${s.id}`), btn('Protokol', `a:proto:${s.id}`)],
    [btn(s.trial_enabled ? 'Matikan Trial Server' : 'Aktifkan Trial Server', `a:svt:${s.id}:trial_enabled`),
      btn(s.quota_daily ? 'Kuota per Pembelian' : 'Kuota per Hari', `a:svt:${s.id}:quota_daily`)],
    [btn('Cek Koneksi', `a:sc:${s.id}`), btn(Number(s.enabled) === 1 ? 'Nonaktifkan' : 'Aktifkan', `a:so:${s.id}`)],
    [btn('Cek Bandwidth', `a:bw:${s.id}`), btn('Set Batas Bandwidth', `a:se:${s.id}:bandwidth_limit_gb`)],
    [btn(s.sales_paused ? 'Jadikan Server Tersedia' : 'Jadikan Server Penuh', `a:svt:${s.id}:sales_paused`, s.sales_paused ? 'success' : 'danger')],
    local ? null : [btn('Hapus Server', `a:sd:${s.id}`)],
    backRow('a:sv')
  ]));
}

const SERVER_FIELDS = {
  name: { label: 'nama server (maks 32 karakter)' },
  price_day: { label: 'harga per hari dalam rupiah (contoh 1000). Isi 0 untuk berhenti menjual', min: 0, max: 10000000 },
  reseller_price_day: { label: 'harga reseller per hari dalam rupiah (contoh 700). Isi 0 supaya reseller memakai harga normal', min: 0, max: 10000000 },
  price_30: { label: 'harga khusus 30 hari dalam rupiah (0 = mengikuti harga harian)', min: 0, max: 100000000 },
  reseller_price_30: { label: 'harga reseller 30 hari dalam rupiah (0 = harga normal 30 hari)', min: 0, max: 100000000 },
  quota_gb: { label: 'quota per akun dalam GB (0 = unlimited)', min: 0, max: 100000 },
  limit_ip: { label: 'limit IP per akun (0 = unlimited)', min: 0, max: 100 },
  max_accounts: { label: 'maksimal akun aktif di server ini (0 = tanpa batas)', min: 0, max: 100000 },
  bandwidth_limit_gb: { label: 'batas pemantauan bandwidth bulanan dalam GB (0 = tanpa batas)', min: 0, max: 1000000 },
  token: { label: 'Auth Token baru server ini' },
  domain: { label: 'domain baru server ini. Akun yang terdaftar akan memakai domain baru' }
};

async function saveServerField(ctx, id, field, raw) {
  const s = await getServer(id);
  if (!s || !SERVER_FIELDS[field]) throw new UserError('Server tidak ditemukan.');
  const text = String(raw || '').trim();
  if (field === 'name') {
    if (!text || text.length > 32) throw new UserError('Nama harus 1-32 karakter.');
    await write('UPDATE servers SET name = ? WHERE id = ?', [text, s.id]);
  } else if (field === 'token') {
    if (Number(s.local) === 1) throw new UserError('Token server ini dibaca otomatis.');
    if (!/^[A-Za-z0-9._-]{8,200}$/.test(text)) throw new UserError('Format token tidak valid.');
    await probeServer(s.domain, text);
    await write('UPDATE servers SET token = ? WHERE id = ?', [text, s.id]);
  } else if (field === 'domain') {
    if (s.local) throw new UserError('Domain server lokal dibaca otomatis.');
    const domain = normalizeDomain(text);
    if (!domain || await get('SELECT id FROM servers WHERE domain = ? AND id != ?', [domain, s.id])) throw new UserError('Domain tidak valid atau sudah terdaftar.');
    await probeServer(domain, s.token);
    await write('UPDATE servers SET domain = ? WHERE id = ?', [domain, s.id]);
  } else {
    const spec = SERVER_FIELDS[field];
    const value = field.includes('price') ? rupiahInput(text) : strictInt(text);
    if (!Number.isFinite(value) || value < spec.min || value > spec.max) throw new UserError(`Masukkan angka ${spec.min}-${spec.max}.`);
    await write(`UPDATE servers SET ${field} = ? WHERE id = ?`, [value, s.id]);
  }
}

async function addServerStep(ctx, step, data, text) {
  if (step === 'name') {
    const name = String(text || '').trim();
    if (!name || name.length > 32) throw new UserError('Nama harus 1-32 karakter.');
    setPending(ctx.from.id, 'a_add', { ...data, step: 'domain', name });
    return reply(ctx, 'Kirim <b>domain</b> server itu (contoh: sg1.domainku.com).', kb([backRow('a:sv', 'Batal')]));
  }
  if (step === 'domain') {
    const domain = normalizeDomain(text);
    if (!domain) throw new UserError('Domain tidak valid. Kirim domain saja, tanpa https:// dan tanpa path.');
    if (await get('SELECT id FROM servers WHERE domain = ?', [domain])) throw new UserError('Domain ini sudah terdaftar.');
    setPending(ctx.from.id, 'a_add', { ...data, step: 'token', domain });
    return reply(ctx, 'Kirim <b>Auth Token</b> server itu (menu Tools > Informasi Key Script di VPS itu).\nPesan token akan dihapus setelah dibaca.', kb([backRow('a:sv', 'Batal')]));
  }
  if (step === 'token') {
    const token = String(text || '').trim();
    if (ctx.msg) tg('deleteMessage', { chat_id: ctx.chatId, message_id: ctx.msg.message_id }).catch(() => {});
    if (!/^[A-Za-z0-9._-]{8,200}$/.test(token)) throw new UserError('Format token tidak valid.');
    await reply(ctx, `Mengecek ${escapeHtml(data.domain)}...`);
    const probe = await probeServer(data.domain, token);
    setPending(ctx.from.id, 'a_add', { ...data, step: 'price', token });
    return reply(ctx, `Server terhubung (kapasitas: ${escapeHtml(probe.capacity)}).\nKirim <b>harga per hari</b> dalam rupiah (contoh 1000).`, kb([backRow('a:sv', 'Batal')]));
  }
  if (step === 'price') {
    const price = rupiahInput(text);
    if (!Number.isFinite(price) || price < 0 || price > 10000000) throw new UserError('Masukkan angka 0-10000000.');
    const ins = await write(
      'INSERT INTO servers (name, domain, token, local, enabled, audience, price_day, quota_gb, limit_ip, max_accounts, created_at) VALUES (?, ?, ?, 0, 1, ?, ?, 0, 2, 0, ?)',
      [data.name, data.domain, data.token, data.audience || 'all', price, now()]
    );
    clearPending(ctx.from.id);
    await reply(ctx, `Server <b>${escapeHtml(data.name)}</b> ditambahkan. Atur quota dan limit IP di halaman server.`);
    return showAdminServer({ ...ctx, cb: null }, ins.lastID);
  }
  return null;
}

// ── Paket limit IP per server ───────────────────────────────────────────────

async function showAdminPackages(ctx, serverId) {
  clearPending(ctx.from.id);
  const s = await getServer(serverId);
  if (!s) return show(ctx, 'Server tidak ditemukan.', kb([backRow('a:sv')]));
  const packages = await serverPackages(s.id);
  const lines = [`<b>PAKET LIMIT IP - ${escapeHtml(s.name)}</b>`, LINE];
  if (!packages.length) {
    lines.push('Belum ada paket. Server ini memakai harga dan limit IP dasar.');
  } else {
    for (const pkg of packages) {
      lines.push(`<b>${limitIpText(pkg.limit_ip)}</b>: ${rupiah(pkg.price_day)}/hari | reseller ${Number(pkg.reseller_price_day) > 0 ? `${rupiah(pkg.reseller_price_day)}/hari` : 'harga normal'}`);
    }
  }
  lines.push(LINE, 'Kalau server punya paket, pembeli memilih paket (limit IP) saat membeli dan harga mengikuti paket. Perpanjangan memakai paket dengan limit IP yang sama dengan akunnya.');
  const buttons = packages.map((pkg) => btn(`Ubah ${limitIpText(pkg.limit_ip)}`, `a:pk:${s.id}:${pkg.id}`));
  return show(ctx, lines.join('\n'), kb([...pairs(buttons), [btn('Tambah Paket', `a:pka:${s.id}`)], backRow(`a:sv:${s.id}`)]));
}

async function showAdminPackage(ctx, serverId, packageId) {
  clearPending(ctx.from.id);
  const pkg = await get('SELECT * FROM server_packages WHERE id = ? AND server_id = ?', [Number(packageId), Number(serverId)]);
  if (!pkg) return showAdminPackages(ctx, serverId);
  const s = await getServer(pkg.server_id);
  const rules = Object.fromEntries((await all('SELECT protocol, limit_ip FROM server_ip_rules WHERE package_id = ?', [pkg.id])).map((row) => [row.protocol, row.limit_ip]));
  return show(ctx, [
    `<b>PAKET ${escapeHtml(limitIpText(pkg.limit_ip).toUpperCase())}</b>`,
    LINE,
    `Server         : ${escapeHtml(s ? s.name : '-')}`,
    `Limit IP       : ${limitIpText(pkg.limit_ip)}`,
    `Harga          : ${rupiah(pkg.price_day)} / hari (${rupiah(pkg.price_day * 30)} / 30 hari)`,
    `Harga reseller : ${Number(pkg.reseller_price_day) > 0 ? `${rupiah(pkg.reseller_price_day)} / hari` : 'sama dengan harga normal'}`,
    `30 hari        : ${rupiah(orderPrice(pkg, false, 30))} | reseller ${rupiah(orderPrice(pkg, true, 30))}`,
    ...Object.entries(PROTOCOLS).map(([protocol, item]) => `${item.label}: ${limitIpText(rules[protocol] ?? pkg.limit_ip)}`)
  ].join('\n'), kb([
    [btn('Ubah Harga', `a:pke:${pkg.id}:price_day`), btn('Harga Reseller', `a:pke:${pkg.id}:reseller_price_day`)],
    [btn('Harga 30 Hari', `a:pke:${pkg.id}:price_30`), btn('Reseller 30 Hari', `a:pke:${pkg.id}:reseller_price_30`)],
    ...pairs(Object.entries(PROTOCOLS).map(([protocol, item]) => btn(`Limit ${item.label}`, `a:pki:${pkg.id}:${protocol}`))),
    [btn('Hapus Paket', `a:pkd:${pkg.id}`)],
    backRow(`a:pk:${pkg.server_id}`)
  ]));
}

const PACKAGE_FIELDS = {
  price_day: { label: 'harga paket per hari dalam rupiah (contoh 300)', min: 1, max: 10000000 },
  reseller_price_day: { label: 'harga reseller paket per hari (contoh 200). Isi 0 supaya reseller memakai harga normal', min: 0, max: 10000000 },
  price_30: SERVER_FIELDS.price_30,
  reseller_price_30: SERVER_FIELDS.reseller_price_30
};

function packageNumber(raw, spec) {
  const value = rupiahInput(raw);
  if (!Number.isFinite(value) || value < spec.min || value > spec.max) throw new UserError(`Masukkan angka ${spec.min}-${spec.max}.`);
  return value;
}

async function addPackageStep(ctx, data, text) {
  const s = await getServer(data.serverId);
  if (!s) throw new UserError('Server tidak ditemukan.');
  if (data.step === 'limit') {
    const limit = strictInt(text);
    if (!Number.isFinite(limit) || limit < 1 || limit > 100) throw new UserError('Limit IP harus angka 1-100.');
    if (await get('SELECT id FROM server_packages WHERE server_id = ? AND limit_ip = ?', [s.id, limit])) {
      throw new UserError(`Paket ${limit} IP sudah ada di server ini. Ubah harganya dari daftar paket.`);
    }
    setPending(ctx.from.id, 'a_pkg_add', { ...data, step: 'price', limit });
    return reply(ctx, `Paket <b>${limit} IP</b>. Kirim ${PACKAGE_FIELDS.price_day.label}.`, kb([backRow(`a:pk:${s.id}`, 'Batal')]));
  }
  if (data.step === 'price') {
    const price = packageNumber(text, PACKAGE_FIELDS.price_day);
    setPending(ctx.from.id, 'a_pkg_add', { ...data, step: 'reseller', price });
    return reply(ctx, `Kirim ${PACKAGE_FIELDS.reseller_price_day.label}.`, kb([backRow(`a:pk:${s.id}`, 'Batal')]));
  }
  if (data.step === 'reseller') {
    const reseller = packageNumber(text, PACKAGE_FIELDS.reseller_price_day);
    await write(
      'INSERT INTO server_packages (server_id, limit_ip, price_day, reseller_price_day, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(server_id, limit_ip) DO UPDATE SET price_day = excluded.price_day, reseller_price_day = excluded.reseller_price_day',
      [s.id, data.limit, data.price, reseller, now()]
    );
    clearPending(ctx.from.id);
    await reply(ctx, `Paket <b>${data.limit} IP</b> ditambahkan: ${rupiah(data.price)}/hari, reseller ${reseller > 0 ? `${rupiah(reseller)}/hari` : 'harga normal'}.`);
    return showAdminPackages({ ...ctx, cb: null }, s.id);
  }
  return null;
}

async function savePackageField(ctx, packageId, field, raw) {
  const pkg = await get('SELECT * FROM server_packages WHERE id = ?', [Number(packageId)]);
  if (!pkg || !PACKAGE_FIELDS[field]) throw new UserError('Paket tidak ditemukan.');
  const value = packageNumber(raw, PACKAGE_FIELDS[field]);
  await write(`UPDATE server_packages SET ${field} = ? WHERE id = ?`, [value, pkg.id]);
  return pkg;
}

// ── Pengguna: cari, edit saldo, edit info, reseller ─────────────────────────
// Pencarian hanya menampilkan data. Ubah saldo dan ubah info punya menu
// sendiri supaya admin tidak salah tekan saat sekadar mencari pengguna.

async function findUsers(query) {
  const text = String(query || '').trim();
  if (!text) return [];
  const id = toInt(text);
  if (Number.isFinite(id) && /^\d+$/.test(text)) return all('SELECT * FROM users WHERE id = ?', [id]);
  if (text.startsWith('@')) return all('SELECT * FROM users WHERE LOWER(username) = LOWER(?) LIMIT 10', [text.slice(1)]);
  const like = `%${text.replace(/[%_]/g, '')}%`;
  return all('SELECT * FROM users WHERE name LIKE ? OR username LIKE ? ORDER BY last_seen DESC LIMIT 10', [like, like]);
}

function userLabel(u) {
  return `${u.name || '-'}${u.username ? ` @${u.username}` : ''} (${u.id})`;
}

function userFlags(u) {
  return [Number(u.reseller) === 1 ? 'RESELLER' : '', Number(u.banned) === 1 ? 'DIBLOKIR' : ''].filter(Boolean).join(', ');
}

const USER_PICK = {
  view: { prompt: 'Kirim ID Telegram, @username, atau nama pengguna yang dicari.', cb: 'a:u', back: 'a:u', show: (ctx, id) => showAdminUser(ctx, id) },
  saldo: { prompt: 'EDIT SALDO\nKirim ID Telegram atau @username pengguna.', cb: 'a:es', back: 'a:u', show: (ctx, id) => showSaldoUser(ctx, id) },
  info: { prompt: 'EDIT INFO PENGGUNA\nKirim ID Telegram atau @username pengguna.', cb: 'a:ei', back: 'a:u', show: (ctx, id) => showInfoUser(ctx, id) },
  reseller: { prompt: 'TAMBAH RESELLER\nKirim ID Telegram atau @username pengguna. Pengguna harus pernah /start bot ini.', cb: 'a:rsy', back: 'a:rs', show: (ctx, id) => confirmReseller(ctx, id) }
};

async function pickUser(ctx, mode, text) {
  const spec = USER_PICK[mode];
  const rows = await findUsers(text);
  if (!rows.length) throw new UserError('Pengguna tidak ditemukan. Pengguna harus pernah /start bot ini.');
  clearPending(ctx.from.id);
  if (rows.length === 1) return spec.show({ ...ctx, cb: null }, rows[0].id);
  const buttons = rows.map((u) => btn(userLabel(u).slice(0, 60), `${spec.cb}:${u.id}`));
  return reply(ctx, `<b>${rows.length} pengguna cocok</b>\n${LINE}\nPilih salah satu:`, kb([...buttons.map((b) => [b]), backRow(spec.back)]));
}

async function showAdminUsers(ctx) {
  clearPending(ctx.from.id);
  const recent = await all('SELECT * FROM users ORDER BY created_at DESC LIMIT 8');
  const lines = ['<b>KELOLA PENGGUNA</b>', LINE, 'Pengguna terbaru:'];
  for (const u of recent) {
    const flags = userFlags(u);
    lines.push(`<code>${u.id}</code> ${escapeHtml(u.name || '-')} ${u.username ? `@${escapeHtml(u.username)}` : ''} - ${rupiah(u.saldo)}${flags ? ` (${flags})` : ''}`);
  }
  lines.push(LINE, 'Cari Pengguna hanya menampilkan data. Ubah saldo lewat Edit Saldo, dan ubah status reseller atau blokir lewat Edit Info Pengguna.');
  return show(ctx, lines.join('\n'), kb([
    [btn('Cari Pengguna', 'a:uf')],
    [btn('Edit Saldo', 'a:es'), btn('Edit Info Pengguna', 'a:ei')],
    [btn('Kelola Reseller', 'a:rs')],
    backRow('a')
  ]));
}

async function userSummary(id) {
  const u = await get('SELECT * FROM users WHERE id = ?', [Number(id)]);
  if (!u) return null;
  const acc = await get('SELECT COUNT(*) AS n FROM accounts WHERE user_id = ? AND trial = 0 AND expired_at > ?', [u.id, now()]);
  const spent = await get("SELECT COALESCE(-SUM(delta), 0) AS n FROM ledger WHERE user_id = ? AND kind IN ('buy', 'renew', 'refund')", [u.id]);
  return { u, lines: [
    `ID        : <code>${u.id}</code>`,
    `Nama      : ${escapeHtml(u.name || '-')} ${u.username ? `@${escapeHtml(u.username)}` : ''}`,
    `Saldo     : <b>${rupiah(u.saldo)}</b>`,
    `Akun aktif: ${acc.n}`,
    `Belanja   : ${rupiah(spent.n)}`,
    `Bergabung : ${wib(u.created_at).slice(0, 16)} WIB`,
    `Reseller  : ${Number(u.reseller) === 1 ? `YA (harga reseller), jual ${resellerTargetText(await resellerProgress(u.id), resellerRules())}` : 'tidak'}`,
    `Status    : ${Number(u.banned) ? 'DIBLOKIR' : 'normal'}`
  ] };
}

// Hasil Cari Pengguna: hanya baca.
async function showAdminUser(ctx, id) {
  clearPending(ctx.from.id);
  const info = await userSummary(id);
  if (!info) return show(ctx, 'Pengguna tidak ditemukan. Pengguna harus pernah /start bot ini.', kb([backRow('a:u')]));
  return show(ctx, ['<b>DETAIL PENGGUNA</b>', LINE, ...info.lines].join('\n'), kb([[btn('Cari Lagi', 'a:uf')], backRow('a:u')]));
}

async function showSaldoUser(ctx, id) {
  clearPending(ctx.from.id);
  const info = await userSummary(id);
  if (!info) return show(ctx, 'Pengguna tidak ditemukan. Pengguna harus pernah /start bot ini.', kb([backRow('a:u')]));
  const { u } = info;
  return show(ctx, [
    '<b>EDIT SALDO</b>',
    LINE,
    `Pengguna : ${escapeHtml(userLabel(u))}`,
    `Saldo    : <b>${rupiah(u.saldo)}</b>`
  ].join('\n'), kb([
    [btn('Tambah Saldo', `a:ua:${u.id}:+`), btn('Kurangi Saldo', `a:ua:${u.id}:-`)],
    [btn('Pengguna Lain', 'a:es')],
    backRow('a:u')
  ]));
}

async function showInfoUser(ctx, id) {
  clearPending(ctx.from.id);
  const info = await userSummary(id);
  if (!info) return show(ctx, 'Pengguna tidak ditemukan. Pengguna harus pernah /start bot ini.', kb([backRow('a:u')]));
  const { u } = info;
  return show(ctx, ['<b>EDIT INFO PENGGUNA</b>', LINE, ...info.lines].join('\n'), kb([
    [btn(Number(u.reseller) === 1 ? 'Cabut Reseller' : 'Jadikan Reseller', `a:ur:${u.id}`)],
    [btn(Number(u.banned) ? 'Buka Blokir' : 'Blokir', `a:ub:${u.id}`)],
    [btn('Pengguna Lain', 'a:ei')],
    backRow('a:u')
  ]));
}

const RESELLER_FIELDS = {
  reseller_auto_topup: { label: 'minimal top up sekaligus (rupiah) supaya pengguna otomatis jadi reseller. Kirim 0 untuk mematikan reseller otomatis', min: 0, max: 100000000 },
  reseller_min_sales: { label: 'minimal akun terjual (buat + perpanjang yang berhasil) tiap 30 hari supaya tetap reseller. Kirim 0 untuk tanpa syarat', min: 0, max: 1000 },
  reseller_min_period_topup: { label: 'minimal total top up per 30 hari dalam rupiah (0 = tanpa syarat)', min: 0, max: 100000000 },
  reseller_warn_days: { label: 'berapa hari sebelum batas reseller diberi peringatan (1-29)', min: 1, max: 29 },
  reseller_trial_per_day: { label: 'jatah trial reseller per hari (0 = tanpa batas)', min: 0, max: 100 }
};

async function saveResellerField(field, raw) {
  const spec = RESELLER_FIELDS[field];
  const value = field.includes('topup') ? rupiahInput(raw) : strictInt(raw);
  if (!Number.isFinite(value) || value < spec.min || value > spec.max) throw new UserError(`Masukkan angka ${spec.min}-${spec.max}.`);
  if (field === 'reseller_auto_topup' && value > 0 && value < 1000) throw new UserError('Minimal top up reseller Rp1.000, atau 0 untuk mematikan.');
  return setSetting(field, String(value));
}

async function showResellers(ctx) {
  clearPending(ctx.from.id);
  const rules = resellerRules();
  const rows = await all(`SELECT u.*, ${RESELLER_SOLD_SQL} AS sold FROM users u WHERE u.reseller = 1 ORDER BY u.name LIMIT 40`);
  const lines = [
    '<b>KELOLA RESELLER</b>',
    LINE,
    `Reseller otomatis : ${rules.topup ? `top up minimal ${rupiah(rules.topup)} sekaligus` : 'NONAKTIF'}`,
    `Syarat penjualan  : ${rules.minSales ? `${rules.minSales} akun per 30 hari` : 'tanpa syarat'}`,
    `Syarat top up     : ${rules.minPeriodTopup ? `${rupiah(rules.minPeriodTopup)} per 30 hari` : 'tanpa syarat'}`,
    `Peringatan        : ${rules.warnDays} hari sebelum batas`,
    `Trial per hari    : ${Number(setting('reseller_trial_per_day')) || 'tanpa batas'}`,
    LINE
  ];
  if (!rows.length) lines.push('Belum ada reseller.');
  for (const u of rows) {
    lines.push(`<code>${u.id}</code> ${escapeHtml(u.name || '-')} ${u.username ? `@${escapeHtml(u.username)}` : ''} - ${rupiah(u.saldo)}`);
    if (rules.minSales && !isAdmin(u.id)) lines.push(`   jual ${resellerTargetText(u, rules)}${Number(u.sold) < rules.minSales && Number(u.reseller_warned) >= Number(u.reseller_period_start) ? ' (sudah diperingatkan)' : ''}`);
  }
  lines.push(LINE,
    'Reseller membeli dan memperpanjang dengan harga reseller tiap server/paket. Kalau harga reseller tidak diisi, dipakai harga normal.',
    'Syarat penjualan berlaku untuk semua reseller, termasuk yang ditambahkan admin. Reseller yang tidak memenuhi diberi peringatan dulu, lalu diturunkan jadi member.');
  const buttons = rows.map((u) => btn(userLabel(u).slice(0, 60), `a:ei:${u.id}`));
  return show(ctx, lines.join('\n'), kb([
    [btn('Min Top Up Reseller', 'a:rc:reseller_auto_topup'), btn('Min Penjualan', 'a:rc:reseller_min_sales')],
    [btn('Min Top Up per 30 Hari', 'a:rc:reseller_min_period_topup')],
    [btn('Hari Peringatan', 'a:rc:reseller_warn_days'), btn('Tambah Reseller', 'a:rsa')],
    [btn('Trial Reseller', 'a:rc:reseller_trial_per_day'), btn('Cek Syarat Reseller', 'a:rscheck')],
    [btn(setting('reseller_trial_enable') === '1' ? 'Matikan Trial Reseller' : 'Aktifkan Trial Reseller', 'a:rst')],
    ...buttons.map((b) => [b]),
    backRow('a')
  ]));
}

async function confirmReseller(ctx, id) {
  const u = await get('SELECT * FROM users WHERE id = ?', [Number(id)]);
  if (!u) return show(ctx, 'Pengguna tidak ditemukan.', kb([backRow('a:rs')]));
  if (Number(u.reseller) === 1) return show(ctx, `${escapeHtml(userLabel(u))} sudah reseller.`, kb([backRow('a:rs')]));
  return setReseller(ctx, u.id, true, 'a:rs');
}

async function setReseller(ctx, id, enabled, back) {
  const u = await get('SELECT * FROM users WHERE id = ?', [Number(id)]);
  if (!u) return show(ctx, 'Pengguna tidak ditemukan.', kb([backRow('a:u')]));
  if (enabled) await write(RESELLER_ON_SQL, [now(), now(), u.id]);
  else await write('UPDATE users SET reseller = 0 WHERE id = ?', [u.id]);
  await sendHtml(u.id, enabled
    ? 'Akun Anda sekarang <b>reseller</b>. Harga reseller berlaku untuk pembelian dan perpanjangan berikutnya.'
    : 'Status reseller Anda dicabut admin. Pembelian berikutnya memakai harga normal.').catch(() => {});
  if (back === 'a:rs') {
    await reply(ctx, `${escapeHtml(userLabel(u))} sekarang reseller.`);
    return showResellers({ ...ctx, cb: null });
  }
  return showInfoUser(ctx, u.id);
}

async function adjustSaldo(ctx, userId, sign, raw) {
  const amount = rupiahInput(raw);
  if (!Number.isFinite(amount) || amount <= 0 || amount > 100000000) throw new UserError('Masukkan nominal rupiah bulat, misalnya 1500 atau 1.500.');
  const delta = sign === '-' ? -amount : amount;
  const balance = await tx(() => applyBalance(Number(userId), delta, 'admin', `admin:${ctx.from.id}`, `${delta > 0 ? 'Ditambah' : 'Dikurangi'} admin`));
  clearPending(ctx.from.id);
  await sendHtml(Number(userId), `Saldo Anda ${delta > 0 ? 'ditambah' : 'dikurangi'} admin ${rupiah(amount)}.\nSaldo sekarang: <b>${rupiah(balance)}</b>`).catch(() => {});
  await reply(ctx, `Saldo pengguna <code>${userId}</code> sekarang ${rupiah(balance)}.`);
  return showSaldoUser({ ...ctx, cb: null }, userId);
}

async function showAdminPayment(ctx) {
  clearPending(ctx.from.id);
  const line = (gw) => {
    const on = setting(`${gw}_enable`) === '1';
    const own = setting(`${gw}_key`);
    const key = own ? maskSecret(own) : (gw === 'shopee' && setting('gopay_key') ? 'memakai key GoPay' : 'belum diisi');
    return `${GATEWAYS[gw].label.padEnd(9)} : ${on ? 'AKTIF' : 'NONAKTIF'} | key ${escapeHtml(key)}`;
  };
  const text = [
    '<b>PAYMENT GATEWAY (AutoGoPay)</b>',
    LINE,
    line('gopay'),
    `URL GoPay : ${escapeHtml(GATEWAYS.gopay.base())}`,
    line('shopee'),
    `URL Shopee: ${escapeHtml(GATEWAYS.shopee.base())}`,
    LINE,
    `Top up    : ${rupiah(setting('topup_min'))} - ${rupiah(setting('topup_max'))}`,
    `Masa QRIS : ${setting('qr_minutes')} menit`,
    LINE,
    'Key diambil dari dashboard AutoGoPay. Pesan berisi key dihapus setelah dibaca.'
  ].join('\n');
  return show(ctx, text, kb([
    [btn(setting('gopay_enable') === '1' ? 'Nonaktifkan GoPay' : 'Aktifkan GoPay', 'a:pt:gopay'), btn('Set Key GoPay', 'a:pe:gopay_key')],
    [btn(setting('shopee_enable') === '1' ? 'Nonaktifkan ShopeePay' : 'Aktifkan ShopeePay', 'a:pt:shopee'), btn('Set Key ShopeePay', 'a:pe:shopee_key')],
    [btn('Set URL GoPay', 'a:pe:gopay_base'), btn('Set URL ShopeePay', 'a:pe:shopee_base')],
    [btn('Minimal Top Up', 'a:pe:topup_min'), btn('Maksimal Top Up', 'a:pe:topup_max')],
    [btn('Masa Aktif QRIS', 'a:pe:qr_minutes'), btn('Tes Koneksi', 'a:px')],
    backRow('a')
  ]));
}

const PAYMENT_FIELDS = {
  gopay_key: { label: 'API key GoPay', secret: true },
  shopee_key: { label: 'API key ShopeePay (kirim - untuk memakai key GoPay)', secret: true },
  gopay_base: { label: 'URL dasar GoPay (kirim - untuk default)' },
  shopee_base: { label: 'URL dasar ShopeePay (kirim - untuk default)' },
  topup_min: { label: 'minimal top up (rupiah)', min: 1000, max: 10000000 },
  topup_max: { label: 'maksimal top up (rupiah)', min: 10000, max: 100000000 },
  qr_minutes: { label: 'masa aktif QRIS dalam menit (5-60)', min: 5, max: 60 }
};

async function savePaymentField(ctx, field, raw) {
  const spec = PAYMENT_FIELDS[field];
  const text = String(raw || '').trim();
  if (spec.secret && ctx.msg) tg('deleteMessage', { chat_id: ctx.chatId, message_id: ctx.msg.message_id }).catch(() => {});
  if (field === 'gopay_key' || field === 'shopee_key') {
    if (field === 'shopee_key' && text === '-') return setSetting(field, '');
    if (!/^[A-Za-z0-9._:-]{8,300}$/.test(text)) throw new UserError('Format key tidak valid.');
    return setSetting(field, text);
  }
  if (field === 'gopay_base' || field === 'shopee_base') {
    if (text === '-') return setSetting(field, field === 'gopay_base' ? DEFAULT_GOPAY_BASE : DEFAULT_SHOPEE_BASE);
    const url = normalizeBaseUrl(text);
    if (!url || !url.startsWith('https://')) throw new UserError('URL harus diawali https://');
    return setSetting(field, url);
  }
  const value = toInt(text);
  if (!Number.isFinite(value) || value < spec.min || value > spec.max) throw new UserError(`Masukkan angka ${spec.min}-${spec.max}.`);
  if (field === 'topup_min' && value > Number(setting('topup_max'))) throw new UserError('Minimal tidak boleh melebihi maksimal.');
  if (field === 'topup_max' && value < Number(setting('topup_min'))) throw new UserError('Maksimal tidak boleh di bawah minimal.');
  return setSetting(field, String(value));
}

async function showAdminSettings(ctx) {
  clearPending(ctx.from.id);
  const text = [
    '<b>PENGATURAN BOT</b>',
    LINE,
    `Nama toko   : ${escapeHtml(storeName())}`,
    `Kontak admin: ${escapeHtml(setting('contact') || '-')}`,
    `Trial       : ${setting('trial_enable') === '1' ? `AKTIF, ${setting('trial_per_day')}x per hari per pengguna` : 'NONAKTIF'}`,
    `Trial reseller: ${Number(setting('reseller_trial_per_day')) || 'tanpa batas'}`,
    `Kuota trial : ${Number(setting('trial_quota_gb')) ? `${setting('trial_quota_gb')} GB` : 'Unlimited'}`,
    `Backup harian ke admin: ${setting('backup_daily') === '1' ? 'AKTIF' : 'NONAKTIF'}`,
    LINE,
    'Teks info /start:',
    escapeHtml(setting('info_text') || '-')
  ].join('\n');
  return show(ctx, text, kb([
    [btn('Nama Toko', 'a:te:store_name'), btn('Kontak Admin', 'a:te:contact')],
    [btn('Teks Info /start', 'a:te:info_text'), btn('Trial per Hari', 'a:te:trial_per_day')],
    [btn('Trial Reseller', 'a:rc:reseller_trial_per_day'), btn('Kuota Trial', 'a:te:trial_quota_gb')],
    [btn(setting('vpn_enabled') === '1' ? 'Matikan Menu VPN' : 'Aktifkan Menu VPN', 'a:tt:vpn_enabled')],
    [btn(setting('trial_enable') === '1' ? 'Nonaktifkan Trial' : 'Aktifkan Trial', 'a:tt:trial_enable'),
      btn(setting('backup_daily') === '1' ? 'Nonaktifkan Backup Harian' : 'Aktifkan Backup Harian', 'a:tt:backup_daily')],
    backRow('a')
  ]));
}

const TEXT_FIELDS = {
  store_name: { label: 'nama toko (maks 32 karakter, kirim - untuk memakai username bot)', max: 32 },
  contact: { label: 'kontak admin untuk tombol Hubungi Admin, misalnya @username, link t.me, atau nomor WhatsApp (kirim - untuk mengosongkan)', max: 64 },
  info_text: { label: 'teks info yang tampil di /start (maks 500 karakter, kirim - untuk mengosongkan)', max: 500 },
  trial_per_day: { label: 'jatah trial per pengguna per hari (1-10)', min: 1, max: 10 },
  trial_quota_gb: { label: 'kuota setiap trial dalam GB (0 = unlimited)', min: 0, max: 100000 }
};

async function saveTextField(ctx, field, raw) {
  const spec = TEXT_FIELDS[field];
  const text = String(raw || '').trim();
  if (spec.min !== undefined) {
    const value = strictInt(text);
    if (!Number.isFinite(value) || value < spec.min || value > spec.max) throw new UserError(`Masukkan angka ${spec.min}-${spec.max}.`);
    return setSetting(field, String(value));
  }
  if (text === '-') return setSetting(field, '');
  if (!text || text.length > spec.max) throw new UserError(`Maksimal ${spec.max} karakter.`);
  return setSetting(field, text);
}

function showTrialSettings(ctx) {
  const quota = Number(setting('trial_quota_gb'));
  return show(ctx, [
    '<b>PENGATURAN TRIAL VPN</b>', LINE,
    `Trial global: ${setting('trial_enable') === '1' ? 'AKTIF' : 'NONAKTIF'}`,
    `User biasa: ${setting('trial_per_day')} per hari WIB`,
    `Reseller: ${setting('reseller_trial_enable') === '1' ? Number(setting('reseller_trial_per_day')) || 'tanpa batas' : 'NONAKTIF'}`,
    `Kuota per trial: ${quota > 0 ? `${quota} GB` : 'Unlimited'}`,
    'Masa aktif 60 menit'
  ].join('\n'), kb([
    [btn('Edit Jatah User', 'a:te:trial_per_day'), btn('Edit Jatah Reseller', 'a:rc:reseller_trial_per_day')],
    [btn('Edit Kuota Trial', 'a:te:trial_quota_gb'), btn('Sakelar Trial Global', 'a:tt:trial_enable')],
    [btn('Sakelar Trial Reseller', 'a:rst')], backRow('a')
  ]));
}

async function showReviewOrders(ctx) {
  const rows = await all("SELECT o.*, s.name AS server_name FROM orders o LEFT JOIN servers s ON s.id = o.server_id WHERE o.status = 'review' ORDER BY o.id LIMIT 10");
  const lines = ['<b>PESANAN BERMASALAH</b>', LINE];
  if (!rows.length) lines.push('Tidak ada pesanan yang perlu dicek.');
  const buttons = [];
  for (const o of rows) {
    lines.push(`#${o.id} ${o.kind === 'create' ? 'buat' : 'perpanjang'} ${escapeHtml(PROTOCOLS[o.protocol] ? PROTOCOLS[o.protocol].label : o.protocol)} <code>${escapeHtml(o.username)}</code> ${o.days} hari`);
    lines.push(`   ${escapeHtml(o.server_name || '-')} | pengguna <code>${o.user_id}</code> | ${rupiah(o.amount)}`);
    lines.push(`   ${escapeHtml(String(o.note || '').slice(0, 120))}`);
    buttons.push([btn(`Refund #${o.id}`, `a:or:r:${o.id}`), btn(`Selesai #${o.id}`, `a:or:d:${o.id}`)]);
  }
  lines.push(LINE, 'Refund = saldo dikembalikan. Selesai = akun ternyata sudah jadi di server.');
  return show(ctx, lines.join('\n'), kb([...buttons, backRow('a')]));
}

// ── Backup dan restore database ─────────────────────────────────────────────

function stateDir() {
  return path.dirname(CONFIG.dbPath);
}

async function makeBackupFile() {
  const file = path.join(stateDir(), `bot-panel-backup-${now()}.db`);
  await writeLock(() => run(`VACUUM INTO '${file.replace(/'/g, "''")}'`));
  return file;
}

async function sendBackup(targets, reason) {
  const file = await makeBackupFile();
  try {
    const stamp = wib().replace(/[: ]/g, '-');
    for (const target of targets) {
      await deps.sendDocument(target, file, `bot-panel-${CONFIG.domain || 'vps'}-${stamp}.db`,
        `Backup database Bot Panel (${reason}) ${wib()} WIB. Restore: kirim file ini ke bot dengan caption /restore`)
        .catch((err) => log('kirim backup gagal:', err.message));
    }
  } finally {
    // Hapus sinkron: salinan berisi saldo tidak boleh tertinggal di disk.
    try { fs.unlinkSync(file); } catch (_err) { /* sudah tidak ada */ }
  }
}

const SQLITE_HEADER = 'SQLite format 3\u0000';
const SUMMARY_SQL = `SELECT (SELECT COUNT(*) FROM users) AS users,
       (SELECT COALESCE(SUM(saldo), 0) FROM users) AS saldo,
       (SELECT COUNT(*) FROM servers) AS servers,
       (SELECT MAX(created_at) FROM ledger) AS last_tx`;

function summaryText(s) {
  return [
    `Pengguna   : ${s.users}`,
    `Saldo total: ${rupiah(s.saldo)}`,
    `Server     : ${s.servers}`,
    `Transaksi terakhir: ${s.last_tx ? `${wib(Number(s.last_tx)).slice(0, 16)} WIB` : '-'}`
  ].join('\n');
}

// Unduh file dari admin ke folder state lalu pastikan isinya backup Bot Panel.
// File yang ditolak langsung dihapus: isinya saldo pembeli.
async function downloadBackup(doc) {
  if (!doc || !doc.file_id || Number(doc.file_size || 0) > 20 * 1024 * 1024) throw new UserError('File backup tidak valid atau lebih dari 20 MB.');
  const info = await tg('getFile', { file_id: doc.file_id });
  const tmp = path.join(stateDir(), `restore-${now()}.db`);
  let summary;
  try {
    await deps.downloadTelegramFile(info.file_path, tmp, 20 * 1024 * 1024);
    const head = Buffer.alloc(16);
    const fd = fs.openSync(tmp, 'r');
    fs.readSync(fd, head, 0, 16, 0);
    fs.closeSync(fd);
    if (head.toString('binary') !== SQLITE_HEADER) throw new UserError('File bukan database SQLite.');
    const probe = await deps.openDatabase(tmp);
    try {
      const check = await new Promise((resolve, reject) => probe.all(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('users', 'servers', 'ledger', 'settings')", [],
        (err, rows) => (err ? reject(err) : resolve(rows))
      ));
      if (check.length !== 4) throw new UserError('File bukan backup Bot Panel.');
      summary = await new Promise((resolve, reject) => probe.get(SUMMARY_SQL, [], (err, row) => (err ? reject(err) : resolve(row))));
    } finally {
      await new Promise((resolve) => probe.close(() => resolve()));
    }
  } catch (err) {
    fs.unlink(tmp, () => {});
    throw err instanceof UserError ? err : new UserError(`File backup rusak: ${err.message}`);
  }
  return { tmp, summary };
}

async function restoreDatabase(ctx, doc) {
  const { tmp } = await downloadBackup(doc);
  if (restoring) {
    fs.unlink(tmp, () => {});
    throw new UserError('Restore lain sedang berjalan.');
  }
  restoring = true;
  try {
    await writeLock(async () => {
      if (await get(`SELECT id FROM account_operations WHERE state = 'pending'
        UNION ALL SELECT id FROM orders WHERE status = 'processing'
        UNION ALL SELECT id FROM trial_requests WHERE processing = 1 LIMIT 1`)) {
        throw new UserError('Tunggu operasi akun VPN selesai sebelum restore.');
      }
      await closeStore();
      const keep = `${CONFIG.dbPath}.sebelum-restore-${now()}`;
      if (fs.existsSync(CONFIG.dbPath)) fs.renameSync(CONFIG.dbPath, keep);
      fs.renameSync(tmp, CONFIG.dbPath);
      fs.chmodSync(CONFIG.dbPath, 0o600);
      const olds = fs.readdirSync(stateDir()).filter((f) => f.startsWith(`${path.basename(CONFIG.dbPath)}.sebelum-restore-`)).sort();
      for (const f of olds.slice(0, Math.max(0, olds.length - 3))) fs.unlink(path.join(stateDir(), f), () => {});
    });
    await openStore();
    await recoverInterruptedOrders();
  } finally {
    fs.unlink(tmp, () => {});
    restoring = false;
  }
  pending.clear();
  depositLastCheck.clear();
  schedulePoll(1000);
}

async function showBackupMenu(ctx) {
  clearPending(ctx.from.id);
  const text = [
    '<b>BACKUP &amp; RESTORE</b>',
    LINE,
    `Backup harian ke admin: ${setting('backup_daily') === '1' ? 'AKTIF' : 'NONAKTIF'} (atur di Pengaturan Bot)`,
    '',
    'Kirim Backup Sekarang: bot mengirim file database (.db) ke chat ini.',
    'Restore Database: kirim file backup itu ke bot untuk mengembalikan isi database (pengguna, saldo, server, paket, akun).'
  ].join('\n');
  return show(ctx, text, kb([
    [btn('Kirim Backup Sekarang', 'a:bks'), btn('Restore Database', 'a:rt')],
    backRow('a')
  ]));
}

// Restore lewat menu: file dicek dan diringkas dulu, baru diganti setelah
// admin menekan konfirmasi. Yang disimpan di antara dua langkah hanya file_id
// Telegram, supaya tidak ada salinan database tertinggal di disk.
async function previewRestore(ctx, doc) {
  const uid = Number(ctx.from.id);
  await reply(ctx, 'Memeriksa file backup...');
  const { tmp, summary } = await downloadBackup(doc);
  fs.unlink(tmp, () => {});
  const current = await get(SUMMARY_SQL);
  setPending(uid, 'a_restore_ready', { file_id: doc.file_id, file_size: doc.file_size });
  return reply(ctx, [
    '<b>KONFIRMASI RESTORE</b>',
    LINE,
    '<b>Isi file backup:</b>',
    summaryText(summary),
    '',
    '<b>Database sekarang:</b>',
    summaryText(current),
    LINE,
    'Seluruh isi database sekarang akan diganti dengan isi backup. Database sekarang tetap disimpan sebagai cadangan di VPS (maksimal 3).'
  ].join('\n'), kb([[btn('Ya, Pulihkan Database', 'a:rty'), btn('Batal', 'a:bk', '')]]));
}

// ── Broadcast ───────────────────────────────────────────────────────────────

// Pesan admin disalin apa adanya lewat copyMessage: teks, gambar, video, GIF,
// stiker, atau file beserta caption dan formatnya, tanpa label "diteruskan dari".
// Teks bisa dilampiri satu media: teks jadi caption media (stiker, atau teks di
// atas 1024 karakter, dikirim sebagai pesan kedua tepat setelah media).
// Telegram membatasi sekitar 30 pesan per detik; bot memakai 20 per detik dan
// mengikuti retry_after kalau tetap kena batas.
// Urutan kunci penting: pesan GIF juga punya field document.
const BROADCAST_KINDS = { text: 'teks', photo: 'gambar', video: 'video', animation: 'GIF', sticker: 'stiker', document: 'file' };
const BROADCAST_ATTACH_KINDS = ['photo', 'video', 'animation', 'sticker'];
const BROADCAST_CAPTION_MAX = 1024;
const BROADCAST_TARGETS = {
  all: { label: 'semua pengguna', where: 'banned = 0' },
  reseller: { label: 'reseller', where: 'banned = 0 AND reseller = 1' }
};
const BROADCAST_DELAY_MS = 50;
let broadcastJob = null;

function broadcastKind(msg) {
  return Object.keys(BROADCAST_KINDS).find((kind) => msg && msg[kind]) || '';
}

async function broadcastTargets(target, senderId) {
  const rows = await all(`SELECT id FROM users WHERE ${BROADCAST_TARGETS[target].where} AND id <> ? ORDER BY id`, [Number(senderId)]);
  return rows.map((r) => Number(r.id));
}

async function broadcastCount(target, senderId) {
  const row = await get(`SELECT COUNT(*) AS n FROM users WHERE ${BROADCAST_TARGETS[target].where} AND id <> ?`, [Number(senderId)]);
  return Number(row.n);
}

function broadcastStatusText(job) {
  const head = job.done ? (job.stopped ? 'BROADCAST DIHENTIKAN' : 'BROADCAST SELESAI') : 'BROADCAST BERJALAN';
  const lines = [
    `<b>${head}</b>`,
    LINE,
    `Target   : ${job.label} (${job.total})`,
    `Terkirim : ${job.sent}`,
    `Diblokir : ${job.blocked} (pengguna memblokir bot)`,
    `Gagal    : ${job.failed}`
  ];
  if (!job.done) lines.push(`Sisa     : ${job.total - job.sent - job.blocked - job.failed}`);
  else lines.push(`Durasi   : ${Math.max(1, Math.round((now() - job.startedAt) / 1000))} detik`);
  if (job.error) lines.push('', escapeHtml(job.error));
  return lines.join('\n');
}

function broadcastMarkup(job) {
  return job.done ? kb([backRow('a', 'Menu Admin')]) : kb([[btn('Hentikan Broadcast', 'a:bcx', 'danger')]]);
}

async function updateBroadcastStatus(job) {
  if (!job.statusId) return;
  await tg('editMessageText', {
    chat_id: job.chatId,
    message_id: job.statusId,
    text: broadcastStatusText(job),
    parse_mode: 'HTML',
    reply_markup: broadcastMarkup(job)
  }).catch(() => {});
}

async function askBroadcast(ctx) {
  if (broadcastJob) return show(ctx, broadcastStatusText(broadcastJob), broadcastMarkup(broadcastJob));
  setPending(ctx.from.id, 'a_bc');
  return show(ctx, [
    '<b>BROADCAST</b>',
    LINE,
    'Kirim pesan yang akan disebar ke pengguna bot. Bisa teks, gambar dengan caption, video, GIF, stiker, atau file.',
    'Kalau mengirim teks, bot menanyakan apakah mau dilampiri gambar, video, GIF, atau stiker.',
    'Tebal, miring, dan link ikut terkirim seperti yang Anda tulis. Album: hanya gambar pertama yang dikirim.',
    '',
    'Ketik /batal untuk membatalkan.'
  ].join('\n'), kb([backRow('a', 'Batal')]));
}

async function draftBroadcast(ctx) {
  const kind = broadcastKind(ctx.msg);
  if (!kind) throw new UserError('Jenis pesan ini belum bisa di-broadcast. Kirim teks, gambar, video, GIF, stiker, atau file.');
  const source = { chatId: ctx.chatId, messageId: ctx.msg.message_id, kind };
  if (kind !== 'text') return previewBroadcast(ctx, source);
  setPending(ctx.from.id, 'a_bc_text', { ...source, text: ctx.msg.text, entities: ctx.msg.entities || [] });
  return reply(ctx, [
    '<b>LAMPIRAN BROADCAST</b>',
    LINE,
    'Mau sekalian kirim gambar, video, GIF, atau stiker bersama pesan di atas?'
  ].join('\n'), kb([
    [btn('Tambah Media', 'a:bcm'), btn('Kirim Teks Saja', 'a:bct')],
    [btn('Batal', 'a', '')]
  ]));
}

async function askBroadcastMedia(ctx) {
  const uid = Number(ctx.from.id);
  const item = takePending(uid);
  if (!item || item.step !== 'a_bc_text') return show(ctx, 'Sesi broadcast sudah habis. Ulangi dari Menu Admin > Broadcast.', kb([backRow('a')]));
  setPending(uid, 'a_bc_media', item.data);
  return show(ctx, [
    '<b>LAMPIRAN BROADCAST</b>',
    LINE,
    'Kirim 1 gambar, video, GIF, atau stiker sekarang.',
    'Gambar/video/GIF: pesan tadi jadi caption (caption bawaan media diganti). Stiker: pesan dikirim tepat setelah stiker.',
    '',
    'Ketik /batal untuk membatalkan.'
  ].join('\n'), kb([[btn('Kirim Teks Saja', 'a:bct'), btn('Batal', 'a', '')]]));
}

async function broadcastTextOnly(ctx) {
  const item = takePending(ctx.from.id);
  if (!item || !['a_bc_text', 'a_bc_media'].includes(item.step)) return show(ctx, 'Sesi broadcast sudah habis. Ulangi dari Menu Admin > Broadcast.', kb([backRow('a')]));
  return previewBroadcast(ctx, { chatId: item.data.chatId, messageId: item.data.messageId, kind: 'text' });
}

async function attachBroadcastMedia(ctx) {
  const item = takePending(ctx.from.id);
  if (!item || item.step !== 'a_bc_media') return reply(ctx, 'Sesi broadcast sudah habis. Ulangi dari Menu Admin > Broadcast.', kb([backRow('a')]));
  const kind = broadcastKind(ctx.msg);
  if (!BROADCAST_ATTACH_KINDS.includes(kind)) throw new UserError('Kirim 1 gambar, video, GIF, atau stiker. Ketik /batal untuk membatalkan.');
  const source = {
    chatId: ctx.chatId,
    messageId: ctx.msg.message_id,
    kind,
    textMessageId: item.data.messageId,
    text: item.data.text,
    entities: item.data.entities
  };
  // Gabungan media + teks tidak sama dengan pesan aslinya, jadi tampilkan hasil jadinya dulu.
  for (const call of broadcastCopyCalls(ctx.chatId, source)) await deps.tgRequest('copyMessage', call, 20000);
  return previewBroadcast(ctx, source);
}

async function previewBroadcast(ctx, source) {
  const uid = Number(ctx.from.id);
  setPending(uid, 'a_bc_ready', source);
  const everyone = await broadcastCount('all', uid);
  const resellers = await broadcastCount('reseller', uid);
  const what = source.textMessageId
    ? `Pesan ${BROADCAST_KINDS[source.kind]} + teks di atas adalah tampilan yang akan diterima pengguna.`
    : `Pesan ${BROADCAST_KINDS[source.kind]} di atas akan dikirim persis seperti itu.`;
  return reply(ctx, [
    '<b>PRATINJAU BROADCAST</b>',
    LINE,
    what,
    'Pengguna yang diblokir admin tidak ikut dikirimi.',
    '',
    'Pilih penerima:'
  ].join('\n'), kb([
    [btn(`Semua Pengguna (${everyone})`, 'a:bcs:all'), btn(`Reseller (${resellers})`, 'a:bcs:reseller')],
    [btn('Ganti Pesan', 'a:bc'), btn('Batal', 'a', '')]
  ]));
}

async function confirmBroadcast(ctx, target) {
  const uid = Number(ctx.from.id);
  const item = takePending(uid);
  if (!item || item.step !== 'a_bc_ready' || !BROADCAST_TARGETS[target]) return show(ctx, 'Sesi broadcast sudah habis. Ulangi dari Menu Admin > Broadcast.', kb([backRow('a')]));
  const total = await broadcastCount(target, uid);
  if (!total) return answer(ctx, `Belum ada ${BROADCAST_TARGETS[target].label} yang bisa dikirimi.`, true);
  setPending(uid, 'a_bc_ready', { ...item.data, target });
  const minutes = Math.max(1, Math.ceil((total * BROADCAST_DELAY_MS) / 60000));
  return show(ctx, [
    '<b>KONFIRMASI BROADCAST</b>',
    LINE,
    `Kirim pesan tadi ke ${total} ${BROADCAST_TARGETS[target].label}?`,
    `Perkiraan waktu: sekitar ${minutes} menit. Bot tetap melayani pembeli selama pengiriman.`
  ].join('\n'), kb([[btn('Ya, Kirim Sekarang', 'a:bcy'), btn('Batal', 'a', '')]]));
}

async function startBroadcast(ctx) {
  const uid = Number(ctx.from.id);
  const item = takePending(uid);
  if (!item || item.step !== 'a_bc_ready' || !item.data.target) return show(ctx, 'Sesi broadcast sudah habis. Ulangi dari Menu Admin > Broadcast.', kb([backRow('a')]));
  clearPending(uid);
  if (broadcastJob) return answer(ctx, 'Masih ada broadcast yang berjalan.', true);
  const ids = await broadcastTargets(item.data.target, uid);
  const job = {
    label: BROADCAST_TARGETS[item.data.target].label,
    total: ids.length,
    sent: 0,
    blocked: 0,
    failed: 0,
    startedAt: now(),
    chatId: ctx.chatId,
    statusId: null,
    stop: false,
    stopped: false,
    done: false,
    error: ''
  };
  broadcastJob = job;
  await answer(ctx, 'Broadcast dimulai.');
  const status = await reply(ctx, broadcastStatusText(job), broadcastMarkup(job)).catch(() => null);
  job.statusId = status ? status.message_id : null;
  log(`broadcast mulai: ${job.total} ${job.label} oleh admin ${uid}`);
  job.finished = runBroadcast(job, ids, item.data).catch((err) => log('broadcast gagal:', err.message));
  return null;
}

// Panggilan copyMessage untuk satu penerima, berurutan.
function broadcastCopyCalls(chatId, source) {
  const base = { chat_id: chatId, from_chat_id: source.chatId };
  if (!source.textMessageId) return [{ ...base, message_id: source.messageId }];
  const text = String(source.text || '');
  if (source.kind !== 'sticker' && text.length <= BROADCAST_CAPTION_MAX) {
    const call = { ...base, message_id: source.messageId, caption: text };
    if (Array.isArray(source.entities) && source.entities.length) call.caption_entities = source.entities;
    return [call];
  }
  const media = { ...base, message_id: source.messageId };
  if (source.kind !== 'sticker') media.caption = '';
  return [media, { ...base, message_id: source.textMessageId }];
}

async function deliverBroadcast(job, chatId, source) {
  const calls = broadcastCopyCalls(chatId, source);
  // Panggilan yang sudah sukses tidak diulang saat retry 429, supaya media tidak terkirim dua kali.
  let next = 0;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      for (; next < calls.length; next += 1) await deps.tgRequest('copyMessage', calls[next], 20000);
      job.sent += 1;
      return;
    } catch (err) {
      if (err.code === 429) {
        const wait = Number(err.retryAfter);
        await sleep(Math.min(60, Number.isFinite(wait) && wait >= 0 ? wait : 5) * 1000);
        continue;
      }
      if (err.code === 400 && /message to copy not found|message_id_invalid/i.test(err.message)) {
        job.error = 'Pesan sumber sudah dihapus dari chat admin, broadcast dihentikan.';
        job.stop = true;
        return;
      }
      if (err.code === 403) job.blocked += 1;
      else job.failed += 1;
      return;
    }
  }
  job.failed += 1;
}

async function runBroadcast(job, ids, source) {
  let lastEdit = now();
  try {
    for (const id of ids) {
      if (job.stop || stopping) break;
      await deliverBroadcast(job, id, source);
      if (now() - lastEdit > 5000) {
        lastEdit = now();
        await updateBroadcastStatus(job);
      }
      await sleep(BROADCAST_DELAY_MS);
    }
  } finally {
    job.stopped = job.sent + job.blocked + job.failed < job.total;
    job.done = true;
    broadcastJob = null;
    log(`broadcast selesai: terkirim ${job.sent}, diblokir ${job.blocked}, gagal ${job.failed} dari ${job.total}`);
    await updateBroadcastStatus(job);
  }
}

// ── Routing ─────────────────────────────────────────────────────────────────

// Callback lanjutan sebuah alur memakai input yang tersimpan; callback lain
// membuang input setengah jadi supaya teks berikutnya tidak salah ditafsirkan.
const CONTINUATION_CALLBACK = /^(b:rp|b:k:|b:d:|b:y$|r:y:|vpn:(?:move|delete):y:|a:sy:|a:pky:|a:bcm$|a:bct$|a:bcs:|a:bcy$|a:rty$)/;

async function handleCallback(ctx) {
  const data = String(ctx.cb.data || '');
  const parts = data.split(':');
  const uid = Number(ctx.from.id);
  if (!CONTINUATION_CALLBACK.test(data)) clearPending(uid);
  if (setting('vpn_enabled') !== '1' && ['vpn', 'b', 't', 'r', 'acc', 'srv'].includes(parts[0])) {
    clearPending(uid);
    return show(ctx, 'Menu VPN sedang dinonaktifkan admin.', kb([backRow('h', 'Menu Utama')]));
  }

  if (data === 'h') return showHome(ctx);
  if (data === 'vpn') return showVpn(ctx);
  if (data === 'vpn:stats') {
    if (!ctx.admin && !isReseller(ctx)) return answer(ctx, 'Khusus reseller.', true);
    const user = await resellerProgress(uid);
    const rules = resellerRules();
    return show(ctx, ['<b>STATISTIK RESELLER</b>', LINE, `Penjualan periode ini: ${resellerTargetText(user, rules)}`,
      `Top up periode ini: ${rupiah(user.deposited)}${rules.minPeriodTopup ? ` / ${rupiah(rules.minPeriodTopup)}` : ''}`,
      `Saldo: ${rupiah(user.saldo)}`].join('\n'), kb([backRow('vpn')]));
  }
  if (parts[0] === 'vpn' && parts[1] === 'lookup') return lookupVpnAccount(ctx, Number(parts[2]));
  if (parts[0] === 'vpn') return handleVpnAccount(ctx, parts);
  if (data === 'srv') return showServerList(ctx);
  if (parts[0] === 'acc') return showMyAccounts(ctx, parts[1], parts[2]);
  if (data === 'hist') return showHistory(ctx);
  if (data === 'ct') return showContact(ctx);

  if (parts[0] === 'b' || parts[0] === 't') {
    const mode = parts[0];
    if (parts.length === 1) return chooseServer(ctx, mode);
    if (parts[1] === 'f' && Object.hasOwn(PROTOCOLS, parts[2])) return chooseServer(ctx, mode, parts[2]);
    if (parts[1] === 's') return chooseProtocol(ctx, mode, parts[2]);
    if (parts[1] === 'p' && mode === 'b') return askUsername(ctx, parts[2], parts[3]);
    if (parts[1] === 'p' && mode === 't') return executeTrial(ctx, parts[2], parts[3]);
    if (parts[1] === 'rp') {
      const item = takePending(uid);
      if (!item || item.step !== 'buy_pass') return show(ctx, 'Sesi pembelian sudah habis.', kb([backRow()]));
      return askDuration(ctx, { ...item.data, password: crypto.randomBytes(6).toString('hex').slice(0, 8) });
    }
    if (parts[1] === 'k') {
      const item = takePending(uid);
      if (!item || item.step !== 'buy_pkg') return show(ctx, 'Sesi pembelian sudah habis. Ulangi dari Buat Akun.', kb([backRow()]));
      const pkg = await get('SELECT id FROM server_packages WHERE id = ? AND server_id = ?', [Number(parts[2]), Number(item.data.serverId)]);
      if (!pkg) return show(ctx, 'Paket tidak tersedia. Ulangi dari Buat Akun.', kb([backRow()]));
      return askDuration(ctx, { ...item.data, packageId: pkg.id });
    }
    if (parts[1] === 'd') return confirmBuy(ctx, Number(parts[2]));
    if (parts[1] === 'y') return executeBuy(ctx);
  }

  if (parts[0] === 'r') {
    if (parts.length === 1) return chooseRenewAccount(ctx);
    const days = Number(parts[3]);
    if ((parts[1] === 'd' || parts[1] === 'y') && !DURATIONS.includes(days)) return showHome(ctx);
    if (parts[1] === 'a') return chooseRenewDays(ctx, parts[2]);
    if (parts[1] === 'd') return confirmRenew(ctx, parts[2], days);
    if (parts[1] === 'y') return executeRenew(ctx, parts[2], days);
  }

  if (parts[0] === 'tu') {
    if (parts.length === 1) return showTopup(ctx);
    if (parts[1] === 'a') return chooseGateway(ctx, Number(parts[2]));
    if (parts[1] === 'o') {
      setPending(uid, 'tu_amount');
      return show(ctx, `Kirim nominal top up dalam rupiah (${rupiah(setting('topup_min'))} - ${rupiah(setting('topup_max'))}).\nKetik /batal untuk membatalkan.`, kb([backRow('tu', 'Batal')]));
    }
    if (parts[1] === 'g') return startTopup(ctx, Number(parts[3]), parts[2]);
    if (parts[1] === 'c' || parts[1] === 'x') {
      const dep = await get('SELECT * FROM deposits WHERE id = ? AND user_id = ?', [Number(parts[2]), uid]);
      if (!dep || dep.status !== 'pending') return answer(ctx, 'Top up ini sudah selesai atau tidak ditemukan.', true);
      if (parts[1] === 'x') {
        await answer(ctx, 'Membatalkan...');
        return closeDeposit(dep, 'cancelled');
      }
      if (now() - (depositLastCheck.get(dep.id) || 0) < 5000) return answer(ctx, 'Tunggu beberapa detik lalu cek lagi.');
      const paid = await checkDeposit(dep).catch(() => false);
      return answer(ctx, paid ? 'Pembayaran diterima.' : 'Pembayaran belum terbaca. Saldo masuk otomatis setelah dibayar.', !paid);
    }
  }

  if (parts[0] === 'a') {
    if (!ctx.admin) return answer(ctx, 'Menu ini khusus admin.', true);
    return handleAdminCallback(ctx, data, parts);
  }
  return showHome(ctx);
}

async function handleAdminCallback(ctx, data, parts) {
  const uid = Number(ctx.from.id);
  const prompt = (text, back) => show(ctx, `${text}\nKetik /batal untuk membatalkan.`, kb([backRow(back, 'Batal')]));
  switch (parts[1]) {
    case undefined: return showAdmin(ctx);
    case 'sv': return parts[2] ? showAdminServer(ctx, parts[2]) : showAdminServers(ctx);
    case 'vpnop': return parts[3] === 'check' ? resolveVpnOperation(ctx, Number(parts[2])) : showVpnOperations(ctx, Number(parts[2]));
    case 'sva':
      setPending(uid, 'a_add', { step: 'name', audience: ['user', 'reseller'].includes(parts[2]) ? parts[2] : 'all' });
      return prompt('<b>TAMBAH SERVER</b>\nKirim nama server (contoh: SG Premium).', 'a:sv');
    case 'se': {
      const [, , id, field] = parts;
      if (!SERVER_FIELDS[field]) return showAdminServers(ctx);
      setPending(uid, 'a_server', { id: Number(id), field });
      return prompt(`Kirim ${SERVER_FIELDS[field].label}.`, `a:sv:${id}`);
    }
    case 'sc': {
      const s = await getServer(parts[2]);
      if (!s) return showAdminServers(ctx);
      await answer(ctx, 'Mengecek...');
      let note;
      try {
        if (Number(s.local) === 1) {
          const cap = await scApi(s, 'GET', '/vps/capacity', undefined, 15000);
          note = `Terhubung. Kapasitas: ${cap.capacity_status || '-'}`;
        } else {
          const probe = await probeServer(s.domain, s.token);
          note = `Terhubung. Kapasitas: ${probe.capacity}`;
        }
      } catch (err) {
        note = `Gagal: ${err.message}`;
      }
      await reply(ctx, `Server <b>${escapeHtml(s.name)}</b>: ${escapeHtml(note)}`);
      return showAdminServer({ ...ctx, cb: null }, s.id);
    }
    case 'bw': {
      const s = await getServer(parts[2]);
      if (!s) return showAdminServers(ctx);
      const data = await scApi(s, 'GET', '/vps/bandwidth', undefined, 10000).catch(() => null);
      if (!data || !Number.isFinite(data.used_bytes)) {
        return show(ctx, 'Statistik bandwidth belum tersedia. Periksa vnStat dan versi AutoSC di server ini.', kb([backRow(`a:sv:${s.id}`)]));
      }
      const used = data.used_bytes / 1e9;
      const limit = s.bandwidth_limit_gb;
      return show(ctx, [
        '<b>BANDWIDTH BULAN INI</b>', LINE, escapeHtml(s.name),
        `Terpakai: ${used.toFixed(2)} GB`,
        limit ? `Batas pemantauan: ${limit} GB · Sisa: ${Math.max(0, limit - used).toFixed(2)} GB` : 'Batas pemantauan belum diatur.'
      ].join('\n'), kb([backRow(`a:sv:${s.id}`)]));
    }
    case 'so': {
      const s = await getServer(parts[2]);
      if (!s) return showAdminServers(ctx);
      await write('UPDATE servers SET enabled = ? WHERE id = ?', [Number(s.enabled) === 1 ? 0 : 1, s.id]);
      return showAdminServer(ctx, s.id);
    }
    case 'access': {
      const s = await getServer(parts[2]);
      if (!s) return showAdminServers(ctx);
      if (['all', 'user', 'reseller'].includes(parts[3])) {
        await write('UPDATE servers SET audience = ? WHERE id = ?', [parts[3], s.id]);
        return showAdminServer(ctx, s.id);
      }
      return show(ctx, '<b>AKSES SERVER</b>\nPilih siapa yang bisa membeli akun baru dan membuat trial.', kb([
        [btn('Semua pengguna', `a:access:${s.id}:all`)],
        [btn('User biasa', `a:access:${s.id}:user`), btn('Reseller saja', `a:access:${s.id}:reseller`)],
        backRow(`a:sv:${s.id}`)
      ]));
    }
    case 'proto': {
      const s = await getServer(parts[2]);
      if (!s) return showAdminServers(ctx);
      const allowed = new Set(s.protocols.split(','));
      if (Object.hasOwn(PROTOCOLS, parts[3])) {
        if (allowed.has(parts[3])) allowed.delete(parts[3]); else allowed.add(parts[3]);
        await write('UPDATE servers SET protocols = ? WHERE id = ?', [[...allowed].join(','), s.id]);
      }
      return show(ctx, '<b>PROTOKOL SERVER</b>\nPilih protokol yang bisa dipakai untuk akun baru dan trial.', kb([
        ...pairs(Object.entries(PROTOCOLS).map(([key, item]) => btn(`${item.label} ${allowed.has(key) ? 'ON' : 'OFF'}`, `a:proto:${s.id}:${key}`))),
        backRow(`a:sv:${s.id}`)
      ]));
    }
    case 'svt': {
      const s = await getServer(parts[2]);
      const field = parts[3];
      if (!s || !['trial_enabled', 'quota_daily', 'sales_paused'].includes(field)) return showAdminServers(ctx);
      await write(`UPDATE servers SET ${field} = ? WHERE id = ?`, [s[field] ? 0 : 1, s.id]);
      return showAdminServer(ctx, s.id);
    }
    case 'sd': {
      const s = await getServer(parts[2]);
      if (!s || Number(s.local) === 1) return showAdminServers(ctx);
      setPending(uid, 'a_remove_server', { id: s.id });
      return show(ctx, `Hapus server <b>${escapeHtml(s.name)}</b> dari bot?\nAkun yang sudah dibuat di server itu tidak dihapus, tapi pembeli tidak bisa memperpanjangnya lewat bot.`,
        kb([[btn('Ya, Hapus Server', `a:sy:${s.id}`, 'danger'), btn('Batal', `a:sv:${s.id}`, '')]]));
    }
    case 'sy': {
      const item = takePending(uid);
      clearPending(uid);
      if (item?.step !== 'a_remove_server' || item.data.id !== Number(parts[2])) return answer(ctx, 'Konfirmasi hapus server sudah habis.', true);
      const s = await getServer(parts[2]);
      if (s && Number(s.local) !== 1) {
        await tx(async () => {
          if (restoring) throw new UserError('Database sedang dipulihkan.');
          const active = await get('SELECT id FROM accounts WHERE server_id = ? AND expired_at > ? LIMIT 1', [s.id, now()]);
          const pending = await get("SELECT id FROM account_operations WHERE state IN ('pending', 'review') AND (json_extract(data, '$.serverId') = ? OR account_id IN (SELECT id FROM accounts WHERE server_id = ?))", [s.id, s.id]);
          const pendingOrder = await get("SELECT id FROM orders WHERE server_id = ? AND status IN ('processing', 'review') LIMIT 1", [s.id]);
          const pendingTrial = await get('SELECT id FROM trial_requests WHERE server_id = ? LIMIT 1', [s.id]);
          if (active || pending || pendingOrder || pendingTrial) throw new UserError('Server masih memiliki akun aktif atau operasi VPN.');
          await run('DELETE FROM server_ip_rules WHERE package_id IN (SELECT id FROM server_packages WHERE server_id = ?)', [s.id]);
          await run('DELETE FROM server_packages WHERE server_id = ?', [s.id]);
          await run('DELETE FROM servers WHERE id = ?', [s.id]);
        });
      }
      return showAdminServers(ctx);
    }
    case 'pk':
      if (parts[3]) return showAdminPackage(ctx, parts[2], parts[3]);
      return showAdminPackages(ctx, parts[2]);
    case 'pka': {
      const s = await getServer(parts[2]);
      if (!s) return showAdminServers(ctx);
      setPending(uid, 'a_pkg_add', { serverId: s.id, step: 'limit' });
      return prompt(`<b>TAMBAH PAKET LIMIT IP</b>\nServer: ${escapeHtml(s.name)}\nKirim limit IP paket ini (angka 1-100, contoh 1, 2, atau 3).`, `a:pk:${s.id}`);
    }
    case 'pke': {
      const pkg = await get('SELECT * FROM server_packages WHERE id = ?', [Number(parts[2])]);
      if (!pkg || !PACKAGE_FIELDS[parts[3]]) return showAdminServers(ctx);
      setPending(uid, 'a_pkg', { id: pkg.id, field: parts[3] });
      return prompt(`Paket ${limitIpText(pkg.limit_ip)}: kirim ${PACKAGE_FIELDS[parts[3]].label}.`, `a:pk:${pkg.server_id}:${pkg.id}`);
    }
    case 'pki': {
      const pkg = await get('SELECT * FROM server_packages WHERE id = ?', [Number(parts[2])]);
      const protocol = parts[3];
      if (!pkg || !Object.hasOwn(PROTOCOLS, protocol)) return showAdminServers(ctx);
      setPending(uid, 'a_pkg_ip', { id: pkg.id, protocol });
      return prompt(`Kirim limit IP aktual untuk ${PROTOCOLS[protocol].label} (0–100, 0 berarti unlimited). Kirim - untuk memakai limit paket.`, `a:pk:${pkg.server_id}:${pkg.id}`);
    }
    case 'pkd': {
      const pkg = await get('SELECT * FROM server_packages WHERE id = ?', [Number(parts[2])]);
      if (!pkg) return showAdminServers(ctx);
      setPending(uid, 'a_remove_package', { id: pkg.id });
      return show(ctx, `Hapus paket <b>${limitIpText(pkg.limit_ip)}</b>?\nAkun yang sudah dibeli dengan paket ini tidak terhapus, tapi hanya bisa diperpanjang kalau server masih punya harga dasar atau paket ini dibuat lagi.`,
        kb([[btn('Ya, Hapus Paket', `a:pky:${pkg.id}`, 'danger'), btn('Batal', `a:pk:${pkg.server_id}:${pkg.id}`, '')]]));
    }
    case 'pky': {
      const item = takePending(uid);
      clearPending(uid);
      if (item?.step !== 'a_remove_package' || item.data.id !== Number(parts[2])) return answer(ctx, 'Konfirmasi hapus paket sudah habis.', true);
      const pkg = await get('SELECT * FROM server_packages WHERE id = ?', [Number(parts[2])]);
      if (!pkg) return showAdminServers(ctx);
      await tx(async () => {
        await run('DELETE FROM server_ip_rules WHERE package_id = ?', [pkg.id]);
        await run('DELETE FROM server_packages WHERE id = ?', [pkg.id]);
      });
      return showAdminPackages(ctx, pkg.server_id);
    }
    case 'u': return parts[2] ? showAdminUser(ctx, parts[2]) : showAdminUsers(ctx);
    case 'uf':
      setPending(uid, 'a_user_pick', { mode: 'view' });
      return prompt(USER_PICK.view.prompt, 'a:u');
    case 'es':
      if (parts[2]) return showSaldoUser(ctx, parts[2]);
      setPending(uid, 'a_user_pick', { mode: 'saldo' });
      return prompt(`<b>${USER_PICK.saldo.prompt}</b>`, 'a:u');
    case 'ei':
      if (parts[2]) return showInfoUser(ctx, parts[2]);
      setPending(uid, 'a_user_pick', { mode: 'info' });
      return prompt(`<b>${USER_PICK.info.prompt}</b>`, 'a:u');
    case 'rs': return showResellers(ctx);
    case 'rst':
      await setSetting('reseller_trial_enable', setting('reseller_trial_enable') === '1' ? '0' : '1');
      return showTrialSettings(ctx);
    case 'rscheck':
      await checkResellers();
      await answer(ctx, 'Pengecekan reseller selesai.');
      return showResellers(ctx);
    case 'rsa':
      setPending(uid, 'a_user_pick', { mode: 'reseller' });
      return prompt(`<b>${USER_PICK.reseller.prompt}</b>`, 'a:rs');
    case 'rsy': return confirmReseller(ctx, parts[2]);
    case 'rc': {
      const field = parts[2];
      if (!RESELLER_FIELDS[field]) return showResellers(ctx);
      setPending(uid, 'a_rcfg', { field });
      return prompt(`Kirim ${RESELLER_FIELDS[field].label}.`, 'a:rs');
    }
    case 'ur': {
      const target = await get('SELECT * FROM users WHERE id = ?', [Number(parts[2])]);
      if (!target) return showAdminUsers(ctx);
      return setReseller(ctx, target.id, Number(target.reseller) !== 1, 'info');
    }
    case 'ua': {
      const target = await get('SELECT id FROM users WHERE id = ?', [Number(parts[2])]);
      if (!target || !['+', '-'].includes(parts[3])) return showAdminUsers(ctx);
      setPending(uid, 'a_saldo', { id: target.id, sign: parts[3] });
      return prompt(`Kirim nominal yang akan ${parts[3] === '-' ? 'dikurangi dari' : 'ditambahkan ke'} saldo <code>${target.id}</code>.`, `a:es:${target.id}`);
    }
    case 'ub': {
      const target = await get('SELECT * FROM users WHERE id = ?', [Number(parts[2])]);
      if (!target) return showAdminUsers(ctx);
      if (isAdmin(target.id)) return answer(ctx, 'Admin tidak bisa diblokir.', true);
      await write('UPDATE users SET banned = ? WHERE id = ?', [Number(target.banned) ? 0 : 1, target.id]);
      return showInfoUser(ctx, target.id);
    }
    case 'pg': return showAdminPayment(ctx);
    case 'pt': {
      const gw = parts[2];
      if (!GATEWAYS[gw]) return showAdminPayment(ctx);
      const turningOn = setting(`${gw}_enable`) !== '1';
      if (turningOn && !GATEWAYS[gw].key()) return answer(ctx, `Isi key ${GATEWAYS[gw].label} dulu.`, true);
      await setSetting(`${gw}_enable`, turningOn ? '1' : '0');
      return showAdminPayment(ctx);
    }
    case 'pe': {
      const field = parts[2];
      if (!PAYMENT_FIELDS[field]) return showAdminPayment(ctx);
      setPending(uid, 'a_payment', { field });
      return prompt(`Kirim ${PAYMENT_FIELDS[field].label}.`, 'a:pg');
    }
    case 'px': {
      await answer(ctx, 'Mengetes...');
      const lines = await Promise.all(Object.keys(GATEWAYS).map(testGateway));
      await reply(ctx, escapeHtml(lines.join('\n')));
      return showAdminPayment({ ...ctx, cb: null });
    }
    case 'cfg': return showAdminSettings(ctx);
    case 'trial': return showTrialSettings(ctx);
    case 'te': {
      const field = parts[2];
      if (!TEXT_FIELDS[field]) return showAdminSettings(ctx);
      setPending(uid, 'a_text', { field });
      return prompt(`Kirim ${TEXT_FIELDS[field].label}.`, field.startsWith('trial_') ? 'a:trial' : 'a:cfg');
    }
    case 'tt': {
      const field = parts[2];
      if (!['trial_enable', 'backup_daily', 'vpn_enabled'].includes(field)) return showAdminSettings(ctx);
      await setSetting(field, setting(field) === '1' ? '0' : '1');
      return field === 'trial_enable' ? showTrialSettings(ctx) : showAdminSettings(ctx);
    }
    case 'or': {
      if (parts[2] === 'r' || parts[2] === 'd') {
        const orderId = Number(parts[3]);
        const order = await get('SELECT * FROM orders WHERE id = ?', [orderId]);
        if (!order || order.status !== 'review') return showReviewOrders(ctx);
        if (parts[2] === 'r') {
          const balance = await refundOrder(orderId, `refund oleh admin ${uid}`);
          if (balance !== null) {
            await sendHtml(order.user_id, `Pesanan #${orderId} dibatalkan admin. Saldo ${rupiah(order.amount)} dikembalikan.`).catch(() => {});
          }
        } else {
          const server = await getServer(order.server_id);
          if (!server) throw new UserError('Server pesanan tidak ditemukan.');
          const remote = await remoteAccount(server, order);
          const expiresAt = accountExpiry(remote);
          if (!remote || !Number.isFinite(expiresAt)) throw new UserError('Akun belum ditemukan di VPS untuk pemilik ini.');
          await tx(async () => {
            const account = await get('SELECT * FROM accounts WHERE server_id = ? AND protocol = ? AND username = ?',
              [order.server_id, order.protocol, order.username]);
            if (order.kind === 'renew' && (!account || account.user_id !== order.user_id ||
                remote.date_exp === account.expired || expiresAt <= account.expired_at)) {
              throw new UserError('Perpanjangan akun belum terverifikasi di VPS.');
            }
            const updated = await run("UPDATE orders SET status = 'done', note = ?, updated_at = ? WHERE id = ? AND status = 'review'", [`ditandai selesai oleh admin ${uid}`, now(), orderId]);
            if (!updated.changes) return;
            if (order.kind === 'create') {
              await run(
                `INSERT INTO accounts (user_id, server_id, protocol, username, expired, expired_at, trial, limit_ip, ip_package, paid_value, paid_from, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?) ON CONFLICT(server_id, protocol, username) DO UPDATE SET
                 user_id = excluded.user_id, expired = excluded.expired, expired_at = excluded.expired_at, trial = 0,
                 limit_ip = excluded.limit_ip, ip_package = excluded.ip_package, paid_value = excluded.paid_value,
                 paid_from = excluded.paid_from, created_at = excluded.created_at`,
                [order.user_id, order.server_id, order.protocol, remote.username, remote.date_exp, expiresAt,
                  order.limit_ip ?? null, order.ip_package ?? null, order.amount, order.created_at, order.created_at]
              );
            } else {
              const paidValue = await accountValue(account, order.created_at) + order.amount;
              await run('UPDATE accounts SET expired = ?, expired_at = ?, paid_value = ?, paid_from = ? WHERE id = ?',
                [remote.date_exp, expiresAt, paidValue, order.created_at, account.id]);
            }
          });
        }
        return showReviewOrders(ctx);
      }
      return showReviewOrders(ctx);
    }
    case 'bk': return showBackupMenu(ctx);
    case 'bks':
      await answer(ctx, 'Menyiapkan backup...');
      await sendBackup([uid], 'manual');
      return null;
    case 'rt':
      setPending(uid, 'a_restore');
      return prompt([
        '<b>RESTORE DATABASE</b>',
        'Kirim file backup Bot Panel (.db) ke chat ini sebagai file. File backup dikirim bot setiap hari dan lewat tombol Kirim Backup Sekarang.',
        'Bot menampilkan isi backup dulu; database baru diganti setelah Anda menekan konfirmasi.'
      ].join('\n'), 'a:bk');
    case 'rty': {
      const item = takePending(uid);
      clearPending(uid);
      if (!item || item.step !== 'a_restore_ready') return show(ctx, 'Sesi restore sudah habis. Ulangi dari Menu Admin > Backup &amp; Restore.', kb([backRow('a:bk')]));
      await answer(ctx, 'Memulihkan...');
      await show(ctx, 'Memulihkan database dari file backup...', kb([]));
      await restoreDatabase(ctx, item.data);
      return reply(ctx, 'Database Bot Panel berhasil dipulihkan. Database lama disimpan sebagai cadangan di VPS.', kb([backRow('a', 'Menu Admin')]));
    }
    case 'bc': return askBroadcast(ctx);
    case 'bcm': return askBroadcastMedia(ctx);
    case 'bct': return broadcastTextOnly(ctx);
    case 'bcs': return confirmBroadcast(ctx, parts[2]);
    case 'bcy': return startBroadcast(ctx);
    case 'bcx':
      if (!broadcastJob) return answer(ctx, 'Tidak ada broadcast yang berjalan.', true);
      broadcastJob.stop = true;
      return answer(ctx, 'Broadcast dihentikan.');
    default:
      return showAdmin(ctx);
  }
}

async function handleText(ctx) {
  const uid = Number(ctx.from.id);
  const text = String(ctx.msg.text || '').trim();
  const command = text.startsWith('/') ? text.split(/\s+/)[0].split('@')[0].toLowerCase() : '';

  if (command === '/start' || command === '/menu') return showHome(ctx);
  if (command === '/batal') {
    clearPending(uid);
    return showHome(ctx);
  }
  if (command === '/saldo') {
    const user = await get('SELECT saldo FROM users WHERE id = ?', [uid]);
    return reply(ctx, `Saldo Anda: <b>${rupiah(user ? user.saldo : 0)}</b>`, kb([[btn('Top Up Saldo', 'tu')], backRow('h', 'Menu Utama')]));
  }
  if (command === '/id') return reply(ctx, `ID Telegram Anda: <code>${uid}</code>`);
  if (command === '/admin') return ctx.admin ? showAdmin(ctx) : showHome(ctx);

  const item = takePending(uid);
  if (!item) return showHome(ctx);

  switch (item.step) {
    case 'vpn_lookup': {
      const server = await getServer(item.data.serverId);
      if (setting('vpn_enabled') !== '1' || !serverAccessible(server, ctx)) throw new UserError('Server tidak tersedia.');
      if (!/^[a-z0-9][a-z0-9_.-]{1,31}$/i.test(text)) throw new UserError('Format username tidak valid.');
      const rows = await remoteOwnerAccounts(server, uid);
      const accounts = rows.filter((row) => Object.hasOwn(PROTOCOLS, row.type) && String(row.username).toLowerCase() === text.toLowerCase());
      clearPending(uid);
      const lines = accounts.map((row) => `${PROTOCOLS[row.type].label} <code>${escapeHtml(row.username)}</code> · ${escapeHtml(row.status || '-')} · ${escapeHtml(row.date_exp || '-')}`);
      return reply(ctx, lines.length ? `<b>MASA AKTIF · ${escapeHtml(server.name)}</b>\n${LINE}\n${lines.join('\n')}` : 'Akun Anda tidak ditemukan di server ini.', kb([backRow('vpn:lookup')]));
    }
    case 'buy_user': {
      const username = text.toLowerCase();
      if (!USERNAME_RE.test(username)) throw new UserError('Username tidak valid. Gunakan 3-16 huruf kecil/angka, diawali huruf.');
      const order = { ...item.data, username };
      if (order.protocol === 'ssh') {
        setPending(uid, 'buy_pass', order);
        return reply(ctx, 'Kirim password akun SSH (4-20 huruf/angka), atau pakai password acak.', kb([[btn('Password Acak', 'b:rp')], backRow('h', 'Batal')]));
      }
      return askDuration(ctx, order);
    }
    case 'buy_pass':
      if (!PASSWORD_RE.test(text)) throw new UserError('Password harus 4-20 huruf/angka tanpa spasi.');
      return askDuration(ctx, { ...item.data, password: text });
    case 'tu_amount': {
      clearPending(uid);
      const amount = toInt(text);
      if (!Number.isFinite(amount)) throw new UserError('Kirim angka saja, contoh 25000.');
      return chooseGateway(ctx, amount);
    }
    case 'a_add':
      if (!ctx.admin) return showHome(ctx);
      return addServerStep(ctx, item.data.step, item.data, text);
    case 'a_server':
      if (!ctx.admin) return showHome(ctx);
      if (item.data.field === 'token') tg('deleteMessage', { chat_id: ctx.chatId, message_id: ctx.msg.message_id }).catch(() => {});
      await saveServerField(ctx, item.data.id, item.data.field, text);
      clearPending(uid);
      await reply(ctx, 'Tersimpan.');
      return showAdminServer({ ...ctx, cb: null }, item.data.id);
    case 'a_user_pick':
      if (!ctx.admin || !USER_PICK[item.data.mode]) return showHome(ctx);
      return pickUser(ctx, item.data.mode, text);
    case 'a_pkg_add':
      if (!ctx.admin) return showHome(ctx);
      return addPackageStep(ctx, item.data, text);
    case 'a_pkg': {
      if (!ctx.admin) return showHome(ctx);
      const pkg = await savePackageField(ctx, item.data.id, item.data.field, text);
      clearPending(uid);
      await reply(ctx, 'Tersimpan.');
      return showAdminPackage({ ...ctx, cb: null }, pkg.server_id, pkg.id);
    }
    case 'a_pkg_ip': {
      if (!ctx.admin || !Object.hasOwn(PROTOCOLS, item.data.protocol)) return showHome(ctx);
      const pkg = await get('SELECT * FROM server_packages WHERE id = ?', [item.data.id]);
      if (!pkg) throw new UserError('Paket tidak ditemukan.');
      if (text === '-') {
        await write('DELETE FROM server_ip_rules WHERE package_id = ? AND protocol = ?', [pkg.id, item.data.protocol]);
      } else {
        const limit = strictInt(text);
        if (!Number.isInteger(limit) || limit < 0 || limit > 100) throw new UserError('Masukkan angka bulat 0–100.');
        await write(`INSERT INTO server_ip_rules(package_id, protocol, limit_ip) VALUES (?, ?, ?)
          ON CONFLICT(package_id, protocol) DO UPDATE SET limit_ip = excluded.limit_ip`, [pkg.id, item.data.protocol, limit]);
      }
      return showAdminPackage({ ...ctx, cb: null }, pkg.server_id, pkg.id);
    }
    case 'a_saldo':
      if (!ctx.admin) return showHome(ctx);
      return adjustSaldo(ctx, item.data.id, item.data.sign, text);
    case 'a_payment':
      if (!ctx.admin) return showHome(ctx);
      await savePaymentField(ctx, item.data.field, text);
      clearPending(uid);
      await reply(ctx, 'Tersimpan.');
      return showAdminPayment({ ...ctx, cb: null });
    case 'a_rcfg':
      if (!ctx.admin) return showHome(ctx);
      await saveResellerField(item.data.field, text);
      clearPending(uid);
      await reply(ctx, 'Tersimpan.');
      return showResellers({ ...ctx, cb: null });
    case 'a_restore':
      if (!ctx.admin) return showHome(ctx);
      throw new UserError('Kirim file backup (.db) sebagai file, bukan teks. Ketik /batal untuk membatalkan.');
    case 'a_text':
      if (!ctx.admin) return showHome(ctx);
      await saveTextField(ctx, item.data.field, text);
      clearPending(uid);
      await reply(ctx, 'Tersimpan.');
      return item.data.field.startsWith('trial_') ? showTrialSettings({ ...ctx, cb: null }) : showAdminSettings({ ...ctx, cb: null });
    default:
      return showHome(ctx);
  }
}

async function handleUpdate(update) {
  const ctx = makeCtx(update);
  if (!ctx.from || !ctx.chatId) return;
  // Bot yang sama bisa ada di grup notifikasi; menu hanya dilayani di chat pribadi.
  if (ctx.chatType !== 'private') {
    await answer(ctx);
    return;
  }
  if (restoring) {
    if (ctx.cb) await answer(ctx, 'Database sedang dipulihkan, coba lagi sebentar.', true);
    else await reply(ctx, 'Database sedang dipulihkan, coba lagi sebentar.').catch(() => {});
    return;
  }
  try {
    ctx.user = await touchUser(ctx.from);
    ctx.admin = isAdmin(ctx.from.id);
    if (Number(ctx.user && ctx.user.banned) === 1 && !ctx.admin) {
      if (ctx.cb) await answer(ctx, 'Akun Anda diblokir admin.', true);
      else await reply(ctx, 'Akun Anda diblokir admin.');
      return;
    }
    const step = ctx.admin && ctx.msg ? pendingStep(ctx.from.id) : '';
    const command = ctx.msg && typeof ctx.msg.text === 'string' && ctx.msg.text.trim().startsWith('/');
    if (ctx.cb) {
      await handleCallback(ctx);
    } else if (ctx.msg && ctx.msg.document && /^\/restore\b/i.test(String(ctx.msg.caption || '').trim())) {
      if (!ctx.admin) return;
      clearPending(ctx.from.id);
      await reply(ctx, 'Memulihkan database dari file...');
      await restoreDatabase(ctx, ctx.msg.document);
      await reply(ctx, 'Database Bot Panel berhasil dipulihkan. Database lama disimpan sebagai cadangan di VPS.');
    } else if (step === 'a_bc' && !command) {
      await draftBroadcast(ctx);
    } else if (step === 'a_bc_media' && !command) {
      await attachBroadcastMedia(ctx);
    } else if (step === 'a_restore' && ctx.msg.document) {
      await previewRestore(ctx, ctx.msg.document);
    } else if (ctx.msg && typeof ctx.msg.text === 'string') {
      await handleText(ctx);
    }
  } catch (err) {
    const message = err instanceof UserError ? err.message : 'Terjadi kesalahan, coba lagi.';
    if (!(err instanceof UserError)) log('error menangani update:', err && err.stack ? err.stack : err);
    if (ctx.cb && !ctx.answered && !ctx.progress) await answer(ctx, message.slice(0, 190), true);
    else await reply(ctx, escapeHtml(message), kb([backRow('h', 'Menu Utama')])).catch(() => {});
  } finally {
    await answer(ctx);
  }
}

// Update tiap pengguna diproses berurutan (klik ganda tidak membuat pesanan
// ganda), tapi pengguna lain tidak ikut menunggu.
const chains = new Map();

function dispatch(update) {
  const from = (update.message && update.message.from) || (update.callback_query && update.callback_query.from);
  if (!from) return Promise.resolve();
  const key = Number(from.id);
  const entry = chains.get(key) || { tail: Promise.resolve(), size: 0 };
  if (entry.size >= 5) return entry.tail;
  entry.size += 1;
  entry.tail = entry.tail
    .then(() => handleUpdate(update))
    .catch((err) => log('dispatch error:', err && err.message))
    .finally(() => {
      entry.size -= 1;
      if (entry.size === 0) chains.delete(key);
    });
  chains.set(key, entry);
  return entry.tail;
}

// ── Polling dan pengawas ────────────────────────────────────────────────────

let stopping = false;
let lastPollOk = now();
let lastConflictNotice = 0;
let webhookCleared = false;

async function handleConflict(err) {
  lastPollOk = now();
  if (/webhook/i.test(err.message) && !webhookCleared) {
    webhookCleared = true;
    log('webhook aktif di token ini; dihapus supaya getUpdates bisa dipakai');
    await tg('deleteWebhook', { drop_pending_updates: false }).catch(() => {});
    return;
  }
  log('token bot sedang dipakai instance lain (409); tunggu 60 detik');
  if (now() - lastConflictNotice > 6 * 3600 * 1000) {
    lastConflictNotice = now();
    await notifyAdmins([
      '<b>BOT PANEL BENTROK</b>',
      LINE,
      `Bot Panel di ${escapeHtml(CONFIG.domain || 'VPS ini')} tidak bisa membaca pesan karena token bot jualan ini juga dipakai program lain (VPS lain dengan Mode Bot Panel aktif, atau bot/aplikasi lain).`,
      'Satu token bot jualan hanya boleh dipakai satu Bot Panel. Matikan Mode Bot Panel di VPS lain atau ganti token; server lain cukup didaftarkan lewat Menu Admin > Kelola Server.'
    ].join('\n'));
  }
  await sleep(60000);
}

async function pollLoop() {
  let offset = 0;
  let backoff = 1000;
  while (!stopping) {
    try {
      const updates = await tg('getUpdates', { offset, timeout: 50, allowed_updates: ['message', 'callback_query'] }, { timeoutMs: 65000, retries: 0 });
      lastPollOk = now();
      backoff = 1000;
      for (const update of updates) {
        offset = Math.max(offset, Number(update.update_id) + 1);
        dispatch(update);
      }
    } catch (err) {
      if (stopping) break;
      if (err.code === 409) {
        await handleConflict(err);
        continue;
      }
      if (err.code === 401 || err.code === 404) {
        log('token bot jualan ditolak Telegram; cek BOT_PANEL_TOKEN. Bot Panel berhenti.');
        process.exit(0);
      }
      log('getUpdates gagal:', err.message);
      await sleep(backoff);
      backoff = Math.min(backoff * 2, 60000);
    }
  }
}

async function maintenance() {
  for (const [uid, item] of pending) if (now() - item.at > PENDING_TTL_MS) pending.delete(uid);
  await write("DELETE FROM accounts WHERE expired_at < ? AND id NOT IN (SELECT account_id FROM account_operations WHERE state IN ('pending', 'review'))", [now() - 60 * 86400000]).catch(() => {});
  await write('DELETE FROM trial_requests WHERE processing = 0 AND created_at < ?', [wibDayStart() - 86400000]).catch(() => {});
  await write("DELETE FROM deposits WHERE status <> 'pending' AND created_at < ?", [now() - 90 * 86400000]).catch(() => {});
  const today = wib().slice(0, 10);
  const hour = Number(wib().slice(11, 13));
  if (setting('backup_daily') === '1' && hour >= 1 && setting('last_backup_date') !== today && CONFIG.adminIds.length) {
    await setSetting('last_backup_date', today);
    await sendBackup(CONFIG.adminIds, 'harian').catch((err) => log('backup harian gagal:', err.message));
  }
  await checkResellers().catch((err) => log('cek reseller gagal:', err.message));
  const left = await get("SELECT COUNT(*) AS n FROM deposits WHERE status = 'pending'");
  if (Number(left.n) > 0) schedulePoll(1000);
}

async function main() {
  if (!CONFIG.enabled) {
    log('BOT_PANEL_ENABLE bukan 1; Bot Panel tidak dijalankan.');
    process.exit(0);
  }
  if (!CONFIG.token) {
    log('BOT_PANEL_TOKEN kosong; isi lewat menu Tools > Mode Bot Panel > Set Token Bot Jualan.');
    process.exit(0);
  }
  process.umask(0o077);
  if (!CONFIG.adminIds.length) log('Peringatan: admin belum diatur (BOT_PANEL_ADMIN_IDS). Menu admin tidak bisa dibuka.');

  await openStore();
  try {
    const me = await tg('getMe', {});
    botUsername = String(me.username || '');
  } catch (err) {
    if (err.code === 401 || err.code === 404) {
      log('token bot jualan ditolak Telegram; Bot Panel berhenti.');
      process.exit(0);
    }
    log('getMe gagal (lanjut):', err.message);
  }
  await tg('setMyCommands', {
    commands: [
      { command: 'start', description: 'Menu utama' },
      { command: 'saldo', description: 'Cek saldo' },
      { command: 'batal', description: 'Batalkan input' }
    ]
  }).catch(() => {});
  await recoverInterruptedOrders();
  schedulePoll(3000);

  const maintenanceTimer = setInterval(() => maintenance().catch((err) => log('maintenance gagal:', err.message)), 10 * 60 * 1000);
  const watchdogTimer = setInterval(() => {
    if (now() - lastPollOk > 15 * 60 * 1000) {
      log('polling Telegram macet lebih dari 15 menit; keluar supaya systemd memulai ulang.');
      process.exit(1);
    }
  }, 60 * 1000);

  const shutdown = () => {
    stopping = true;
    clearInterval(maintenanceTimer);
    clearInterval(watchdogTimer);
    closeStore().then(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);

  log(`jalan untuk @${botUsername || '?'} (admin: ${CONFIG.adminIds.length})`);
  await pollLoop();
}

if (require.main === module) {
  main().catch((err) => {
    log('fatal:', err && err.stack ? err.stack : err);
    process.exit(1);
  });
}

module.exports = {
  CONFIG,
  deps,
  openStore,
  closeStore,
  run,
  get,
  all,
  tx,
  write,
  setting,
  setSetting,
  applyBalance,
  touchUser,
  handleUpdate,
  dispatch,
  placeOrder,
  refundOrder,
  settleDeposit,
  closeDeposit,
  pollDeposits,
  createQris,
  checkQris,
  probeServer,
  scApi,
  formatSshAccountMessage,
  formatXrayAccountMessage,
  renderAccountMessageHtml,
  accountHtmlPlain,
  storeFooter,
  normalizeDomain,
  normalizeBaseUrl,
  parseExpiry,
  rupiah,
  inferStyle,
  homeKeyboard,
  recoverInterruptedOrders,
  checkResellers,
  netError,
  contactUrl,
  UserError,
  _state: { pending, chains, depositLastCheck, broadcast: () => broadcastJob }
};
