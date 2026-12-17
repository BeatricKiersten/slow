const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();
const { execFileSync } = require('child_process');

const DB_PATH = process.env.DB_PATH || '/usr/sbin/potatonc/potato.db';
const DOMAIN = String(process.env.DOMAIN || '').trim();
// Banner + info akun SSH (account-banner.js). Modul hilang = fitur dilewati.
let scAccountBanner = null;
try { scAccountBanner = require('./account-banner'); } catch (_) { scAccountBanner = null; }
const ZIVPN_CONFIG = process.env.ZIVPN_CONFIG || '/etc/zivpn/config.json';
const ZIVPN_SERVICE = process.env.ZIVPN_SERVICE || 'zivpn';
const ZIVPN_AUTH_MODE = String(process.env.ZIVPN_AUTH_MODE || 'http').trim().toLowerCase();
const UDPCUSTOM_CONFIG = process.env.UDPCUSTOM_CONFIG || '/root/udp/config.json';
const UDPCUSTOM_LISTEN_PORT = Number(process.env.UDPCUSTOM_LISTEN_PORT || 5667);
const UDPCUSTOM_SERVICE = String(process.env.UDPCUSTOM_SERVICE || 'sc-1forcr-udpcustom').trim() || 'sc-1forcr-udpcustom';
const DROPBEAR_PORT = String(process.env.DROPBEAR_PORT || '109').trim();
const DROPBEAR_ALT_PORT = String(process.env.DROPBEAR_ALT_PORT || '143').trim();
const SSHWS_QUOTA_STATE_FILE = String(process.env.SSHWS_QUOTA_STATE_FILE || '/var/lib/sc-1forcr/sshws-quota.tsv').trim();
const DEFAULT_TUNNEL_SHELL = '/usr/local/sbin/sc-1forcr-tunnel-shell';
const SSH_TUNNEL_SHELL = String(process.env.SSH_TUNNEL_SHELL || DEFAULT_TUNNEL_SHELL).trim() || DEFAULT_TUNNEL_SHELL;
const TELEGRAM_BOT_TOKEN = String(process.env.TELEGRAM_BOT_TOKEN || '').trim();
const TELEGRAM_CHAT_ID = String(process.env.TELEGRAM_CHAT_ID || '').trim();
const BOT_ACCOUNT_EVENT_WEBHOOK_URL = String(process.env.BOT_ACCOUNT_EVENT_WEBHOOK_URL || '').trim();
const BOT_ACCOUNT_EVENT_WEBHOOK_TOKEN = String(
  process.env.BOT_ACCOUNT_EVENT_WEBHOOK_TOKEN ||
  process.env.AUTH_TOKEN ||
  process.env.API_AUTH_TOKEN ||
  ''
).trim();
const ACTIVE_UDP_BACKEND = String(process.env.ACTIVE_UDP_BACKEND || '').trim().toLowerCase();
const CHECK_INTERVAL_MINUTES_RAW = Number(process.env.IPLIMIT_CHECK_INTERVAL_MINUTES || 5);
const CHECK_INTERVAL_MINUTES = Number.isFinite(CHECK_INTERVAL_MINUTES_RAW) && CHECK_INTERVAL_MINUTES_RAW > 0
  ? Math.floor(CHECK_INTERVAL_MINUTES_RAW)
  : 5;
const LOCK_MINUTES_RAW = Number(process.env.IPLIMIT_LOCK_MINUTES || 15);
const LOCK_MINUTES = Number.isFinite(LOCK_MINUTES_RAW) && LOCK_MINUTES_RAW > 0 ? Math.floor(LOCK_MINUTES_RAW) : 15;
const LOCK_HISTORY_RETENTION_DAYS_RAW = Number(process.env.IPLIMIT_LOCK_HISTORY_RETENTION_DAYS || 90);
const LOCK_HISTORY_RETENTION_DAYS = Number.isFinite(LOCK_HISTORY_RETENTION_DAYS_RAW)
  ? Math.min(3650, Math.max(7, Math.floor(LOCK_HISTORY_RETENTION_DAYS_RAW)))
  : 90;
const LOCK_HISTORY_PRUNE_STATE_FILE = '/var/lib/sc-1forcr/iplimit-history-prune-at';
const AUTO_LOCK_ENABLED = !/^(0|false|off|no)$/i.test(String(process.env.IPLIMIT_AUTO_LOCK_ENABLE || '1').trim());
const SLOWDNS_AUTO_LOCK_ENABLED = /^(1|true|on|yes)$/i.test(String(process.env.SLOWDNS_AUTO_LOCK_ENABLE || '1').trim());
const SLOWDNS_ACTIVITY_FILE = '/var/lib/sc-1forcr/iplimit-slowdns-activity.json';
// Pemilik stream SlowDNS dari sampel sebelumnya, untuk kuota stream yang sudah putus.
const SLOWDNS_QUOTA_STREAMS_FILE = '/var/lib/sc-1forcr/iplimit-slowdns-quota.json';
// Snapshot helper terakhir siklus ini; limit tunnel dan kuota memakai satu panggilan.
let lastSlowdnsSnapshot = null;
const SLOWDNS_LOCK_SECONDS = 15 * 60;
const LOCK_SECONDS = LOCK_MINUTES * 60;
const SSHWS_ACCOUNT_SESSION_HARD_LIMIT_RAW = Number(process.env.SSHWS_ACCOUNT_SESSION_HARD_LIMIT || 8);
const SSHWS_ACCOUNT_SESSION_HARD_LIMIT = Number.isFinite(SSHWS_ACCOUNT_SESSION_HARD_LIMIT_RAW)
  ? Math.min(64, Math.max(4, Math.floor(SSHWS_ACCOUNT_SESSION_HARD_LIMIT_RAW)))
  : 8;
const SSHWS_HARD_LIMIT_CONFIRM_CYCLES = 2;
const SSHWS_HARD_LIMIT_MIN_GAP_SECONDS = Math.max(30, CHECK_INTERVAL_MINUTES * 30);
const SSHWS_HARD_LIMIT_MAX_GAP_SECONDS = Math.max(180, (CHECK_INTERVAL_MINUTES * 120) + 60);
const XRAY_LIMIT_CONFIRM_CYCLES = 2;
const XRAY_LIMIT_MIN_GAP_SECONDS = Math.max(30, CHECK_INTERVAL_MINUTES * 30);
const XRAY_LIMIT_MAX_GAP_SECONDS = Math.max(180, (CHECK_INTERVAL_MINUTES * 120) + 60);
const LOCK_RECHECK_GRACE_SECONDS = Math.max(180, CHECK_INTERVAL_MINUTES * 120);
const XRAY_BLOCK_TCP_PORTS = String(process.env.XRAY_BLOCK_TCP_PORTS || '80,443')
  .split(',')
  .map((v) => Number(String(v || '').trim()))
  .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
const XRAY_RECENT_WINDOW_MINUTES_RAW = Number(process.env.XRAY_RECENT_WINDOW_MINUTES || 5);
const XRAY_RECENT_WINDOW_MINUTES = Number.isFinite(XRAY_RECENT_WINDOW_MINUTES_RAW) && XRAY_RECENT_WINDOW_MINUTES_RAW >= 5
  ? Math.min(Math.floor(XRAY_RECENT_WINDOW_MINUTES_RAW), 1440)
  : 5;
const XRAY_ACTIVE_WINDOW_SECONDS_RAW = Number(process.env.XRAY_ACTIVE_WINDOW_SECONDS || 60);
const XRAY_ACTIVE_WINDOW_SECONDS = Number.isFinite(XRAY_ACTIVE_WINDOW_SECONDS_RAW) && XRAY_ACTIVE_WINDOW_SECONDS_RAW >= 30
  ? Math.min(Math.floor(XRAY_ACTIVE_WINDOW_SECONDS_RAW), 1800)
  : 60;
const XRAY_MIN_HITS_PER_IP_RAW = Number(process.env.XRAY_MIN_HITS_PER_IP || 2);
const XRAY_MIN_HITS_PER_IP = Number.isFinite(XRAY_MIN_HITS_PER_IP_RAW) && XRAY_MIN_HITS_PER_IP_RAW >= 1
  ? Math.min(Math.floor(XRAY_MIN_HITS_PER_IP_RAW), 20)
  : 2;
const XRAY_IP_GROUP_MASK_RAW = Number(process.env.XRAY_IP_GROUP_MASK || 16);
const XRAY_IP_GROUP_MASK = Number.isFinite(XRAY_IP_GROUP_MASK_RAW) && XRAY_IP_GROUP_MASK_RAW >= 8 && XRAY_IP_GROUP_MASK_RAW <= 32
  ? Math.floor(XRAY_IP_GROUP_MASK_RAW)
  : 16;
const QUOTA_LOCK_ENABLED = !/^(0|false|off|no)$/i.test(String(process.env.QUOTA_LOCK_ENABLE || '1').trim());
const QUOTA_BYTES_PER_GB = 1024 * 1024 * 1024;
function normalizeXrayPath(raw, fallback = '/') {
  const source = String(raw || '').trim();
  const base = source || String(fallback || '/').trim() || '/';
  let path = base.startsWith('/') ? base : `/${base}`;
  path = path.replace(/\/+/g, '/');
  return path || '/';
}
function parseXrayPathList(raw, fallback) {
  const list = String(raw || '')
    .split(',')
    .map((v) => normalizeXrayPath(v, ''))
    .filter((v) => v && v !== '/')
    .filter((v, i, arr) => arr.indexOf(v) === i);
  if (list.length > 0) return list;
  return [normalizeXrayPath(fallback, '/')];
}
const XRAY_PATH_VMESS = parseXrayPathList(process.env.XRAY_PATHS_VMESS, '/vmess')[0];
const XRAY_PATH_VLESS = parseXrayPathList(process.env.XRAY_PATHS_VLESS, '/vless')[0];
const XRAY_PATH_TROJAN = parseXrayPathList(process.env.XRAY_PATHS_TROJAN, '/trojan')[0];
const XRAY_REAL_IP_ENABLE = /^(1|true|yes|on)$/i.test(String(process.env.XRAY_REAL_IP_ENABLE || '0').trim());
const XRAY_TRUSTED_PROXY_HEADER = 'X-SC-Real-IP-Proxy';
function withXrayRealIp(streamSettings) {
  if (!XRAY_REAL_IP_ENABLE) return streamSettings;
  return {
    ...streamSettings,
    sockopt: {
      ...(streamSettings?.sockopt || {}),
      trustedXForwardedFor: [XRAY_TRUSTED_PROXY_HEADER]
    }
  };
}
const XRAY_OUTBOUND_DOMAIN_STRATEGY = (() => {
  const value = String(process.env.XRAY_OUTBOUND_DOMAIN_STRATEGY || 'AsIs').trim().toLowerCase();
  if (value === 'asis') return 'AsIs';
  if (value === 'useip') return 'UseIP';
  if (value === 'useipv6') return 'UseIPv6';
  return 'UseIPv4';
})();
const XRAY_LOG_TAIL_LINES_RAW = Number(process.env.XRAY_LOG_TAIL_LINES || 8000);
const XRAY_LOG_TAIL_LINES = Number.isFinite(XRAY_LOG_TAIL_LINES_RAW) && XRAY_LOG_TAIL_LINES_RAW >= 1000
  ? Math.min(Math.floor(XRAY_LOG_TAIL_LINES_RAW), 60000)
  : 8000;
const RECENT_AUTH_WINDOW_MINUTES = Math.max(2, CHECK_INTERVAL_MINUTES);
const DROPBEAR_LOG_MAX_LINES_RAW = Number(process.env.DROPBEAR_LOG_MAX_LINES || 12000);
const DROPBEAR_LOG_MAX_LINES = Number.isFinite(DROPBEAR_LOG_MAX_LINES_RAW) && DROPBEAR_LOG_MAX_LINES_RAW >= 2000
  ? Math.min(Math.floor(DROPBEAR_LOG_MAX_LINES_RAW), 80000)
  : 12000;
const DROPBEAR_RECENT_LOG_MAX_LINES_RAW = Number(process.env.DROPBEAR_RECENT_LOG_MAX_LINES || 5000);
const DROPBEAR_RECENT_LOG_MAX_LINES = Number.isFinite(DROPBEAR_RECENT_LOG_MAX_LINES_RAW) && DROPBEAR_RECENT_LOG_MAX_LINES_RAW >= 500
  ? Math.min(Math.floor(DROPBEAR_RECENT_LOG_MAX_LINES_RAW), 30000)
  : 5000;
const UDPHC_LOG_LINES_CHECKER_RAW = Number(process.env.UDPHC_LOG_LINES_CHECKER || 6000);
const UDPHC_LOG_LINES_CHECKER = Number.isFinite(UDPHC_LOG_LINES_CHECKER_RAW) && UDPHC_LOG_LINES_CHECKER_RAW >= 1000
  ? Math.min(Math.floor(UDPHC_LOG_LINES_CHECKER_RAW), 60000)
  : 6000;
const ZIVPN_AUTH_LOG_LINES_RAW = Number(process.env.ZIVPN_AUTH_LOG_LINES || 8000);
const ZIVPN_AUTH_LOG_LINES = Number.isFinite(ZIVPN_AUTH_LOG_LINES_RAW) && ZIVPN_AUTH_LOG_LINES_RAW >= 1000
  ? Math.min(Math.floor(ZIVPN_AUTH_LOG_LINES_RAW), 60000)
  : 8000;
const ZIVPN_ACTIVE_WINDOW_SECONDS_RAW = Number(process.env.ZIVPN_ACTIVE_WINDOW_SECONDS || 90);
const ZIVPN_ACTIVE_WINDOW_SECONDS = Number.isFinite(ZIVPN_ACTIVE_WINDOW_SECONDS_RAW) && ZIVPN_ACTIVE_WINDOW_SECONDS_RAW >= 20
  ? Math.min(Math.floor(ZIVPN_ACTIVE_WINDOW_SECONDS_RAW), 1800)
  : 90;
const ZIVPN_HANDOFF_GRACE_SECONDS_RAW = Number(process.env.ZIVPN_HANDOFF_GRACE_SECONDS || 90);
const ZIVPN_HANDOFF_GRACE_SECONDS = Number.isFinite(ZIVPN_HANDOFF_GRACE_SECONDS_RAW) && ZIVPN_HANDOFF_GRACE_SECONDS_RAW >= 3
  ? Math.min(Math.floor(ZIVPN_HANDOFF_GRACE_SECONDS_RAW), 120)
  : 20;
const IPLIMIT_DEBUG = String(process.env.IPLIMIT_DEBUG || '0').trim() === '1';
const UDPCUSTOM_LOG_UNITS = Array.from(new Set([
  UDPCUSTOM_SERVICE,
  'sc-1forcr-udpcustom',
  'udp-custom',
  'udpcustom'
].map((v) => String(v || '').trim()).filter(Boolean)));
const ZIVPN_AUTH_LOG_UNITS = Array.from(new Set([
  String(process.env.SC_API_SERVICE || '').trim(),
  String(process.env.API_SERVICE_NAME || '').trim(),
  'sc-1forcr-api'
].map((v) => String(v || '').trim()).filter(Boolean)));

const db = new sqlite3.Database(DB_PATH);

function telegramNotifyToResult(chatId, text) {
  return new Promise((resolve) => {
    const target = String(chatId || '').trim();
    if (!TELEGRAM_BOT_TOKEN || !target || !text) {
      return resolve({ ok: false, statusCode: 0, error: 'telegram-not-configured' });
    }
    const marked = telegramMarkEntities(text);
    const entityParam = marked.entities.length ? `&entities=${encodeURIComponent(JSON.stringify(marked.entities))}` : '';
    const safeText = marked.text.replace(/[\uD800-\uDFFF]/gu, '\uFFFD');
    const payload = `chat_id=${encodeURIComponent(target)}&disable_web_page_preview=true&text=${encodeURIComponent(safeText)}${entityParam}`;
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const req = https.request({
      hostname: 'api.telegram.org',
      path: `/bot${TELEGRAM_BOT_TOKEN}/sendMessage`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(payload)
      }
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        if (size >= 8192) return;
        const part = Buffer.from(chunk);
        chunks.push(part);
        size += part.length;
      });
      res.on('end', () => {
        const statusCode = Number(res.statusCode || 0);
        const body = Buffer.concat(chunks).toString('utf8').slice(0, 8192);
        let parsed = null;
        try { parsed = body ? JSON.parse(body) : null; } catch (_) {}
        const ok = statusCode >= 200 && statusCode < 300 && parsed?.ok !== false;
        const error = ok ? '' : String(parsed?.description || `telegram-http-${statusCode || 0}`).slice(0, 500);
        finish({ ok, statusCode, error });
      });
    });
    req.on('error', (err) => finish({ ok: false, statusCode: 0, error: String(err?.message || 'telegram-request-error').slice(0, 500) }));
    req.setTimeout(4500, () => {
      try { req.destroy(); } catch (_) {}
      finish({ ok: false, statusCode: 0, error: 'telegram-timeout' });
    });
    req.write(payload);
    req.end();
  });
}

async function telegramNotifyTo(chatId, text) {
  const result = await telegramNotifyToResult(chatId, text);
  if (!result.ok && result.error !== 'telegram-not-configured') {
    console.error(`[iplimit-notify] Telegram gagal chat=${String(chatId || '-')} status=${result.statusCode || 0} error=${result.error}`);
  }
  return result.ok;
}

function telegramNotify(text) {
  return telegramNotifyTo(TELEGRAM_CHAT_ID, text);
}

// Tampilan notifikasi sama dengan api.js: bingkai bersudut kiri, judul tebal,
// penutup domain + waktu WIB. Plain text + entity, tanpa parse_mode.
const NOTIFY_TOP = '╭━━';
const NOTIFY_JOIN = '┣━━';
const NOTIFY_SUBRULE = '┣━━━━━━━━━━━━━━━━━━━━━━';
const NOTIFY_BOTTOM = '╰━━━━━━━━━━━━━━━━━━━━━━';
const NOTIFY_MARKS = {
  '\u0001': ['code', true], '\u0002': ['code', false],
  '\u0003': ['bold', true], '\u0004': ['bold', false],
  '\u0005': ['blockquote', true], '\u0006': ['blockquote', false],
  '\u0007': ['pre', true], '\u0008': ['pre', false]
};

function notifyBold(value) {
  const text = String(value ?? '').replace(/[\u0001-\u0008]/g, '');
  return text ? `\u0003${text}\u0004` : '';
}

function notifyCode(value) {
  const text = String(value ?? '').replace(/[\u0001-\u0008]/g, '');
  return text ? `\u0001${text}\u0002` : '';
}

function notifyEntity(type, offset, length) {
  return type === 'pre' ? { type, offset, length, language: 'copy' } : { type, offset, length };
}

// Penanda format -> entity Telegram (sama dengan telegramCodeEntities di api.js).
function telegramMarkEntities(markedText) {
  const entities = [];
  const openAt = {};
  let text = '';
  for (const ch of String(markedText || '')) {
    const mark = NOTIFY_MARKS[ch];
    if (!mark) {
      text += ch;
      continue;
    }
    const [type, isOpen] = mark;
    if (isOpen) {
      openAt[type] = text.length;
    } else {
      if (openAt[type] >= 0 && text.length > openAt[type]) entities.push(notifyEntity(type, openAt[type], text.length - openAt[type]));
      delete openAt[type];
    }
  }
  for (const [type, at] of Object.entries(openAt)) {
    if (at >= 0 && text.length > at) entities.push(notifyEntity(type, at, text.length - at));
  }
  entities.sort((a, b) => a.offset - b.offset);
  return { text, entities };
}

function notifyText(value) {
  return String(value ?? '').replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 200);
}

// WIB = UTC+7 tanpa DST; dihitung manual supaya tidak bergantung data ICU Node.
function notifyTimeWib(ms = Date.now()) {
  const d = new Date(Number(ms) + 7 * 3600 * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(d.getUTCDate())}-${pad(d.getUTCMonth() + 1)}-${d.getUTCFullYear()} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} WIB`;
}

function notifyRow(label, value) {
  const text = notifyText(value);
  if (!text || text === '-') return null;
  return `${String(label).padEnd(9, ' ')}: ${text}`;
}

function notifyMessage(title, sections = [], note = '') {
  const lines = [`${NOTIFY_TOP}〔 ${notifyBold(String(title || 'SC 1FORCR'))} 〕`];
  let count = 0;
  for (const section of sections) {
    const body = (section?.lines || []).filter((line) => line !== null && line !== undefined && line !== false);
    if (!body.some((line) => String(line).trim())) continue;
    if (section.title) lines.push(`${NOTIFY_JOIN}〔 ${notifyBold(section.title)} 〕`);
    else if (count > 0) lines.push(NOTIFY_SUBRULE);
    // Baris biasa masuk kutipan (garis kiri Telegram yang menyambung). Kotak
    // salin (pre) tidak boleh di dalam kutipan, jadi memutus kutipan. Bagian
    // plain (judul link/payload) tidak dikutip. Kutipan tidak boleh kosong.
    let run = [];
    const flush = () => {
      while (run.length && !run[0].trim()) run.shift();
      while (run.length && !run[run.length - 1].trim()) run.pop();
      if (!run.length) return;
      if (!section.plain) {
        run[0] = `\u0005${run[0]}`;
        run[run.length - 1] = `${run[run.length - 1]}\u0006`;
      }
      lines.push(...run);
      run = [];
    };
    for (const line of body.join('\n').replace(/[\u0005\u0006]/g, '').split('\n')) {
      if (line.startsWith('\u0007')) {
        flush();
        lines.push(line);
      } else if (!section.plain || line.trim()) {
        run.push(line);
      }
    }
    flush();
    count += 1;
  }
  if (note) lines.push(note);
  lines.push(NOTIFY_BOTTOM, `SC 1FORCR • ${notifyText(DOMAIN) || '-'}`, notifyTimeWib());
  return lines.join('\n');
}

function notifyOwnerId(...values) {
  for (const value of values) {
    const n = Number(value || 0);
    if (Number.isInteger(n) && n !== 0) return `ID ${n}`;
  }
  return '';
}

function notifyServiceLabel(service) {
  const s = String(service || '').trim().toLowerCase();
  if (s.includes('ssh') || s.includes('zivpn') || s.includes('udphc')) return 'SSH';
  return notifyText(service).toUpperCase() || '-';
}

function notifyLimitIp(value) {
  const n = Math.floor(Number(value || 0));
  return Number.isFinite(n) && n > 0 ? String(n) : 'Tanpa batas';
}

function notifyExpiry(value) {
  const raw = notifyText(value);
  const m = /^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}))?/.exec(raw);
  if (!m) return raw === '-' ? '' : raw;
  return m[2] ? `${m[1]} ${m[2]}` : m[1];
}

function notifyParseLocalDate(value) {
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?/.exec(String(value || '').trim());
  if (!m) return null;
  const d = new Date(
    Number(m[1]), Number(m[2]) - 1, Number(m[3]),
    m[4] === undefined ? 23 : Number(m[4]),
    m[5] === undefined ? 59 : Number(m[5]),
    m[6] === undefined ? 59 : Number(m[6])
  );
  return Number.isFinite(d.getTime()) ? d : null;
}

// Tanggal yang mudah dibaca orang awam: "Selasa, 15 Desember 2026 • 18:09".
// date_exp disimpan sebagai jam lokal VPS (bawaan WIB), jadi dibaca dan
// dicetak dengan jam lokal juga.
const NOTIFY_DAY_NAMES = ['Minggu', 'Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu'];
const NOTIFY_MONTH_NAMES = ['Januari', 'Februari', 'Maret', 'April', 'Mei', 'Juni', 'Juli', 'Agustus', 'September', 'Oktober', 'November', 'Desember'];

function notifyHumanDateFrom(d, withTime = true) {
  if (!(d instanceof Date) || !Number.isFinite(d.getTime())) return '';
  const day = `${NOTIFY_DAY_NAMES[d.getDay()]}, ${d.getDate()} ${NOTIFY_MONTH_NAMES[d.getMonth()]} ${d.getFullYear()}`;
  if (!withTime) return day;
  return `${day} • ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function notifyHumanDate(value) {
  const raw = String(value ?? '').trim();
  if (!raw || raw === '-') return '';
  const d = notifyParseLocalDate(raw);
  if (!d) return raw.slice(0, 40);
  return notifyHumanDateFrom(d, /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(raw));
}

// Sisa waktu: "30 hari lagi", "5 jam lagi", "sudah berakhir".
function notifyRemaining(value) {
  const d = notifyParseLocalDate(String(value ?? '').trim());
  if (!d) return '';
  const minutes = Math.round((d.getTime() - Date.now()) / 60000);
  if (minutes <= 0) return 'sudah berakhir';
  if (minutes < 60) return `${minutes} menit lagi`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} jam lagi`;
  return `${Math.floor(hours / 24)} hari lagi`;
}

function postJsonResult(urlRaw, payload, token = '') {
  return new Promise((resolve) => {
    if (!urlRaw || !payload) return resolve({ ok: false, statusCode: 0, error: 'webhook-not-configured' });
    let url;
    try {
      url = new URL(urlRaw);
    } catch (_) {
      return resolve({ ok: false, statusCode: 0, error: 'webhook-url-invalid' });
    }
    if (!['http:', 'https:'].includes(url.protocol)) {
      return resolve({ ok: false, statusCode: 0, error: 'webhook-protocol-invalid' });
    }
    const body = JSON.stringify(payload);
    const headers = {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body)
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
      headers['X-SC-Event-Token'] = token;
    }
    const client = url.protocol === 'https:' ? https : http;
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const req = client.request({
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port || (url.protocol === 'https:' ? 443 : 80),
      path: `${url.pathname || '/'}${url.search || ''}`,
      method: 'POST',
      headers
    }, (res) => {
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        if (size >= 8192) return;
        const part = Buffer.from(chunk);
        chunks.push(part);
        size += part.length;
      });
      res.on('end', () => {
        const statusCode = Number(res.statusCode || 0);
        const ok = statusCode >= 200 && statusCode < 300;
        const responseText = Buffer.concat(chunks).toString('utf8').slice(0, 500).trim();
        finish({ ok, statusCode, error: ok ? '' : (responseText || `webhook-http-${statusCode || 0}`) });
      });
    });
    req.on('error', (err) => finish({ ok: false, statusCode: 0, error: String(err?.message || 'webhook-request-error').slice(0, 500) }));
    req.setTimeout(4500, () => {
      try { req.destroy(); } catch (_) {}
      finish({ ok: false, statusCode: 0, error: 'webhook-timeout' });
    });
    req.write(body);
    req.end();
  });
}

async function postJson(urlRaw, payload, token = '') {
  const result = await postJsonResult(urlRaw, payload, token);
  if (!result.ok && result.error !== 'webhook-not-configured') {
    console.error(`[iplimit-notify] Webhook gagal status=${result.statusCode || 0} error=${result.error}`);
  }
  return result.ok;
}

async function notifyAccountBotMultiLogin(event) {
  try {
    if (!BOT_ACCOUNT_EVENT_WEBHOOK_URL || !BOT_ACCOUNT_EVENT_WEBHOOK_TOKEN) return false;
    return await postJson(BOT_ACCOUNT_EVENT_WEBHOOK_URL, event, BOT_ACCOUNT_EVENT_WEBHOOK_TOKEN);
  } catch (_) {
    return false;
  }
}

function normalizeMultiLoginEvidence(service, detected, ips = [], extra = null) {
  const serviceKey = String(service || '').trim().toLowerCase();
  const isXray = ['vmess', 'vless', 'trojan'].includes(serviceKey);
  const sourceIps = Array.from(new Set(
    (Array.isArray(ips) ? ips : []).map((ip) => String(ip || '').trim()).filter(Boolean)
  ));
  const effective = Math.max(0, Number(extra?.detected_effective || detected || 0));
  const observedRaw = Math.max(0, Number(extra?.observed_ip_raw_count || extra?.detected_raw || sourceIps.length || effective));
  const displayIps = isXray
    ? xrayRepresentativeIps(new Set(sourceIps), XRAY_IP_GROUP_MASK)
    : sourceIps;
  return {
    effective,
    // Beberapa webhook lama menampilkan detected_raw sebagai jumlah device.
    // Untuk Xray field legacy ini harus mengikuti hasil grouping efektif.
    reportedRaw: isXray ? effective : observedRaw,
    observedRaw,
    ips: displayIps.slice(0, 8),
    label: String(extra?.device_detected_label || '').trim()
      || (isXray && observedRaw > effective
        ? `${effective} jaringan aktif (${observedRaw} IP mentah teramati; IP operator/dual-stack digabung)`
        : '')
  };
}

function buildMultiLoginMessage(event) {
  const list = Array.isArray(event?.ips) ? event.ips.filter(Boolean).slice(0, 8) : [];
  const isXray = ['vmess', 'vless', 'trojan'].includes(String(event?.service || '').trim().toLowerCase());
  const isSlowdns = String(event?.service || '').trim().toLowerCase() === 'slowdns';
  const detected = Number(event?.detected || 0);
  const observed = Number(event?.observed_ip_raw_count || 0);
  const label = notifyText(event?.device_detected_label);
  return notifyMessage('AKUN DIKUNCI: MULTI LOGIN', [
    {
      lines: [
        notifyRow('Layanan', notifyServiceLabel(event?.service)),
        notifyRow('Username', event?.username),
        notifyRow(isSlowdns ? 'Limit tunnel' : 'Limit IP', notifyLimitIp(event?.limitip)),
        notifyRow('Deteksi', `${detected} ${isSlowdns ? 'tunnel' : isXray ? 'jaringan' : 'IP'}`),
        notifyRow('Dibuka', `otomatis ${Number(event?.unlock_minutes || LOCK_MINUTES || 15)} menit lagi`),
        notifyRow('Pembeli', notifyOwnerId(event?.owner_telegram_id, event?.owner_telegram_chat_id))
      ]
    },
    {
      title: 'BUKTI',
      lines: [
        notifyRow('Alasan', event?.lock_reason),
        label || (observed > detected ? `${observed} IP mentah teramati` : null),
        ...list.map((ip, idx) => `${idx + 1}. ${notifyText(ip)}`)
      ]
    }
  ]);
}

async function deliverMultiLoginNotifications(event, historyId = 0, previous = null) {
  const ownerIdNum = Number(event?.owner_telegram_id || 0);
  const ownerChatIdNum = Number(event?.owner_telegram_chat_id || 0);
  const hasOwnerTarget = ownerIdNum > 0 || ownerChatIdNum > 0;
  let adminStatus = String(previous?.admin_notify_status || 'pending');
  let webhookStatus = String(previous?.webhook_notify_status || 'pending');
  let adminAttempts = Number(previous?.admin_notify_attempts || 0);
  let webhookAttempts = Number(previous?.webhook_notify_attempts || 0);
  let adminError = String(previous?.admin_notify_error || '');
  let webhookError = String(previous?.webhook_notify_error || '');

  if (!['sent', 'skipped'].includes(webhookStatus)) {
    if (!hasOwnerTarget) {
      webhookStatus = 'skipped';
      webhookError = 'owner-telegram-id-missing';
    } else if (!BOT_ACCOUNT_EVENT_WEBHOOK_URL || !BOT_ACCOUNT_EVENT_WEBHOOK_TOKEN) {
      webhookStatus = 'pending';
      webhookError = 'webhook-not-configured';
    } else {
      webhookAttempts += 1;
      const result = await postJsonResult(BOT_ACCOUNT_EVENT_WEBHOOK_URL, event, BOT_ACCOUNT_EVENT_WEBHOOK_TOKEN);
      webhookStatus = result.ok ? 'sent' : 'failed';
      webhookError = result.ok ? '' : String(result.error || `webhook-http-${result.statusCode || 0}`).slice(0, 500);
      if (!result.ok) {
        console.error(`[iplimit-notify] webhook MULTI_LOGIN gagal user=${event.username} attempt=${webhookAttempts} status=${result.statusCode || 0} error=${webhookError}`);
      }
    }
  }

  if (!['sent', 'skipped'].includes(adminStatus)) {
    if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_CHAT_ID) {
      adminStatus = 'pending';
      adminError = 'telegram-not-configured';
    } else {
      adminAttempts += 1;
      const result = await telegramNotifyToResult(TELEGRAM_CHAT_ID, buildMultiLoginMessage(event));
      adminStatus = result.ok ? 'sent' : 'failed';
      adminError = result.ok ? '' : String(result.error || `telegram-http-${result.statusCode || 0}`).slice(0, 500);
      if (!result.ok) {
        console.error(`[iplimit-notify] Telegram MULTI_LOGIN gagal user=${event.username} attempt=${adminAttempts} status=${result.statusCode || 0} error=${adminError}`);
      }
    }
  }

  if (Number(historyId || 0) > 0) {
    await run(
      `UPDATE iplimit_lock_history
       SET admin_notify_status=?, webhook_notify_status=?,
           admin_notify_attempts=?, webhook_notify_attempts=?,
           admin_notify_error=?, webhook_notify_error=?
       WHERE id=?`,
      [adminStatus, webhookStatus, adminAttempts, webhookAttempts, adminError, webhookError, Number(historyId)]
    ).catch((err) => {
      console.error(`[iplimit-notify] gagal menyimpan status notifikasi history_id=${historyId}: ${err?.message || err}`);
    });
  }
  return { adminStatus, webhookStatus };
}

// --- Alamat callback bot: hanya alamat publik (V.1FSC.163) ---------------
// Isi blok ini identik di api.js dan iplimit-checker.js.
function scBotIpv4Private(ip) {
  const p = String(ip || '').split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && p[2] === 0) ||
    (a === 198 && (b === 18 || b === 19));
}
function scBotIpPrivate(raw) {
  const ip = String(raw || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  const kind = require('net').isIP(ip);
  if (kind === 4) return scBotIpv4Private(ip);
  if (kind !== 6) return true;
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return scBotIpv4Private(mapped[1]);
  if (ip === '::' || ip === '::1' || ip.startsWith('::ffff:')) return true;
  const head = parseInt(ip.split(':')[0] || '0', 16);
  return (head & 0xfe00) === 0xfc00 || (head & 0xffc0) === 0xfe80 || (head & 0xff00) === 0xff00;
}
function scBotCallbackUrl(raw) {
  const text = String(raw || '').trim();
  if (!text || text.length > 300) return '';
  let url;
  try { url = new URL(text); } catch (_) { return ''; }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) return '';
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return '';
  if (require('net').isIP(host)) {
    if (scBotIpPrivate(host)) return '';
  } else if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) {
    return '';
  }
  return url.href;
}
// --- akhir blok alamat callback bot ---------------------------------------

// Event lock untuk bot yang mendaftarkan alamatnya lewat API (sc_bot_callbacks).
// Dikirim hanya saat ada akun yang terkunci; gagal = dicoba lagi di putaran
// checker berikutnya (maks 12 kali dalam 24 jam). Body ditandatangani
// HMAC-SHA256 dengan auth key server, jadi key tidak pernah ikut terkirim.
const SERVER_API_TOKEN = String(process.env.API_AUTH_TOKEN || process.env.AUTH_TOKEN || '').trim();
const BOT_EVENT_CALLBACK_TTL_SECONDS = 7 * 86400;
const BOT_EVENT_MAX_AGE_SECONDS = 86400;
const BOT_EVENT_MAX_ATTEMPTS = 12;
const BOT_EVENT_BATCH = 20;
const BOT_EVENT_PARALLEL = 4;
const BOT_EVENT_TIMEOUT_MS = 5000;

function botEventAccountType(service, accountType) {
  const type = String(accountType || '').trim().toLowerCase();
  if (['ssh', 'vmess', 'vless', 'trojan'].includes(type)) return type;
  const svc = String(service || '').trim().toLowerCase();
  return ['vmess', 'vless', 'trojan'].includes(svc) ? svc : 'ssh';
}

function botEventOrigin(raw) {
  try { return new URL(String(raw || '')).origin.toLowerCase(); } catch (_) { return ''; }
}

async function queueBotEvent(event, nowTs = Math.floor(Date.now() / 1000)) {
  try {
    if (!SERVER_API_TOKEN || !event?.event || !event?.username) return 0;
    const rows = await all('SELECT url FROM sc_bot_callbacks WHERE last_seen >= ?', [nowTs - BOT_EVENT_CALLBACK_TTL_SECONDS]).catch(() => []);
    // Multi login yang sudah dikirim webhook manual ke bot yang sama tidak dikirim dua kali.
    const manualOrigin = BOT_ACCOUNT_EVENT_WEBHOOK_URL && BOT_ACCOUNT_EVENT_WEBHOOK_TOKEN &&
      event.event === 'MULTI_LOGIN' && (Number(event.owner_telegram_id || 0) > 0 || Number(event.owner_telegram_chat_id || 0) > 0)
      ? botEventOrigin(BOT_ACCOUNT_EVENT_WEBHOOK_URL)
      : '';
    const targets = rows
      .map((row) => scBotCallbackUrl(row?.url))
      .filter((url) => url && !(manualOrigin && botEventOrigin(url) === manualOrigin));
    if (!targets.length) return 0;
    const out = await run(
      'INSERT INTO sc_bot_events(event, payload_json, created_at) VALUES(?, ?, ?)',
      [String(event.event), JSON.stringify(event), nowTs]
    );
    const id = Number(out?.lastID || 0);
    if (!id) return 0;
    for (const url of targets) {
      await run('INSERT OR IGNORE INTO sc_bot_event_deliveries(event_id, url) VALUES(?, ?)', [id, url]);
    }
    return id;
  } catch (err) {
    console.error(`[bot-event] gagal mengantrekan ${event?.event || '-'} user=${event?.username || '-'}: ${err?.message || err}`);
    return 0;
  }
}

// Alamat bot di-resolve sekali lalu dipakai untuk koneksi itu (tidak bisa
// diganti DNS ke IP privat di antara pengecekan dan koneksi).
async function botEventTarget(url) {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (require('net').isIP(host)) {
    return scBotIpPrivate(host) ? null : { address: host, family: require('net').isIP(host) };
  }
  const list = await require('dns').promises.lookup(host, { all: true, verbatim: true });
  if (!list.length || list.some((item) => scBotIpPrivate(item.address))) return null;
  return list[0];
}

async function postBotEvent(urlRaw, payload) {
  const safe = scBotCallbackUrl(urlRaw);
  if (!safe) return { ok: false, statusCode: 0, error: 'callback-url-invalid', final: true };
  const url = new URL(safe);
  let target;
  try {
    target = await botEventTarget(url);
  } catch (err) {
    return { ok: false, statusCode: 0, error: `dns: ${String(err?.code || err?.message || err).slice(0, 80)}` };
  }
  if (!target) return { ok: false, statusCode: 0, error: 'callback-private-address', final: true };
  const body = JSON.stringify(payload);
  const signature = crypto.createHmac('sha256', SERVER_API_TOKEN).update(body).digest('hex');
  const client = url.protocol === 'https:' ? https : http;
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const req = client.request({
      protocol: url.protocol,
      hostname: url.hostname.replace(/^\[|\]$/g, ''),
      port: url.port || (url.protocol === 'https:' ? 443 : 80),
      path: `${url.pathname || '/'}${url.search || ''}`,
      method: 'POST',
      lookup: (_host, opts, cb) => (opts && opts.all
        ? cb(null, [{ address: target.address, family: target.family }])
        : cb(null, target.address, target.family)),
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(body),
        'User-Agent': 'sc-1forcr-iplimit',
        'X-SC-Signature': `v1=${signature}`,
        'X-SC-Domain': DOMAIN || ''
      }
    }, (res) => {
      const statusCode = Number(res.statusCode || 0);
      res.resume();
      res.on('end', () => finish({
        ok: statusCode >= 200 && statusCode < 300,
        statusCode,
        error: statusCode >= 200 && statusCode < 300 ? '' : `http-${statusCode}`,
        // Bot menolak (tidak kenal server / format salah): jangan diulang.
        final: [400, 401, 403, 404, 410].includes(statusCode)
      }));
    });
    req.on('error', (err) => finish({ ok: false, statusCode: 0, error: String(err?.code || err?.message || 'request-error').slice(0, 120) }));
    req.setTimeout(BOT_EVENT_TIMEOUT_MS, () => {
      try { req.destroy(); } catch (_) {}
      finish({ ok: false, statusCode: 0, error: 'timeout' });
    });
    req.end(body);
  });
}

async function deliverBotEventRow(row, nowTs) {
  let event = null;
  try { event = JSON.parse(String(row.payload_json || '')); } catch (_) {}
  const attempts = Number(row.attempts || 0) + 1;
  let result;
  if (!event || typeof event !== 'object') {
    result = { ok: false, error: 'payload-invalid', final: true };
  } else {
    result = await postBotEvent(row.url, {
      ...event,
      event_id: `${row.event_id}-${row.created_at}`,
      source_domain: DOMAIN || null,
      attempt: attempts,
      sent_at: new Date(nowTs * 1000).toISOString()
    });
  }
  const status = result.ok ? 'sent' : (result.final ? 'rejected' : (attempts >= BOT_EVENT_MAX_ATTEMPTS ? 'failed' : 'pending'));
  await run(
    'UPDATE sc_bot_event_deliveries SET status=?, attempts=?, last_error=? WHERE event_id=? AND url=?',
    [status, attempts, String(result.error || '').slice(0, 200), row.event_id, row.url]
  ).catch(() => {});
  if (result.ok) {
    await run("UPDATE sc_bot_callbacks SET last_ok_at=?, last_error='' WHERE url=?", [nowTs, row.url]).catch(() => {});
  } else {
    await run('UPDATE sc_bot_callbacks SET last_error=?, last_error_at=? WHERE url=?', [String(result.error || 'gagal').slice(0, 200), nowTs, row.url]).catch(() => {});
    console.error(`[bot-event] kirim ${String(event?.event || '-')} user=${String(event?.username || '-')} ke ${botEventOrigin(row.url)} gagal (percobaan ${attempts}): ${result.error || '-'}`);
  }
}

async function flushBotEvents(nowTs = Math.floor(Date.now() / 1000)) {
  try {
    const rows = await all(
      `SELECT d.event_id, d.url, d.attempts, e.payload_json, e.created_at
       FROM sc_bot_event_deliveries d JOIN sc_bot_events e ON e.id=d.event_id
       WHERE d.status='pending' AND d.attempts < ? AND e.created_at >= ?
       ORDER BY d.event_id ASC LIMIT ?`,
      [BOT_EVENT_MAX_ATTEMPTS, nowTs - BOT_EVENT_MAX_AGE_SECONDS, BOT_EVENT_BATCH]
    ).catch(() => []);
    for (let i = 0; i < rows.length; i += BOT_EVENT_PARALLEL) {
      await Promise.all(rows.slice(i, i + BOT_EVENT_PARALLEL).map((row) => deliverBotEventRow(row, nowTs)));
    }
    const old = nowTs - (3 * 86400);
    await run('DELETE FROM sc_bot_event_deliveries WHERE event_id IN (SELECT id FROM sc_bot_events WHERE created_at < ?)', [old]).catch(() => {});
    await run('DELETE FROM sc_bot_events WHERE created_at < ?', [old]).catch(() => {});
    await run('DELETE FROM sc_bot_callbacks WHERE last_seen < ?', [nowTs - BOT_EVENT_CALLBACK_TTL_SECONDS]).catch(() => {});
    return rows.length;
  } catch (err) {
    console.error(`[bot-event] gagal mengirim antrean: ${err?.message || err}`);
    return 0;
  }
}

async function notifyMultiLoginLock(service, username, limitip, detected, ips = [], ownerId = null, ownerChatId = null, extra = null, historyId = 0) {
  try {
    const ownerIdNum = Number(ownerId || 0);
    const ownerChatIdNum = Number(ownerChatId || 0);
    const evidence = normalizeMultiLoginEvidence(service, detected, ips, extra);
    const event = {
      event: 'MULTI_LOGIN',
      action: 'LOCK_TMP',
      source_domain: DOMAIN || null,
      service: String(service || '-').toUpperCase(),
      username: String(username || '-'),
      limitip: Number(limitip || 0),
      detected: evidence.effective,
      detected_raw: evidence.reportedRaw > 0 ? evidence.reportedRaw : null,
      detected_effective: evidence.effective,
      observed_ip_raw_count: evidence.observedRaw > 0 ? evidence.observedRaw : null,
      device_detected_label: evidence.label || null,
      lock_reason: String(extra?.lock_reason || '').trim() || null,
      ips: evidence.ips,
      unlock_minutes: Number(extra?.unlock_minutes || LOCK_MINUTES || 15),
      owner_telegram_id: ownerIdNum > 0 ? ownerIdNum : null,
      owner_telegram_chat_id: ownerChatIdNum > 0 ? ownerChatIdNum : (ownerIdNum > 0 ? ownerIdNum : null),
      occurred_at: new Date().toISOString()
    };
    const nowTs = Math.floor(Date.now() / 1000);
    await queueBotEvent({
      event: 'MULTI_LOGIN',
      action: 'LOCK_TMP',
      account_type: botEventAccountType(service, extra?.account_type),
      service: event.service,
      username: event.username,
      limitip: event.limitip,
      detected: event.detected,
      device_detected_label: event.device_detected_label,
      lock_reason: event.lock_reason,
      unlock_minutes: event.unlock_minutes,
      locked_at: nowTs,
      locked_until: nowTs + Math.round(Number(event.unlock_minutes || 0) * 60),
      owner_telegram_id: event.owner_telegram_id,
      owner_telegram_chat_id: event.owner_telegram_chat_id,
      occurred_at: event.occurred_at
    }, nowTs);
    return await deliverMultiLoginNotifications(event, historyId);
  } catch (err) {
    console.error(`[iplimit-notify] MULTI_LOGIN gagal diproses user=${String(username || '-')}: ${err?.message || err}`);
    return { adminStatus: 'failed', webhookStatus: 'failed' };
  }
}

async function notifyLongTermIpWarning(username, limitip, detected, ips = [], nowTs = 0) {
  const user = String(username || '').trim();
  const count = Math.max(0, Number(detected || 0));
  const limit = Math.max(0, Number(limitip || 0));
  const ts = Math.max(0, Number(nowTs || Math.floor(Date.now() / 1000)));
  if (!user || count < 1 || limit < 1 || ts < 1) return false;

  const previous = await get(
    "SELECT detected, last_alert_at FROM iplimit_longterm_alerts WHERE account_type='ssh' AND LOWER(username)=LOWER(?)",
    [user]
  ).catch(() => null);
  const previousCount = Math.max(0, Number(previous?.detected || 0));
  const previousAt = Math.max(0, Number(previous?.last_alert_at || 0));
  const cooldownSeconds = 24 * 3600;
  if (previousAt > 0 && count <= previousCount && (ts - previousAt) < cooldownSeconds) return false;

  const list = Array.from(new Set((Array.isArray(ips) ? ips : []).map((v) => String(v || '').trim()).filter(Boolean))).slice(0, 8);
  const message = notifyMessage('PERINGATAN RIWAYAT IP', [
    {
      lines: [
        notifyRow('Layanan', 'SSH'),
        notifyRow('Username', user),
        notifyRow('Limit IP', notifyLimitIp(limit)),
        notifyRow('IP 24 jam', String(count))
      ]
    },
    { title: 'IP TERAKHIR', lines: list.map((ip, idx) => `${idx + 1}. ${notifyText(ip)}`) }
  ], 'Hanya catatan audit, akun tidak dikunci.');

  console.warn(`[iplimit-warning] user=${user} ip24h=${count} limit=${limit} action=no-lock`);
  if (TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_ID) {
    const result = await telegramNotifyToResult(TELEGRAM_CHAT_ID, message).catch((err) => ({ ok: false, error: err?.message || String(err) }));
    if (!result?.ok) {
      console.error(`[iplimit-warning] Telegram gagal user=${user} error=${result?.error || result?.statusCode || 'unknown'}`);
    }
  }

  await run(
    `INSERT INTO iplimit_longterm_alerts(account_type, username, detected, ips_json, last_alert_at)
     VALUES('ssh', ?, ?, ?, ?)
     ON CONFLICT(account_type, username) DO UPDATE SET
       detected=excluded.detected,
       ips_json=excluded.ips_json,
       last_alert_at=excluded.last_alert_at`,
    [user.toLowerCase(), count, JSON.stringify(list), ts]
  ).catch(() => {});
  return true;
}

function bytesToGbText(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return '0 GB';
  return `${(n / QUOTA_BYTES_PER_GB).toFixed(2).replace(/\.00$/, '')} GB`;
}

async function notifyQuotaLock(service, username, quotaBytes, usedBytes, ownerId = null, ownerChatId = null) {
  try {
    const ownerIdNum = Number(ownerId || 0);
    const ownerChatIdNum = Number(ownerChatId || 0);
    const ownerChatTarget = Number.isInteger(ownerChatIdNum) && ownerChatIdNum !== 0 ? String(ownerChatIdNum) : '';
    const ownerIdTarget = Number.isInteger(ownerIdNum) && ownerIdNum !== 0 ? String(ownerIdNum) : '';
    const ownerTarget = ownerChatTarget || ownerIdTarget;
    const event = {
      event: 'QUOTA_EXCEEDED',
      action: 'LOCK_QUOTA',
      source_domain: DOMAIN || null,
      service: String(service || '-').toUpperCase(),
      username: String(username || '-'),
      quota_bytes: Number(quotaBytes || 0),
      used_bytes: Number(usedBytes || 0),
      owner_telegram_id: ownerIdNum > 0 ? ownerIdNum : null,
      owner_telegram_chat_id: ownerChatTarget ? ownerChatIdNum : (ownerIdNum > 0 ? ownerIdNum : null),
      at: new Date().toISOString()
    };
    const nowTs = Math.floor(Date.now() / 1000);
    await queueBotEvent({
      event: 'QUOTA_EXCEEDED',
      action: 'LOCK_QUOTA',
      account_type: botEventAccountType(service),
      service: event.service,
      username: event.username,
      quota_bytes: event.quota_bytes,
      used_bytes: event.used_bytes,
      locked_at: nowTs,
      owner_telegram_id: event.owner_telegram_id,
      owner_telegram_chat_id: event.owner_telegram_chat_id,
      occurred_at: event.at
    }, nowTs);
    await notifyAccountBotMultiLogin(event);
    if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_CHAT_ID) return;
    const usageLines = [
      notifyRow('Layanan', notifyServiceLabel(service)),
      notifyRow('Username', username),
      notifyRow('Quota', bytesToGbText(quotaBytes)),
      notifyRow('Terpakai', bytesToGbText(usedBytes))
    ];
    const msg = notifyMessage('AKUN DIKUNCI: QUOTA HABIS', [
      { lines: [...usageLines, notifyRow('Pembeli', notifyOwnerId(ownerIdNum, ownerChatIdNum))] }
    ], 'Terbuka lagi setelah quota ditambah atau akun diperpanjang.');
    await telegramNotify(msg);
    if (ownerTarget && ownerTarget !== String(TELEGRAM_CHAT_ID || '').trim()) {
      // Pesan untuk pemilik akun: tanpa ID Telegram dan data internal lain.
      const ownerMsg = notifyMessage('QUOTA AKUN HABIS', [
        { lines: usageLines }
      ], 'Akun dikunci otomatis. Hubungi admin untuk menambah quota.');
      await telegramNotifyTo(ownerTarget, ownerMsg);
    }
  } catch (_) {}
}

async function notifyExpiredAccount(service, username, exp, limitip = 0, ownerId = null, ownerChatId = null) {
  try {
    if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_CHAT_ID) return;
    const user = String(username || '-').trim() || '-';
    const msg = notifyMessage('AKUN EXPIRED', [
      {
        lines: [
          notifyRow('Layanan', notifyServiceLabel(service)),
          notifyRow('Username', user),
          /^trial/i.test(user) ? notifyRow('Kategori', 'Trial') : null,
          notifyRow('Berakhir', notifyHumanDate(exp)),
          notifyRow('Pembeli', notifyOwnerId(ownerId, ownerChatId))
        ]
      }
    ]);
    await telegramNotify(msg);
  } catch (_) {}
}
async function notifyExpiredAccountsBatch(service, accounts = []) {
  try {
    if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_CHAT_ID) return;
    const list = await filterStillExpiredBatchForNotify(service, accounts);
    if (list.length === 0) return;
    const rows = list.slice(0, 30).map((acc, idx) => {
      const user = notifyText(acc?.username) || '-';
      const exp = notifyExpiry(acc?.exp || acc?.date_exp);
      return `${idx + 1}. ${user}${exp ? ` • ${exp}` : ''}`;
    });
    const msg = notifyMessage(`AKUN EXPIRED (${list.length})`, [
      { lines: [notifyRow('Layanan', notifyServiceLabel(service))] },
      { title: 'DAFTAR AKUN', lines: [...rows, list.length > 30 ? `+${list.length - 30} akun lainnya` : null] }
    ]);
    await telegramNotify(msg);
  } catch (_) {}
}
function expiredNotifyTableForService(service) {
  const s = String(service || '').trim().toLowerCase();
  if (s.includes('ssh') || s.includes('zivpn') || s.includes('udphc')) return 'account_sshs';
  if (s === 'vmess') return 'account_vmesses';
  if (s === 'vless') return 'account_vlesses';
  if (s === 'trojan') return 'account_trojans';
  return '';
}
async function filterStillExpiredBatchForNotify(service, accounts = []) {
  const list = Array.isArray(accounts) ? accounts : [];
  if (list.length === 0) return [];
  const table = expiredNotifyTableForService(service);
  if (!table) return list;
  const out = [];
  const today = ymdLocalNow();
  for (const acc of list) {
    const username = String(acc?.username || '').trim();
    const expectedExp = String(acc?.date_exp || acc?.exp || acc?.expired || '').trim();
    if (!username || !expectedExp) continue;
    const row = await get(
      `SELECT status, date_exp FROM ${table} WHERE LOWER(username)=LOWER(?) LIMIT 1`,
      [username]
    ).catch(() => null);
    const status = String(row?.status || '').trim().toUpperCase();
    const currentExp = String(row?.date_exp || '').trim();
    if (!row || currentExp !== expectedExp) continue;
    if (!['EXPIRED', 'RECOVERY', 'KADALUARSA'].includes(status)) continue;
    if (!isExpiredDate(currentExp, today)) continue;
    out.push(acc);
  }
  return out;
}

function run(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function onRun(err) {
      if (err) return reject(err);
      resolve(this);
    });
  });
}
function all(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows)));
  });
}
function get(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
  });
}
function safeExec(cmd, args, input) {
  try {
    const opts = { stdio: ['pipe', 'ignore', 'ignore'] };
    if (typeof input === 'string') opts.input = input;
    execFileSync(cmd, args, opts);
    return true;
  } catch (_) {
    return false;
  }
}

// Kumpulkan PID sesi SSH milik satu akun, dibaca SEGAR saat mau diputus.
// Ini melengkapi pkill berbasis pola yang sering meleset:
//   - sesi tunnel murni (tanpa shell) di dropbear tidak selalu punya proses
//     milik akun tersebut, jadi `pkill -u` tidak kena;
//   - OpenSSH 9.8+ memakai judul "sshd-session:", bukan lagi "sshd:", jadi
//     pola lama tidak cocok.
// Dibaca segar (bukan snapshot awal siklus) supaya tidak ada risiko PID
// sudah didaur ulang ke proses lain saat dibunuh.
function readSshSessionSnapshot() {
  let psOut = '';
  let available = true;
  try {
    psOut = execFileSync('ps', ['-eo', 'pid=,user=,args='], {
      encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore']
    });
  } catch (_) { available = false; }
  const snapshot = { psOut: String(psOut || ''), dropbear: new Map(), starts: new Map(), available };
  // Dropbear forwarding-only berjalan sebagai root dengan argumen daemon asli.
  // Identitasnya harus dari autentikasi, lalu dicocokkan PID DAN port socket segar.
  let state = '';
  try { state = fs.readFileSync('/run/sc-1forcr/ssh-live.map', 'utf8'); } catch (_) {}
  const auth = new Map();
  const conflicts = new Set();
  for (const line of String(state || '').split(/\r?\n/)) {
    const [port, rawPid, rawUser] = line.trim().split('|');
    const pid = Number(rawPid), user = String(rawUser || '').toLowerCase();
    if (!/^\d{1,5}$/.test(port || '') || Number(port) < 1 || Number(port) > 65535 ||
        !Number.isSafeInteger(pid) || pid <= 1 || !/^[a-z0-9._-]+$/.test(user) ||
        ['root', 'priv', 'net', 'unknown'].includes(user)) continue;
    if (auth.has(pid) && auth.get(pid).user !== user) conflicts.add(pid);
    if (!auth.has(pid)) auth.set(pid, { user, ports: new Set() });
    auth.get(pid).ports.add(Number(port));
  }
  if (auth.size === 0) return snapshot;
  let sockets = '';
  try {
    // Semua state dibutuhkan agar PID listener tidak pernah ikut diputus.
    sockets = execFileSync('ss', ['-Htanp'], {
      encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore']
    });
  } catch (_) { snapshot.available = false; return snapshot; }
  const listeners = new Set(), connected = new Set();
  const ports = new Set([Number(DROPBEAR_PORT), Number(DROPBEAR_ALT_PORT)]
    .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535));
  for (const line of String(sockets || '').split('\n')) {
    const cols = line.trim().split(/\s+/);
    const pids = Array.from(line.matchAll(/\bpid=(\d+)/g), (m) => Number(m[1]));
    if (cols[0] === 'LISTEN') { for (const pid of pids) listeners.add(pid); continue; }
    if (cols[0] !== 'ESTAB') continue;
    const localPort = Number(cols[3]?.match(/:(\d+)$/)?.[1]);
    const remotePort = Number(cols[4]?.match(/:(\d+)$/)?.[1]);
    if (!ports.has(localPort)) continue;
    for (const pid of pids) {
      if (auth.get(pid)?.ports.has(remotePort) && !conflicts.has(pid)) connected.add(pid);
    }
  }
  for (const pid of connected) {
    if (listeners.has(pid) || pid === process.pid || pid === process.ppid) continue;
    snapshot.dropbear.set(pid, auth.get(pid).user);
  }
  return snapshot;
}

function collectSshSessionPids(username, suppliedSnapshot = null) {
  const u = String(username || '').trim().toLowerCase();
  if (!u || u === 'root' || !/^[a-z0-9._-]+$/.test(u)) return [];
  const snapshot = suppliedSnapshot || readSshSessionSnapshot();
  const out = new Set();
  for (const lineRaw of snapshot.psOut.split('\n')) {
    const m = String(lineRaw || '').match(/^\s*(\d+)\s+(\S+)\s+(.*)$/);
    if (!m) continue;
    const pid = Number(m[1]);
    const owner = String(m[2] || '').trim().toLowerCase();
    const args = String(m[3] || '').trim();
    if (!Number.isInteger(pid) || pid <= 1) continue;
    if (pid === process.pid || pid === process.ppid) continue;
    if (!args) continue;
    let hit = false;
    // sshd / sshd-session: "sshd: user@notty", "sshd-session: user@notty"
    const sshdMatch = args.match(/^sshd(?:-session)?:\s*(\S+)/i);
    if (sshdMatch) {
      const who = String(sshdMatch[1] || '').replace(/@.*$/, '').replace(/\[.*$/, '').toLowerCase();
      if (who === u) hit = true;
    }
    // dropbear: judul proses memuat "[username]"
    if (!hit && /dropbear/i.test(args)) {
      const brack = args.match(/\[([^\]]+)\]/);
      if (brack && String(brack[1] || '').trim().toLowerCase() === u) hit = true;
      const executable = args.split(/\s+/, 1)[0].split('/').pop();
      if (/^dropbear(?:[-.][0-9][a-z0-9.-]*)?$/i.test(executable) && snapshot.dropbear.get(pid) === u) hit = true;
    }
    // proses apa pun yang memang dimiliki akun tunnel itu sendiri
    if (!hit && owner === u) hit = true;
    if (hit) {
      const started = readProcStartTicks(pid);
      if (started !== '0') { out.add(pid); snapshot.starts.set(pid, started); }
    }
  }
  return Array.from(out);
}

function killSshSessionsForUser(username, suppliedSnapshot = null) {
  const snapshot = suppliedSnapshot || readSshSessionSnapshot();
  const pids = collectSshSessionPids(username, snapshot);
  let killed = 0;
  for (const pid of pids) {
    if (readProcStartTicks(pid) !== snapshot.starts.get(pid)) continue;
    if (safeExec('kill', ['-KILL', String(pid)])) killed += 1;
  }
  return { attempted: pids.length, killed };
}

// Status LOCK_TMP tidak ikut query akun AKTIF. Karena itu lock lama wajib
// ditegakkan lagi setiap siklus, tanpa memperpanjang expiry atau mengirim notif ulang.
async function enforceTemporarySshLocks(nowTs) {
  const rows = await all(
    "SELECT a.username FROM temp_ip_locks l JOIN account_sshs a ON LOWER(a.username)=LOWER(l.username) " +
    "WHERE l.account_type='ssh' AND l.locked_until > ? AND UPPER(TRIM(COALESCE(a.status,'')))='LOCK_TMP'",
    [nowTs]
  );
  if (rows.length === 0) return;
  let shadow = '';
  try { shadow = fs.readFileSync('/etc/shadow', 'utf8'); } catch (_) {}
  const lockedPasswords = new Set();
  for (const line of shadow.split('\n')) {
    const [user, hash] = line.split(':');
    if (/^[!*]/.test(hash || '')) lockedPasswords.add(user.toLowerCase());
  }
  const snapshot = readSshSessionSnapshot();
  const cut = [];
  for (const row of rows) {
    const user = String(row.username || '').trim();
    if (!user || user.toLowerCase() === 'root' || !/^[a-zA-Z0-9._-]+$/.test(user)) continue;
    if (!lockedPasswords.has(user.toLowerCase()) &&
        !safeExec('passwd', ['-l', user]) && !safeExec('usermod', ['-L', user])) {
      console.error(`[iplimit-lock] temporary-lock user=${user}: gagal mengunci password Linux; akan dicoba siklus berikutnya.`);
    }
    const result = killSshSessionsForUser(user, snapshot);
    if (result.attempted > 0) cut.push(user);
  }
  if (cut.length > 0) {
    await new Promise((resolve) => setTimeout(resolve, 400));
    const after = readSshSessionSnapshot();
    if (!after.available) {
      console.error('[iplimit-lock] temporary-lock: snapshot proses/socket gagal; pemutusan belum dapat diverifikasi.');
      return;
    }
    for (const user of cut) {
      const remaining = collectSshSessionPids(user, after);
      if (remaining.length > 0) console.error(`[iplimit-lock] temporary-lock user=${user}: ${remaining.length} sesi masih hidup setelah percobaan ulang.`);
    }
  }
}

// Dipanggil setelah semua upaya pemutusan supaya kegagalan memutus sesi
// tidak lagi senyap seperti sebelumnya.
async function verifySshSessionsClosed(username, context) {
  try {
    await new Promise((resolve) => setTimeout(resolve, 400));
    const snapshot = readSshSessionSnapshot();
    if (!snapshot.available) {
      console.error(`[iplimit-lock] ${context} user=${username}: snapshot proses/socket gagal; pemutusan belum dapat diverifikasi.`);
      return false;
    }
    const leftover = collectSshSessionPids(username, snapshot);
    if (leftover.length > 0) {
      console.error(`[iplimit-lock] ${context} user=${username}: ${leftover.length} sesi SSH masih hidup setelah lock (pid=${leftover.slice(0, 10).join(',')}). Cek pemetaan autentikasi dan izin kill di VPS ini.`);
      return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

function ensureTunnelHoldShell() {
  try {
    fs.mkdirSync('/usr/local/sbin', { recursive: true });
    const content = `#!/usr/bin/env bash
set -euo pipefail
trap 'exit 0' HUP INT TERM
while true; do
  sleep 86400 &
  wait "$!" || true
done
`;
    fs.writeFileSync(DEFAULT_TUNNEL_SHELL, content, { mode: 0o755 });
    fs.chmodSync(DEFAULT_TUNNEL_SHELL, 0o755);
  } catch (_) {}
}

function resolveTunnelShell() {
  if (SSH_TUNNEL_SHELL === DEFAULT_TUNNEL_SHELL) ensureTunnelHoldShell();
  const choices = [SSH_TUNNEL_SHELL, DEFAULT_TUNNEL_SHELL, '/usr/sbin/nologin', '/sbin/nologin', '/bin/false']
    .map((v) => String(v || '').trim())
    .filter(Boolean);
  for (const shell of choices) {
    if (shell === DEFAULT_TUNNEL_SHELL) ensureTunnelHoldShell();
    try {
      if (fs.existsSync(shell)) return shell;
    } catch (_) {}
  }
  return DEFAULT_TUNNEL_SHELL;
}

function ensureTunnelShellAllowed() {
  const shell = resolveTunnelShell();
  try {
    const shellsFile = '/etc/shells';
    const current = fs.existsSync(shellsFile) ? fs.readFileSync(shellsFile, 'utf8') : '';
    const exists = current.split(/\r?\n/).map((line) => line.trim()).includes(shell);
    if (!exists) {
      const prefix = current && !current.endsWith('\n') ? '\n' : '';
      fs.appendFileSync(shellsFile, `${prefix}${shell}\n`);
    }
  } catch (_) {}
  return shell;
}

function readExec(cmd, args) {
  try {
    return execFileSync(cmd, args, {
      encoding: 'utf8',
      maxBuffer: 2 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore']
    });
  } catch (_) {
    return '';
  }
}

let xrayOnlineStatsSupportCache = null;
function xraySupportsUserOnlineStats() {
  if (xrayOnlineStatsSupportCache !== null) return xrayOnlineStatsSupportCache;
  xrayOnlineStatsSupportCache = false;
  for (const bin of ['/usr/local/bin/xray', '/usr/bin/xray', 'xray']) {
    const out = readExec(bin, ['version']);
    const m = String(out || '').match(/\bXray\s+v?(\d+)\.(\d+)(?:\.(\d+))?/i);
    if (!m) continue;
    const major = Number(m[1] || 0);
    const minor = Number(m[2] || 0);
    const patch = Number(m[3] || 0);
    xrayOnlineStatsSupportCache = major > 24 ||
      (major === 24 && (minor > 11 || (minor === 11 && patch >= 5)));
    break;
  }
  return xrayOnlineStatsSupportCache;
}
function xrayLevelZeroStatsPolicy() {
  const policy = { statsUserUplink: true, statsUserDownlink: true };
  if (xraySupportsUserOnlineStats()) policy.statsUserOnline = true;
  return policy;
}

let firewallBackendCache = null;
function firewallBackendKind() {
  if (firewallBackendCache !== null) return firewallBackendCache;
  if (safeExec('iptables', ['-w', '5', '-L'])) {
    firewallBackendCache = 'iptables';
  } else if (safeExec('nft', ['list', 'ruleset'])) {
    firewallBackendCache = 'nft';
  } else {
    firewallBackendCache = 'none';
  }
  return firewallBackendCache;
}

function addIpToUserMap(map, username, ip) {
  const u = String(username || '').trim().toLowerCase();
  const v = String(ip || '').trim();
  if (!u || !v || u === 'root') return;
  if (!map.has(u)) map.set(u, new Set());
  map.get(u).add(v);
}

function addSessionKeyToUserMap(map, username, key) {
  const u = String(username || '').trim().toLowerCase();
  const k = String(key || '').trim().toLowerCase();
  if (!u || !k || u === 'root') return;
  if (!map.has(u)) map.set(u, new Set());
  map.get(u).add(k);
}

function addPortToUserMap(map, username, port) {
  const u = String(username || '').trim().toLowerCase();
  const p = String(port || '').trim();
  if (!u || !/^[0-9]{1,5}$/.test(p) || u === 'root') return;
  if (!map.has(u)) map.set(u, new Set());
  map.get(u).add(p);
}

function extractIp(raw) {
  let v = String(raw || '').trim();
  if (!v) return '';
  // Format access log Xray dapat berupa 127.0.0.1:1234,
  // tcp:127.0.0.1:1234, [IPv6]:1234, atau tcp:[IPv6]:1234.
  v = v.replace(/^(?:tcp|udp):/i, '');
  const bracket = v.match(/^\[([^\]]+)\](?::[0-9]+)?$/);
  if (bracket && net.isIP(bracket[1])) return bracket[1].toLowerCase();
  if (net.isIP(v)) return v.toLowerCase();
  const hostPort = v.match(/^(.+):([0-9]+)$/);
  if (hostPort && net.isIP(hostPort[1])) return hostPort[1].toLowerCase();
  return '';
}

function extractPort(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const m = s.match(/:([0-9]{1,5})$/);
  return m ? m[1] : '';
}

function isLoopbackIp(ip) {
  const v = String(ip || '').trim().toLowerCase();
  if (!v) return false;
  if (v === '::1' || v === 'localhost') return true;
  if (/^127(?:\.|$)/.test(v)) return true;
  return /^::ffff:127(?:\.|$)/.test(v);
}

function isUsableClientIp(ip) {
  const v = String(ip || '').trim().toLowerCase();
  if (!v || net.isIP(v) === 0 || isLoopbackIp(v)) return false;
  if (v === '0.0.0.0' || v === '::') return false;
  return true;
}

function getDropbearPortSet() {
  const ports = [DROPBEAR_PORT, DROPBEAR_ALT_PORT, '22']
    .map((v) => String(v || '').trim())
    .filter((v) => /^[0-9]{1,5}$/.test(v));
  if (ports.length === 0) return new Set(['109', '143', '22']);
  return new Set(ports);
}

function parseDropbearAuthLine(lineRaw) {
  const line = String(lineRaw || '').trim();
  if (!line || !/auth succeeded/i.test(line)) return null;

  const userMatch =
    line.match(/auth succeeded for ['"]([^'"]+)['"]/i) ||
    line.match(/auth succeeded for ([^\s'"`]+)/i);
  if (!userMatch) return null;

  const fromMatch = line.match(/ from (.+?)(?::([0-9]{1,5}))?\s*$/i);
  const username = String(userMatch[1] || '').trim().toLowerCase();
  const source = String(fromMatch?.[1] || '').replace(/\s+/g, '').trim();
  const port = String(fromMatch?.[2] || '').trim();
  if (!username || !port) return null;

  const pidMatch = line.match(/\[([0-9]+)\]/);
  const pid = String(pidMatch?.[1] || '').trim();
  return { username, source, port, pid };
}

function parseDropbearExitLine(lineRaw) {
  const line = String(lineRaw || '').trim();
  if (!line) return null;
  if (!/Exit \(|Exit before auth:/i.test(line)) return null;
  const pidMatch = line.match(/\[([0-9]+)\]/);
  const pid = String(pidMatch?.[1] || '').trim();
  if (!pid) return null;
  return { pid };
}

function parseUdpcustomAuthLine(lineRaw) {
  const line = String(lineRaw || '').trim();
  if (!line) return null;
  const srcMatch = line.match(/\[src:([^\]]+)\]/i);
  const src = String(srcMatch?.[1] || '').trim();
  const userMatch =
    line.match(/\[user:([^\]]+)\]/i) ||
    line.match(/\[username:([^\]]+)\]/i) ||
    line.match(/\[password:([^\]]+)\]/i) ||
    line.match(/user[=: ]([^ ,\]]+)/i) ||
    line.match(/username[=: ]([^ ,\]]+)/i);
  const username = String(userMatch?.[1] || '').trim().toLowerCase();
  const source = src || String((line.match(/src[=: ]([^ ,\]]+)/i) || [])[1] || '').trim();
  const port = extractPort(source);
  if (!username || !source) return null;
  return { username, source, port };
}

function parseUdpcustomSessionEvent(lineRaw) {
  const line = String(lineRaw || '').trim();
  if (!line) return null;
  const isConnect = /Client connected/i.test(line);
  const isDisconnect = /Client disconnected/i.test(line);
  if (!isConnect && !isDisconnect) return null;

  const srcMatch = line.match(/\[src:([^\]]+)\]/i);
  const srcRaw = String(srcMatch?.[1] || '').trim();
  const ip = extractIp(srcRaw);
  const port = extractPort(srcRaw);
  const srcKey = (ip && port) ? `${ip}:${port}` : (srcRaw || ip || '');
  if (!srcKey) return null;

  const userMatch =
    line.match(/\[user:([^\]]+)\]/i) ||
    line.match(/\[username:([^\]]+)\]/i) ||
    line.match(/\[password:([^\]]+)\]/i);
  const username = String(userMatch?.[1] || '')
    .trim()
    .replace(/^[\["']+/, '')
    .replace(/[\]"',;]+$/, '')
    .toLowerCase();

  return {
    action: isConnect ? 'connect' : 'disconnect',
    srcKey,
    ip: ip || '',
    username: username || ''
  };
}

function parseZivpnAuthLogLine(lineRaw) {
  const line = String(lineRaw || '').trim();
  if (!line || !/\[zivpn-auth\]/i.test(line)) return null;
  if (!/result=allow/i.test(line)) return null;
  const userMatch = line.match(/\buser=([^\s]+)/i);
  const ipMatch = line.match(/\bip=([^\s]+)/i);
  const username = String(userMatch?.[1] || '').trim().toLowerCase();
  const ipRaw = String(ipMatch?.[1] || '').trim();
  if (!username || !ipRaw || ipRaw === '-') return null;
  const ip = extractIp(ipRaw);
  if (!ip || isLoopbackIp(ip)) return null;
  return { username, ip };
}

// parseSshAndUdpUsage dan readDropbearAuthPortUserMap membaca log dropbear
// dengan argumen yang sama; satu siklus checker cukup sekali per argumen.
const journalReadCache = new Map();
function readJournalOnce(args) {
  const key = args.join('\u0000');
  if (!journalReadCache.has(key)) {
    let out = '';
    try {
      out = execFileSync('journalctl', args, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
    } catch (_) {}
    journalReadCache.set(key, out);
  }
  return journalReadCache.get(key);
}

function parseSshAndUdpUsage() {
  const ipMap = new Map();
  const sessionMap = new Map();
  const recentAuthMap = new Map();
  const procSessionMap = new Map();
  const wsClientPortMap = new Map();
  const sshWsIpMap = new Map();
  const sshWsPortIpMap = readSshWsActivePortIpMap();
  const udphcSessionMap = new Map();
  const udphcIpMap = new Map();
  const zivpnSessionMap = new Map();
  const zivpnIpMap = new Map();
  let udphcParsedCount = 0;
  let udphcActiveSessions = 0;
  const dropbearPorts = getDropbearPortSet();
  const dropbearActiveClientPorts = new Set();

  // SSH realtime (native sshd): established sockets + sshd PID owner -> username.
  const pidIpMap = new Map();
  let ssOut = '';
  try {
    ssOut = execFileSync('ss', ['-Htnp', 'state', 'established'], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  } catch (_) {}
  for (const lineRaw of String(ssOut || '').split('\n')) {
    const line = String(lineRaw || '').trim();
    if (!line) continue;
    const cols = line.split(/\s+/);
    const local = String(cols[3] || '');
    const remote = String(cols[4] || '');

    const lport = extractPort(local);
    const rport = extractPort(remote);
    const lip = extractIp(local);
    const rip = extractIp(remote);

    // Keep traditional sshd mapping for direct SSH sessions.
    if (lport === '22') {
      const ip = rip;
      if (ip) {
        const pids = Array.from(line.matchAll(/pid=(\d+)/g)).map((m) => Number(m[1])).filter((n) => Number.isInteger(n) && n > 0);
        for (const pid of new Set(pids)) {
          if (!pidIpMap.has(pid)) pidIpMap.set(pid, new Set());
          pidIpMap.get(pid).add(ip);
        }
      }
    }

    // For HC/ssh-mux path, count unique active client-side ports to dropbear.
    if (dropbearPorts.has(lport) && rport) {
      dropbearActiveClientPorts.add(rport);
    } else if (dropbearPorts.has(rport) && lport) {
      dropbearActiveClientPorts.add(lport);
    }
  }

  if (pidIpMap.size > 0) {
    let psOut = '';
    const pids = Array.from(pidIpMap.keys()).join(',');
    try {
      psOut = execFileSync('ps', ['-o', 'pid=,args=', '-p', pids], { encoding: 'utf8' });
    } catch (_) {}
    for (const lineRaw of String(psOut || '').split('\n')) {
      const m = String(lineRaw || '').match(/^\s*(\d+)\s+(.*)$/);
      if (!m) continue;
      const pid = Number(m[1]);
      const args = String(m[2] || '').trim();
      if (!args.startsWith('sshd:')) continue;
      let user = args.replace(/^sshd:\s*/, '').split(/\s+/)[0] || '';
      user = user.replace(/@.*$/, '').replace(/\[.*$/, '');
      addSessionKeyToUserMap(sessionMap, user, `sshd-pid:${pid}`);
      for (const ip of (pidIpMap.get(pid) || [])) {
        addIpToUserMap(ipMap, user, ip);
        addSessionKeyToUserMap(sessionMap, user, `sshd-ip:${ip}`);
      }
    }
  }

  // Dropbear auth sessions (HC/WS friendly):
  // map "password auth succeeded" -> active client port on localhost tunnel.
  const dropbearLog = readJournalOnce(['-u', 'dropbear', '-n', String(DROPBEAR_LOG_MAX_LINES), '--no-pager']);
  const activeDropbearAuthByPid = new Map();
  const activeDropbearAuthWithoutPid = new Map();
  for (const lineRaw of String(dropbearLog || '').split('\n')) {
    const parsed = parseDropbearAuthLine(lineRaw);
    if (parsed) {
      const user = parsed.username;
      const clientPort = parsed.port;
      const pid = String(parsed.pid || '').trim();
      if (!user || !clientPort) continue;
      const item = { user, source: parsed.source, clientPort };
      if (pid) {
        activeDropbearAuthByPid.set(pid, item);
      } else {
        activeDropbearAuthWithoutPid.set(`${user}|${clientPort}`, item);
      }
      continue;
    }
    const exited = parseDropbearExitLine(lineRaw);
    if (exited?.pid) activeDropbearAuthByPid.delete(exited.pid);
  }
  for (const item of [...activeDropbearAuthByPid.values(), ...activeDropbearAuthWithoutPid.values()]) {
    const user = item.user;
    const clientPort = item.clientPort;
    if (!dropbearActiveClientPorts.has(clientPort)) continue;
    addSessionKeyToUserMap(sessionMap, user, `dropbear-port:${clientPort}`);
    const sourceIp = extractIp(item.source);
    if (sourceIp && !isLoopbackIp(sourceIp)) addIpToUserMap(ipMap, user, sourceIp);
    const wsRealIp = sshWsPortIpMap.get(String(clientPort || '').trim());
    if (wsRealIp && !isLoopbackIp(wsRealIp)) {
      addIpToUserMap(sshWsIpMap, user, wsRealIp);
    }
    addPortToUserMap(wsClientPortMap, user, clientPort);
  }

  // Recent auth fallback (HC often rotates sessions quickly, so active socket mapping can miss).
  const dropbearRecent = readJournalOnce(['-u', 'dropbear', '--since', `-${RECENT_AUTH_WINDOW_MINUTES} min`, '-n', String(DROPBEAR_RECENT_LOG_MAX_LINES), '--no-pager']);
  const recentAuthByPid = new Map();
  for (const lineRaw of String(dropbearRecent || '').split('\n')) {
    const auth = parseDropbearAuthLine(lineRaw);
    if (auth) {
      const user = auth.username;
      const srcIp = extractIp(auth.source);
      const clientPort = auth.port;
      const pid = String(auth.pid || '').trim();
      if (!user || !clientPort) continue;
      if (srcIp) {
        const recentKey = isLoopbackIp(srcIp)
          ? `dropbear-recent-port:${clientPort}`
          : `dropbear-recent-ip:${srcIp}`;
        if (pid) {
          recentAuthByPid.set(pid, { user, recentKey, clientPort });
        } else {
          addSessionKeyToUserMap(recentAuthMap, user, recentKey);
        }
      }
      if (dropbearActiveClientPorts.has(clientPort)) {
        addPortToUserMap(wsClientPortMap, user, clientPort);
      }
      continue;
    }
    const ex = parseDropbearExitLine(lineRaw);
    if (ex) {
      recentAuthByPid.delete(ex.pid);
    }
  }
  for (const [, data] of recentAuthByPid.entries()) {
    addSessionKeyToUserMap(recentAuthMap, data.user, data.recentKey);
    if (dropbearActiveClientPorts.has(data.clientPort)) {
      addPortToUserMap(wsClientPortMap, data.user, data.clientPort);
    }
  }

  // Fallback: who entries (TTY login).
  let out = '';
  try {
    out = execFileSync('who', [], { encoding: 'utf8' });
  } catch (_) {}
  for (const line of String(out || '').split('\n')) {
    const t = line.trim();
    if (!t) continue;
    const parts = t.split(/\s+/);
    const user = String(parts[0] || '').trim();
    const hostMatch = t.match(/\(([^\)]+)\)/);
    const host = extractIp(hostMatch?.[1] || '');
    addIpToUserMap(ipMap, user, host);
    addSessionKeyToUserMap(sessionMap, user, `who:${host || 'local'}`);
  }

  // Fallback HC: hitung sesi dari process list (tetap terbaca meski 1 IP/Wi-Fi).
  let psAll = '';
  try {
    psAll = execFileSync('ps', ['-eo', 'pid=,args='], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  } catch (_) {}
  for (const lineRaw of String(psAll || '').split('\n')) {
    const mm = String(lineRaw || '').match(/^\s*(\d+)\s+(.*)$/);
    if (!mm) continue;
    const pid = Number(mm[1]);
    const args = String(mm[2] || '').trim();
    if (!args) continue;
    let user = '';
    if (/^sshd:\s+/i.test(args)) {
      if (/\[(priv|preauth|listener)\]/i.test(args)) continue;
      user = args.replace(/^sshd:\s*/i, '').split(/\s+/)[0] || '';
      user = user.replace(/@.*$/, '').replace(/\[.*$/, '');
    } else if (/^dropbear[^\s]*\s+\[[^\]]+\]/i.test(args) || /\/dropbear-[^\s]+\s+\[[^\]]+\]/i.test(args)) {
      const m = args.match(/\[([^\]]+)\]/);
      user = String(m?.[1] || '').trim();
    } else {
      continue;
    }
    user = user.toLowerCase();
    if (!/^[a-z0-9._-]+$/.test(user)) continue;
    if (user === 'root' || user === 'priv' || user === 'net') continue;
    addSessionKeyToUserMap(procSessionMap, user, `proc-pid:${pid}`);
  }

  // Tambahan sinyal dari log UDPHC (additive) agar user HC-only tetap bisa terdeteksi.
  // Model hitung: stateful per event connect/disconnect sehingga sesi aktif lebih akurat.
  const udphcSrcOwner = new Map(); // srcKey -> username
  const udphcUserSessions = new Map(); // username -> Set<srcKey>
  const udphcUserIps = new Map(); // username -> Set<ip>
  const addUdphcSession = (user, srcKey, ip) => {
    const u = String(user || '').trim().toLowerCase();
    const s = String(srcKey || '').trim();
    if (!u || !s || u === 'root') return;
    if (!udphcUserSessions.has(u)) udphcUserSessions.set(u, new Set());
    udphcUserSessions.get(u).add(s);
    if (ip) {
      if (!udphcUserIps.has(u)) udphcUserIps.set(u, new Set());
      udphcUserIps.get(u).add(String(ip || '').trim());
    }
  };
  const removeUdphcSession = (user, srcKey) => {
    const u = String(user || '').trim().toLowerCase();
    const s = String(srcKey || '').trim();
    if (!u || !s) return;
    if (!udphcUserSessions.has(u)) return;
    udphcUserSessions.get(u).delete(s);
  };

  for (const unit of UDPCUSTOM_LOG_UNITS) {
    let udphcLog = '';
    try {
      udphcLog = execFileSync(
        'journalctl',
        ['-u', unit, '-n', String(UDPHC_LOG_LINES_CHECKER), '--no-pager'],
        { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
      );
    } catch (_) {}
    for (const lineRaw of String(udphcLog || '').split('\n')) {
      const line = String(lineRaw || '');
      if (/Server up and running/i.test(line) || /Started SC 1FORCR UDP Custom Core/i.test(line)) {
        udphcSrcOwner.clear();
        udphcUserSessions.clear();
        udphcUserIps.clear();
        continue;
      }

      const ev = parseUdpcustomSessionEvent(line);
      if (ev) {
        if (ev.action === 'connect') {
          if (ev.username) {
            udphcSrcOwner.set(ev.srcKey, ev.username);
            addUdphcSession(ev.username, ev.srcKey, ev.ip);
            udphcParsedCount += 1;
          }
        } else {
          const owner = udphcSrcOwner.get(ev.srcKey);
          if (owner) {
            removeUdphcSession(owner, ev.srcKey);
            udphcSrcOwner.delete(ev.srcKey);
          }
        }
        continue;
      }

      // Fallback: jika format event bukan connected/disconnected, pakai parser auth lama.
      const parsed = parseUdpcustomAuthLine(line);
      if (!parsed) continue;
      udphcParsedCount += 1;
      const user = parsed.username;
      const ip = extractIp(parsed.source);
      const port = String(parsed.port || '').trim();
      if (ip) {
        addIpToUserMap(udphcIpMap, user, ip);
        addSessionKeyToUserMap(udphcSessionMap, user, `udphc-ip:${ip}`);
      }
      if (ip && port) {
        addUdphcSession(user, `${ip}:${port}`, ip);
      } else if (ip) {
        addUdphcSession(user, `udphc-ip:${ip}`, ip);
      } else {
        addSessionKeyToUserMap(udphcSessionMap, user, 'udphc-auth');
        addUdphcSession(user, `udphc-auth:${udphcParsedCount}`, '');
      }
      if (port) addSessionKeyToUserMap(udphcSessionMap, user, `udphc-port:${port}`);
    }
  }
  for (const [user, sessions] of udphcUserSessions.entries()) {
    for (const s of sessions) addSessionKeyToUserMap(udphcSessionMap, user, `udphc-sess:${s}`);
    udphcActiveSessions += sessions.size;
  }
  for (const [user, ips] of udphcUserIps.entries()) {
    for (const ip of ips) addIpToUserMap(udphcIpMap, user, ip);
  }
  if (IPLIMIT_DEBUG) {
    console.log(`[iplimit-debug][udphc] units=${UDPCUSTOM_LOG_UNITS.join(',')} parsed=${udphcParsedCount} active_sessions=${udphcActiveSessions}`);
  }

  // Tambahan sumber untuk ZIVPN mode HTTP:
  // baca log auth API dan hitung IP unik per user.
  if (ZIVPN_AUTH_MODE === 'http') {
    let zParsedCount = 0;
    for (const unit of ZIVPN_AUTH_LOG_UNITS) {
      let zlog = '';
      try {
        zlog = execFileSync(
          'journalctl',
          ['-u', unit, '--since', `-${RECENT_AUTH_WINDOW_MINUTES} min`, '-n', String(ZIVPN_AUTH_LOG_LINES), '--no-pager'],
          { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 }
        );
      } catch (_) {}
      for (const lineRaw of String(zlog || '').split('\n')) {
        const parsed = parseZivpnAuthLogLine(lineRaw);
        if (!parsed) continue;
        zParsedCount += 1;
        addIpToUserMap(zivpnIpMap, parsed.username, parsed.ip);
        addSessionKeyToUserMap(zivpnSessionMap, parsed.username, `zivpn-ip:${parsed.ip}`);
      }
    }
    if (IPLIMIT_DEBUG) {
      let zUsers = 0;
      for (const [, ips] of zivpnIpMap.entries()) {
        if ((ips?.size || 0) > 0) zUsers += 1;
      }
      console.log(`[iplimit-debug][zivpn] units=${ZIVPN_AUTH_LOG_UNITS.join(',')} parsed=${zParsedCount} users=${zUsers}`);
    }
  }

  // Fallback stateful: tetap petakan IP sesi lama walau baris auth sudah keluar
  // dari tail journal. State hanya berisi sesi yang masih active di ssh-mux.
  const statefulSshWsIpMap = readSshWsActiveIpMap();
  for (const [user, ips] of statefulSshWsIpMap.entries()) {
    for (const ip of ips) {
      addIpToUserMap(sshWsIpMap, user, ip);
    }
  }

  return { ipMap, sessionMap, recentAuthMap, procSessionMap, wsClientPortMap, sshWsIpMap, udphcSessionMap, udphcIpMap, zivpnSessionMap, zivpnIpMap };
}

async function readZivpnLiveMap(nowTs) {
  const ipMap = new Map();
  const sessionMap = new Map();
  try {
    const cutoff = Number(nowTs || Math.floor(Date.now() / 1000)) - Math.max(20, Number(ZIVPN_ACTIVE_WINDOW_SECONDS || 90));
    await run("DELETE FROM zivpn_live_sessions WHERE last_seen < ?", [cutoff]).catch(() => {});
    const rows = await all(
      "SELECT username, ip, first_seen, last_seen, hits FROM zivpn_live_sessions WHERE last_seen >= ?",
      [cutoff]
    ).catch(() => []);
    const byUser = new Map();
    for (const row of rows) {
      const user = String(row?.username || '').trim().toLowerCase();
      const ip = extractIp(String(row?.ip || '').trim());
      if (!user || !ip || isLoopbackIp(ip)) continue;
      if (!byUser.has(user)) byUser.set(user, []);
      byUser.get(user).push({
        ip,
        firstSeen: Number(row?.first_seen || 0),
        lastSeen: Number(row?.last_seen || 0),
        hits: Number(row?.hits || 0)
      });
    }

    const handoffGrace = Math.max(3, Number(ZIVPN_HANDOFF_GRACE_SECONDS || 90));
    for (const [user, list] of byUser.entries()) {
      if (!Array.isArray(list) || list.length === 0) continue;
      let maxLastSeen = 0;
      for (const item of list) {
        const ls = Number(item?.lastSeen || 0);
        if (ls > maxLastSeen) maxLastSeen = ls;
      }
      for (const item of list) {
        const ip = String(item?.ip || '').trim();
        const ls = Number(item?.lastSeen || 0);
        if (!ip || !Number.isFinite(ls) || ls <= 0) continue;
        // Anti false-positive mobile handoff:
        // IP lama yang tidak lagi aktif akan cepat tertinggal last_seen-nya.
        // Hanya IP yang "masih sempat aktif" dekat dengan IP terbaru yang dihitung.
        const ageFromLatest = maxLastSeen - ls;
        if (ageFromLatest > handoffGrace) continue;
        addIpToUserMap(ipMap, user, ip);
        addSessionKeyToUserMap(sessionMap, user, `zivpn-live:${ip}`);
      }
    }
  } catch (_) {}
  return { ipMap, sessionMap };
}

function selectXrayRecentIpMap(userIpStats, nowMs = Date.now()) {
  const map = new Map();
  const activeCutoffTs = nowMs - (XRAY_ACTIVE_WINDOW_SECONDS * 1000);

  // Pergantian IP serial tidak membuktikan multi-login. IP lain hanya dipilih
  // jika aktivitasnya benar-benar overlap dengan awal aktivitas IP terbaru.
  for (const [email, ipMap] of userIpStats.entries()) {
    const active = [];
    for (const [ip, stat] of ipMap.entries()) {
      if ((stat.lastSeen || 0) < activeCutoffTs) continue;
      active.push({ ip, ...stat });
    }
    if (active.length === 0) continue;

    active.sort((a, b) => b.lastSeen - a.lastSeen);
    const latest = active[0];
    const chosen = new Set([latest.ip]);
    for (let i = 1; i < active.length; i += 1) {
      const cur = active[i];
      if (cur.hits < XRAY_MIN_HITS_PER_IP) continue;
      const overlapsLatestPeriod = cur.lastSeen >= latest.firstSeen;
      if (overlapsLatestPeriod) {
        chosen.add(cur.ip);
      } else if (IPLIMIT_DEBUG) {
        const lagSec = Math.max(0, Math.floor((latest.firstSeen - cur.lastSeen) / 1000));
        console.log(`[iplimit-debug][xray] mobile-handoff filtered user=${email} old_ip=${cur.ip} lag=${lagSec}s hits=${cur.hits}`);
      }
    }
    map.set(email, chosen);
  }
  return map;
}

function parseXrayRecentIpMap() {
  const path = '/var/log/xray/access.log';
  if (!fs.existsSync(path)) return new Map();
  let tailOut = '';
  try {
    tailOut = execFileSync('tail', ['-n', String(XRAY_LOG_TAIL_LINES), path], { encoding: 'utf8', maxBuffer: 12 * 1024 * 1024 });
  } catch (_) {
    return new Map();
  }
  const nowMs = Date.now();
  const cutoffTs = nowMs - (XRAY_RECENT_WINDOW_MINUTES * 60 * 1000);
  const userIpStats = new Map(); // email -> Map(ip -> { hits, firstSeen, lastSeen })
  const lines = String(tailOut || '').split('\n');
  for (const lineRaw of lines) {
    const line = String(lineRaw || '').trim();
    if (!line) continue;
    let ts = 0;
    const tm = line.match(/^(\d{4})\/(\d{2})\/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})/);
    if (tm) {
      ts = new Date(
        Number(tm[1]),
        Number(tm[2]) - 1,
        Number(tm[3]),
        Number(tm[4]),
        Number(tm[5]),
        Number(tm[6]),
        0
      ).getTime();
      // ts di masa depan = Xray masih memakai zona lama setelah zona VPS
      // diganti (sc-1forcr-timezone); baris seperti ini bukan bukti IP aktif.
      if (Number.isFinite(ts) && (ts < cutoffTs || ts > nowMs + 120000)) continue;
    }
    const emailJson = line.match(/"email":"([^"]+)"/);
    const emailTxt = line.match(/\bemail:\s*([^\s]+)/i);
    const userJson = line.match(/"user":"([^"]+)"/);
    const userTxt = line.match(/\buser:\s*([^\s]+)/i);
    const email = String(emailJson?.[1] || emailTxt?.[1] || userJson?.[1] || userTxt?.[1] || '').trim().toLowerCase();
    if (!email) continue;
    const srcJson = line.match(/"source":"([^"]+)"/);
    const srcTxt = line.match(/\bfrom\s+([^\s]+)/i);
    const src = String(srcJson?.[1] || srcTxt?.[1] || '').trim();
    const ip = extractIp(src);
    // Nginx/HAProxy lokal membuat Xray melihat 127.0.0.1. Alamat itu hanya
    // membuktikan adanya socket proxy, bukan IP/perangkat pengguna, sehingga
    // tidak boleh masuk hitungan multi-login atau rule firewall.
    if (!isUsableClientIp(ip)) continue;
    const lastSeen = Number.isFinite(ts) && ts > 0 ? ts : nowMs;
    if (!userIpStats.has(email)) userIpStats.set(email, new Map());
    const ipMap = userIpStats.get(email);
    if (!ipMap.has(ip)) {
      ipMap.set(ip, { hits: 0, firstSeen: lastSeen, lastSeen });
    }
    const stat = ipMap.get(ip);
    stat.hits += 1;
    if (lastSeen < stat.firstSeen) stat.firstSeen = lastSeen;
    if (lastSeen > stat.lastSeen) stat.lastSeen = lastSeen;
  }

  return selectXrayRecentIpMap(userIpStats, nowMs);
}

function ipSubnetPrefix(ip, mask) {
  if (!ip || mask >= 32) return String(ip || '').trim();
  const v = String(ip).trim().toLowerCase();
  if (v.includes(':')) {
    const halves = v.split('::');
    if (halves.length > 2) return v;
    const left = String(halves[0] || '').split(':').filter(Boolean);
    const right = String(halves[1] || '').split(':').filter(Boolean);
    const missing = Math.max(0, 8 - left.length - right.length);
    const expanded = halves.length === 2
      ? [...left, ...Array(missing).fill('0'), ...right]
      : left;
    if (expanded.length < 4) return v;
    return `${expanded.slice(0, 4).map((part) => part || '0').join(':')}::/64`;
  }
  const parts = v.split('.');
  if (parts.length !== 4) return v;
  if (mask <= 8) return parts[0] + '.0.0.0/' + mask;
  if (mask <= 16) return parts[0] + '.' + parts[1] + '.0.0/' + mask;
  return parts[0] + '.' + parts[1] + '.' + parts[2] + '.0/' + mask;
}
function countIpGroups(ipSet, mask) {
  if (mask >= 32 || !ipSet || ipSet.size <= 1) return ipSet ? ipSet.size : 0;
  const groups = new Set();
  for (const ip of ipSet) {
    groups.add(ipSubnetPrefix(ip, mask));
  }
  return groups.size;
}

// Hitungan perangkat untuk semua protokol (Xray, SSH, SSH-WS, UDPHC, ZIVPN):
// IP dalam subnet yang sama (pool CGNAT operator) dihitung satu, dan IPv4+IPv6
// yang aktif bersamaan adalah satu perangkat dual-stack.
function countEffectiveDevices(ipSet, mask) {
  const ipv4Groups = new Set();
  const ipv6Groups = new Set();
  for (const ipRaw of ipSet || []) {
    const ip = String(ipRaw || '').trim().toLowerCase();
    if (!ip) continue;
    const group = ipSubnetPrefix(ip, mask);
    if (!group) continue;
    if (ip.includes(':')) ipv6Groups.add(group);
    else ipv4Groups.add(group);
  }
  // IPv4 dan IPv6 pada koneksi yang sama adalah dual-stack, bukan dua device.
  if (ipv4Groups.size > 0 && ipv6Groups.size > 0) {
    return Math.max(ipv4Groups.size, ipv6Groups.size);
  }
  return ipv4Groups.size + ipv6Groups.size;
}

// IP yang ditampilkan di notifikasi lock Xray: satu per kelompok subnet.
function xrayRepresentativeIps(ipSet, mask) {
  const ipv4 = new Map();
  const ipv6 = new Map();
  for (const ipRaw of ipSet || []) {
    const ip = String(ipRaw || '').trim().toLowerCase();
    if (!ip) continue;
    const group = ipSubnetPrefix(ip, mask);
    if (!group) continue;
    const target = ip.includes(':') ? ipv6 : ipv4;
    if (!target.has(group)) target.set(group, ip);
  }
  let selected = ipv4;
  if (ipv4.size === 0 || ipv6.size > ipv4.size) selected = ipv6;
  return Array.from(selected.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, ip]) => ip);
}

// Sidik jari kelompok IP pelanggaran. Konfirmasi dua siklus hanya dihitung
// kalau kelompoknya sama, jadi IP yang berganti-ganti tidak saling menguatkan.
function ipGroupFingerprint(ipSet) {
  const groups = Array.from(new Set(
    Array.from(ipSet || [])
      .map((ip) => ipSubnetPrefix(ip, XRAY_IP_GROUP_MASK))
      .filter(Boolean)
  )).sort();
  return crypto.createHash('sha256').update(groups.join('|')).digest('hex').slice(0, 16);
}

function xrayViolationSignal(ipSet) {
  return `xray-ip-${ipGroupFingerprint(ipSet)}`;
}

function readXrayLiveSocketMap() {
  const helper = '/usr/local/sbin/sc-1forcr-xray-live';
  try {
    fs.accessSync(helper, fs.constants.X_OK);
    const output = execFileSync(helper, ['rows-v2'], {
      encoding: 'utf8',
      timeout: 10000,
      maxBuffer: 4 * 1024 * 1024
    });
    const sockets = new Map();
    for (const lineRaw of String(output || '').split(/\r?\n/)) {
      const parts = String(lineRaw || '').trim().split('|');
      const proto = String(parts[0] || '').trim().toLowerCase();
      const user = String(parts[1] || '').trim().toLowerCase();
      const count = Number(parts[2] || 0);
      if (!/^(vmess|vless|trojan)$/.test(proto) || !/^[a-z0-9._-]+$/.test(user)) continue;
      sockets.set(`${proto}|${user}`, Number.isFinite(count) && count > 0 ? Math.floor(count) : 0);
    }
    return { available: true, sockets };
  } catch (err) {
    if (IPLIMIT_DEBUG) {
      console.log(`[iplimit-debug][xray-live] unavailable err=${String(err?.message || err)}`);
    }
    return { available: false, sockets: new Map() };
  }
}
function removeZivpnUser(username) {
  try {
    if (ZIVPN_AUTH_MODE !== 'passwords') return false;
    if (!fs.existsSync(ZIVPN_CONFIG)) return false;
    const root = JSON.parse(fs.readFileSync(ZIVPN_CONFIG, 'utf8'));
    if (!root.auth || typeof root.auth !== 'object') return false;
    if (!Array.isArray(root.auth.config)) return false;
    const before = root.auth.config.length;
    root.auth.config = root.auth.config.filter((u) => String(u || '').trim().toLowerCase() !== String(username || '').trim().toLowerCase());
    const changed = root.auth.config.length !== before;
    if (changed) fs.writeFileSync(ZIVPN_CONFIG, JSON.stringify(root, null, 2));
    return changed;
  } catch (_) {
    return false;
  }
}

function addZivpnUser(username) {
  try {
    if (ZIVPN_AUTH_MODE !== 'passwords') return false;
    let root = { auth: { mode: 'passwords', config: [] } };
    if (fs.existsSync(ZIVPN_CONFIG)) root = JSON.parse(fs.readFileSync(ZIVPN_CONFIG, 'utf8'));
    if (!root.auth || typeof root.auth !== 'object') root.auth = {};
    if (!Array.isArray(root.auth.config)) root.auth.config = [];
    const key = String(username || '').trim().toLowerCase();
    const set = new Set(root.auth.config.map((u) => String(u || '').trim().toLowerCase()).filter(Boolean));
    set.add(key);
    root.auth.config = Array.from(set);
    fs.writeFileSync(ZIVPN_CONFIG, JSON.stringify(root, null, 2));
    return true;
  } catch (_) {
    return false;
  }
}

function removeUdpcustomUser(secret) {
  try {
    const key = String(secret || '').trim();
    if (!key) return false;
    if (!fs.existsSync(UDPCUSTOM_CONFIG)) return false;
    const root = JSON.parse(fs.readFileSync(UDPCUSTOM_CONFIG, 'utf8'));
    if (!root.auth || typeof root.auth !== 'object') return false;
    if (!Array.isArray(root.auth.config)) return false;
    const before = root.auth.config.length;
    root.auth.config = root.auth.config.filter((v) => String(v || '').trim() !== key);
    const changed = root.auth.config.length !== before;
    if (changed) fs.writeFileSync(UDPCUSTOM_CONFIG, JSON.stringify(root, null, 2));
    return changed;
  } catch (_) {
    return false;
  }
}

function addUdpcustomUser(secret) {
  try {
    const key = String(secret || '').trim();
    if (!key) return false;
    let root = { auth: { mode: 'passwords', config: [] } };
    if (fs.existsSync(UDPCUSTOM_CONFIG)) root = JSON.parse(fs.readFileSync(UDPCUSTOM_CONFIG, 'utf8'));
    if (!root.auth || typeof root.auth !== 'object') root.auth = {};
    if (!Array.isArray(root.auth.config)) root.auth.config = [];
    root.auth.mode = 'passwords';
    const set = new Set(root.auth.config.map((v) => String(v || '').trim()).filter(Boolean));
    const before = set.size;
    set.add(key);
    const changed = set.size !== before;
    root.auth.config = Array.from(set);
    if (changed) fs.writeFileSync(UDPCUSTOM_CONFIG, JSON.stringify(root, null, 2));
    return changed;
  } catch (_) {
    return false;
  }
}

function restartService(service) {
  if (!service) return;
  if (!safeExec('systemctl', ['restart', service])) safeExec('service', [service, 'restart']);
}

function isTcpPortListening(port) {
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
  const out = readExec('ss', ['-lnt']);
  if (!out) return false;
  const re = new RegExp(`(^|\\s)(127\\.0\\.0\\.1|0\\.0\\.0\\.0|::|\\[::\\]|\\[::1\\]):${p}(\\s|$)`);
  return String(out).split('\n').some((line) => re.test(String(line || '')));
}

// Xray resmi jalan sebagai User=nobody. Kalau folder/file log dibuat ulang
// oleh root (install, restore, atau rotasi manual), xray gagal start dengan
// "failed to initialize access logger > open ... permission denied" (exit 23).
// Checker jalan sebagai root, jadi bisa memperbaiki sendiri sebelum restart.
function ensureXrayLogWritable() {
  const dir = '/var/log/xray';
  try {
    fs.mkdirSync(dir, { recursive: true });
    let user = String(readExec('systemctl', ['show', 'xray', '-p', 'User', '--value']) || '').trim();
    if (!user) user = 'nobody';
    let group = String(readExec('systemctl', ['show', 'xray', '-p', 'Group', '--value']) || '').trim();
    if (!group) {
      const ng = String(readExec('id', ['-g', 'nogroup']) || '').trim();
      group = ng ? 'nogroup' : 'nobody';
    }
    const uidRaw = String(readExec('id', ['-u', user]) || '').trim();
    const gidRaw = String(readExec('id', ['-g', group]) || '').trim();
    const uid = Number(uidRaw);
    const gid = Number(gidRaw);
    if (!Number.isInteger(uid) || uid < 0) return false;
    try { fs.chmodSync(dir, 0o755); } catch (_) {}
    if (Number.isInteger(gid) && gid >= 0) {
      try { fs.chownSync(dir, uid, gid); } catch (_) {}
    }
    for (const name of ['access.log', 'error.log']) {
      const p = `${dir}/${name}`;
      try { if (!fs.existsSync(p)) fs.writeFileSync(p, ''); } catch (_) {}
      if (Number.isInteger(gid) && gid >= 0) {
        try { fs.chownSync(p, uid, gid); } catch (_) {}
      }
      try { fs.chmodSync(p, 0o644); } catch (_) {}
    }
    return true;
  } catch (_) {
    return false;
  }
}

function ensureXrayInboundsHealthy() {
  const required = [10001, 10002, 10003];
  const missing = required.filter((port) => !isTcpPortListening(port));
  if (missing.length === 0) return;
  if (IPLIMIT_DEBUG) {
    console.log(`[iplimit-debug][xray] inbound missing ports=${missing.join(',')} -> restart xray`);
  }
  ensureXrayLogWritable();
  restartService('xray');
}

function shouldRestartZivpn() {
  if (ACTIVE_UDP_BACKEND === 'udpcustom' || ACTIVE_UDP_BACKEND === 'udp-custom' || ACTIVE_UDP_BACKEND === 'udphc') {
    return false;
  }
  if (ACTIVE_UDP_BACKEND === 'zivpn') return true;
  return safeExec('systemctl', ['is-active', '--quiet', ZIVPN_SERVICE]);
}

function shouldRestartUdpcustom() {
  if (ACTIVE_UDP_BACKEND === 'zivpn') {
    return false;
  }
  if (ACTIVE_UDP_BACKEND === 'udpcustom' || ACTIVE_UDP_BACKEND === 'udp-custom' || ACTIVE_UDP_BACKEND === 'udphc') {
    return true;
  }
  return safeExec('systemctl', ['is-active', '--quiet', UDPCUSTOM_SERVICE]);
}

function getUdpCustomListenPort() {
  try {
    if (!fs.existsSync(UDPCUSTOM_CONFIG)) return UDPCUSTOM_LISTEN_PORT;
    const root = JSON.parse(fs.readFileSync(UDPCUSTOM_CONFIG, 'utf8'));
    const raw = String(root?.listen || '').trim();
    const m = raw.match(/^:([0-9]{1,5})$/);
    if (!m) return UDPCUSTOM_LISTEN_PORT;
    const n = Number(m[1]);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return UDPCUSTOM_LISTEN_PORT;
    return n;
  } catch (_) {
    return UDPCUSTOM_LISTEN_PORT;
  }
}

function getZivpnListenPort() {
  try {
    if (!fs.existsSync(ZIVPN_CONFIG)) return 5667;
    const root = JSON.parse(fs.readFileSync(ZIVPN_CONFIG, 'utf8'));
    const raw = String(root?.listen || '').trim();
    const m = raw.match(/^:([0-9]{1,5})$/);
    if (!m) return 5667;
    const n = Number(m[1]);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return 5667;
    return n;
  } catch (_) {
    return 5667;
  }
}

function getActiveUdpLockPort() {
  if (ACTIVE_UDP_BACKEND === 'zivpn') return getZivpnListenPort();
  if (ACTIVE_UDP_BACKEND === 'udpcustom' || ACTIVE_UDP_BACKEND === 'udp-custom' || ACTIVE_UDP_BACKEND === 'udphc') {
    return getUdpCustomListenPort();
  }
  if (safeExec('systemctl', ['is-active', '--quiet', ZIVPN_SERVICE])) return getZivpnListenPort();
  return getUdpCustomListenPort();
}

function isIpv6(ip) {
  return String(ip || '').includes(':');
}

function nftDropSnippet(ip, proto, port) {
  const fam = isIpv6(ip) ? 'ip6' : 'ip';
  return `${fam} saddr ${ip} ${proto} dport ${port} drop`;
}

function detectNftInputChain() {
  if (firewallBackendKind() !== 'nft') return null;
  if (safeExec('nft', ['list', 'chain', 'inet', 'filter', 'input'])) {
    return ['inet', 'filter', 'input'];
  }
  if (safeExec('nft', ['list', 'chain', 'ip', 'filter', 'input'])) {
    return ['ip', 'filter', 'input'];
  }
  return null;
}

function addNftDropRule(ip, proto, port) {
  const chain = detectNftInputChain();
  if (!chain) return false;
  const src = String(ip || '').trim();
  const p = String(proto || '').trim().toLowerCase();
  const dport = String(port);
  if (!src || (p !== 'tcp' && p !== 'udp')) return false;
  const fam = isIpv6(src) ? 'ip6' : 'ip';
  const chainDump = readExec('nft', ['list', 'chain', ...chain]);
  if (chainDump.includes(nftDropSnippet(src, p, dport))) return true;
  return safeExec('nft', ['add', 'rule', ...chain, fam, 'saddr', src, p, 'dport', dport, 'drop']);
}

function removeNftDropRule(ip, proto, port) {
  const chain = detectNftInputChain();
  if (!chain) return;
  const src = String(ip || '').trim();
  const p = String(proto || '').trim().toLowerCase();
  const dport = String(port);
  if (!src || (p !== 'tcp' && p !== 'udp')) return;
  const fam = isIpv6(src) ? 'ip6' : 'ip';
  while (safeExec('nft', ['delete', 'rule', ...chain, fam, 'saddr', src, p, 'dport', dport, 'drop'])) {}
}

function addUdpDropRule(ip, port) {
  const src = String(ip || '').trim();
  if (!src) return false;
  const backend = firewallBackendKind();
  if (backend === 'iptables') {
    const cmd = isIpv6(src) ? 'ip6tables' : 'iptables';
    const rule = ['INPUT', '-p', 'udp', '-s', src, '--dport', String(port), '-j', 'DROP'];
    if (safeExec(cmd, ['-w', '5', '-C', ...rule])) return true;
    return safeExec(cmd, ['-w', '5', '-I', ...rule]);
  }
  if (backend === 'nft') {
    return addNftDropRule(src, 'udp', port);
  }
  return false;
}

function removeUdpDropRule(ip, port) {
  const src = String(ip || '').trim();
  if (!src) return;
  const backend = firewallBackendKind();
  if (backend === 'iptables') {
    const cmd = isIpv6(src) ? 'ip6tables' : 'iptables';
    const rule = ['INPUT', '-p', 'udp', '-s', src, '--dport', String(port), '-j', 'DROP'];
    while (safeExec(cmd, ['-w', '5', '-D', ...rule])) {}
    return;
  }
  if (backend === 'nft') {
    removeNftDropRule(src, 'udp', port);
  }
}

function addTcpDropRule(ip, port) {
  const src = String(ip || '').trim();
  if (!src) return false;
  const backend = firewallBackendKind();
  if (backend === 'iptables') {
    const cmd = isIpv6(src) ? 'ip6tables' : 'iptables';
    const rule = ['INPUT', '-p', 'tcp', '-s', src, '--dport', String(port), '-j', 'DROP'];
    if (safeExec(cmd, ['-w', '5', '-C', ...rule])) return true;
    return safeExec(cmd, ['-w', '5', '-I', ...rule]);
  }
  if (backend === 'nft') {
    return addNftDropRule(src, 'tcp', port);
  }
  return false;
}

function removeTcpDropRule(ip, port) {
  const src = String(ip || '').trim();
  if (!src) return;
  const backend = firewallBackendKind();
  if (backend === 'iptables') {
    const cmd = isIpv6(src) ? 'ip6tables' : 'iptables';
    const rule = ['INPUT', '-p', 'tcp', '-s', src, '--dport', String(port), '-j', 'DROP'];
    while (safeExec(cmd, ['-w', '5', '-D', ...rule])) {}
    return;
  }
  if (backend === 'nft') {
    removeNftDropRule(src, 'tcp', port);
  }
}

function normalizeRuleSource(raw) {
  let s = String(raw || '').trim();
  if (!s) return '';
  s = s.replace(/\/(32|128)$/, '');
  return s;
}

function listCurrentTcpDropRuleIps(port, ipv6 = false) {
  const set = new Set();
  if (firewallBackendKind() !== 'iptables') return set;
  const cmd = ipv6 ? 'ip6tables-save' : 'iptables-save';
  const out = readExec(cmd, []);
  if (!out) return set;
  const dport = String(port);
  for (const lineRaw of String(out).split('\n')) {
    const line = String(lineRaw || '').trim();
    if (!line.startsWith('-A INPUT ')) continue;
    if (!line.includes(' -p tcp ')) continue;
    if (!line.includes(` --dport ${dport} `)) continue;
    if (!line.endsWith(' -j DROP')) continue;
    const m = line.match(/-s\s+([^\s]+)/);
    const src = normalizeRuleSource(m?.[1] || '');
    if (!src) continue;
    set.add(src);
  }
  return set;
}

function listCurrentTcpDropRuleIpsNft(port, ipv6 = false) {
  const set = new Set();
  if (firewallBackendKind() !== 'nft') return set;
  const chain = detectNftInputChain();
  if (!chain) return set;
  const dport = String(port);
  const familyToken = ipv6 ? 'ip6 saddr' : 'ip saddr';
  const out = readExec('nft', ['list', 'chain', ...chain]);
  if (!out) return set;
  for (const lineRaw of String(out).split('\n')) {
    const line = String(lineRaw || '').trim();
    if (!line || !line.includes(familyToken)) continue;
    if (!line.includes(' tcp ')) continue;
    if (!line.includes(` dport ${dport} `)) continue;
    if (!line.includes(' drop')) continue;
    const re = ipv6 ? /ip6 saddr\s+([0-9a-fA-F:]+)/ : /ip saddr\s+([0-9.]+)/;
    const m = line.match(re);
    const src = normalizeRuleSource(m?.[1] || '');
    if (!src) continue;
    set.add(src);
  }
  return set;
}

async function cleanupOrphanXrayDropRules() {
  const expectedRows = await all(
    "SELECT DISTINCT ip FROM temp_ip_lock_ips WHERE account_type IN ('vmess','vless','trojan')"
  ).catch(() => []);
  const expected = new Set(
    expectedRows
      .map((r) => normalizeRuleSource(String(r?.ip || '').trim()))
      .filter(Boolean)
  );

  let removed = 0;
  for (const p of XRAY_BLOCK_TCP_PORTS) {
    const ipv4Set = new Set([
      ...Array.from(listCurrentTcpDropRuleIps(p, false)),
      ...Array.from(listCurrentTcpDropRuleIpsNft(p, false))
    ]);
    for (const ip of ipv4Set) {
      if (expected.has(ip)) continue;
      removeTcpDropRule(ip, p);
      removed += 1;
    }
    const ipv6Set = new Set([
      ...Array.from(listCurrentTcpDropRuleIps(p, true)),
      ...Array.from(listCurrentTcpDropRuleIpsNft(p, true))
    ]);
    for (const ip of ipv6Set) {
      if (expected.has(ip)) continue;
      removeTcpDropRule(ip, p);
      removed += 1;
    }
  }
  if (IPLIMIT_DEBUG && removed > 0) {
    console.log(`[iplimit-debug][xray] orphan tcp-drop removed=${removed}`);
  }
}

function disconnectXrayIpNow(ip) {
  const src = String(ip || '').trim();
  if (!src) return;

  // Kill only sockets related to public ingress ports (avoid broad collateral drops).
  for (const p of XRAY_BLOCK_TCP_PORTS) {
    safeExec('ss', ['-K', 'dst', src, 'dport', '=', `:${p}`]);
    safeExec('ss', ['-K', 'dst', src, 'sport', '=', `:${p}`]);
    safeExec('ss', ['-K', 'src', src, 'dport', '=', `:${p}`]);
    safeExec('ss', ['-K', 'src', src, 'sport', '=', `:${p}`]);
    // Compatibility fallback for older iproute2 expression parsing.
    safeExec('ss', ['-K', `dst ${src} dport = :${p}`]);
    safeExec('ss', ['-K', `src ${src} sport = :${p}`]);
  }

  // If conntrack exists, drop tracked flows so packets are cut immediately.
  if (safeExec('conntrack', ['-V'])) {
    for (const p of XRAY_BLOCK_TCP_PORTS) {
      safeExec('conntrack', ['-D', '-p', 'tcp', '-s', src, '--dport', String(p)]);
      safeExec('conntrack', ['-D', '-p', 'tcp', '-d', src, '--sport', String(p)]);
    }
  }
}

function disconnectSshWsByClientPorts(ports) {
  const list = Array.from(new Set((ports || []).map((v) => String(v || '').trim()).filter((v) => /^[0-9]{1,5}$/.test(v))));
  for (const p of list) {
    safeExec('ss', ['-K', `sport = :${p}`]);
    safeExec('ss', ['-K', `dport = :${p}`]);
    safeExec('ss', ['-K', `src 127.0.0.1 sport = :${p}`]);
    safeExec('ss', ['-K', `src 127.0.0.1 dport = :${p}`]);
    safeExec('ss', ['-K', `src ::1 sport = :${p}`]);
    safeExec('ss', ['-K', `src ::1 dport = :${p}`]);
  }
}

function extractClientPortsFromSessionKeys(keys) {
  const out = new Set();
  if (!keys || typeof keys[Symbol.iterator] !== 'function') return out;
  for (const raw of keys) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s) continue;
    const m = s.match(/(?:^|:)([0-9]{1,5})$/);
    if (!m) continue;
    out.add(m[1]);
  }
  return out;
}

function ymdLocalNow() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function isExpiredDate(dateExp, todayYmd = '') {
  const v = String(dateExp || '').trim();
  if (!v) return false;
  if (/^\d{4}-\d{2}-\d{2}[ T][0-9]{2}:[0-9]{2}(:[0-9]{2})?$/.test(v) ||
      /^\d{4}-\d{2}-\d{2}T[0-9]{2}:[0-9]{2}(:[0-9]{2})?(\.[0-9]{1,3})?(Z|[+-][0-9]{2}:[0-9]{2})$/.test(v)) {
    const iso = v.includes('T') ? v : v.replace(' ', 'T');
    const ts = new Date(iso).getTime();
    if (!Number.isFinite(ts)) return false;
    return Date.now() >= ts;
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const today = String(todayYmd || ymdLocalNow()).trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(today)) return false;
  return v < today;
}

async function ensureTables() {
  await run(`CREATE TABLE IF NOT EXISTS sc_bot_callbacks (
    url TEXT PRIMARY KEY,
    registered_at INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL DEFAULT 0,
    last_ok_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    last_error_at INTEGER NOT NULL DEFAULT 0
  )`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS sc_bot_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS sc_bot_event_deliveries (
    event_id INTEGER NOT NULL,
    url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (event_id, url)
  )`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS zivpn_live_sessions (
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    hits INTEGER DEFAULT 1,
    PRIMARY KEY (username, ip)
  )`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS temp_ip_locks (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    locked_until INTEGER NOT NULL,
    zivpn_removed INTEGER DEFAULT 0,
    created_at INTEGER DEFAULT (strftime('%s','now')),
    PRIMARY KEY (account_type, username)
  )`);
  await run(`CREATE TABLE IF NOT EXISTS temp_ip_lock_ips (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    PRIMARY KEY (account_type, username, ip)
  )`);
  await run(`CREATE TABLE IF NOT EXISTS temp_ip_lock_grace (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    grace_until INTEGER NOT NULL,
    created_at INTEGER DEFAULT (strftime('%s','now')),
    PRIMARY KEY (account_type, username)
  )`);
  await run(`CREATE TABLE IF NOT EXISTS iplimit_lock_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_type TEXT NOT NULL,
    service TEXT NOT NULL,
    username TEXT NOT NULL,
    limitip INTEGER NOT NULL DEFAULT 0,
    detected INTEGER NOT NULL DEFAULT 0,
    detected_raw INTEGER NOT NULL DEFAULT 0,
    detected_effective INTEGER NOT NULL DEFAULT 0,
    ips_json TEXT NOT NULL DEFAULT '[]',
    lock_reason TEXT NOT NULL DEFAULT '',
    device_detected_label TEXT NOT NULL DEFAULT '',
    owner_telegram_id INTEGER,
    owner_telegram_chat_id INTEGER,
    locked_at INTEGER NOT NULL,
    locked_until INTEGER NOT NULL,
    unlocked_at INTEGER,
    unlock_reason TEXT NOT NULL DEFAULT '',
    admin_notify_status TEXT NOT NULL DEFAULT 'pending',
    webhook_notify_status TEXT NOT NULL DEFAULT 'pending',
    admin_notify_attempts INTEGER NOT NULL DEFAULT 0,
    webhook_notify_attempts INTEGER NOT NULL DEFAULT 0,
    admin_notify_error TEXT NOT NULL DEFAULT '',
    webhook_notify_error TEXT NOT NULL DEFAULT ''
  )`);
  await run(`CREATE INDEX IF NOT EXISTS idx_iplimit_lock_history_user_time
    ON iplimit_lock_history(account_type, username, locked_at DESC)`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS iplimit_violation_pending (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    signal TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1,
    detected INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (account_type, username, signal)
  )`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS account_quota_usage (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    used_bytes INTEGER DEFAULT 0,
    last_counter_bytes INTEGER DEFAULT 0,
    updated_at INTEGER DEFAULT (strftime('%s','now')),
    PRIMARY KEY (account_type, username)
  )`);
  await run(`CREATE TABLE IF NOT EXISTS account_quota_session_counters (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    session_key TEXT NOT NULL,
    last_counter_bytes INTEGER DEFAULT 0,
    updated_at INTEGER DEFAULT (strftime('%s','now')),
    PRIMARY KEY (account_type, username, session_key)
  )`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS account_quota_locks (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    quota_bytes INTEGER DEFAULT 0,
    used_bytes INTEGER DEFAULT 0,
    locked_at INTEGER DEFAULT (strftime('%s','now')),
    PRIMARY KEY (account_type, username)
  )`);
  // Long-term IP tracker (24h window) untuk audit/peringatan sharing akun.
  await run(`CREATE TABLE IF NOT EXISTS temp_ip_long_history (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    ip TEXT NOT NULL,
    first_seen INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    last_seen INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    PRIMARY KEY (account_type, username, ip)
  )`).catch(() => {});
  // Riwayat jangka panjang hanya untuk audit/peringatan. Tabel ini membatasi
  // spam notifikasi dan tidak pernah dipakai sebagai alasan auto-lock.
  await run(`CREATE TABLE IF NOT EXISTS iplimit_longterm_alerts (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    detected INTEGER NOT NULL DEFAULT 0,
    ips_json TEXT NOT NULL DEFAULT '[]',
    last_alert_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (account_type, username)
  )`).catch(() => {});
  await run(`CREATE TABLE IF NOT EXISTS xray_device_slots (
    account_type TEXT NOT NULL,
    username TEXT NOT NULL,
    slot_no INTEGER NOT NULL DEFAULT 0,
    client_email TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'LEGACY',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    PRIMARY KEY (account_type, username, slot_no),
    UNIQUE (account_type, client_email)
  )`).catch(() => {});
  for (const item of [
    ['vmess', 'account_vmesses'],
    ['vless', 'account_vlesses'],
    ['trojan', 'account_trojans']
  ]) {
    await run(
      `INSERT OR IGNORE INTO xray_device_slots(account_type, username, slot_no, client_email, mode)
       SELECT ?, LOWER(username), 0, LOWER(username), 'LEGACY'
       FROM ${item[1]} WHERE TRIM(COALESCE(username,''))<>''`,
      [item[0]]
    ).catch(() => {});
  }
}

async function createIpLimitLockHistory(data) {
  try {
    const out = await run(
      `INSERT INTO iplimit_lock_history(
         account_type, service, username, limitip, detected,
         detected_raw, detected_effective, ips_json, lock_reason,
         device_detected_label, owner_telegram_id, owner_telegram_chat_id,
         locked_at, locked_until
       ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        String(data?.account_type || ''),
        String(data?.service || ''),
        String(data?.username || ''),
        Number(data?.limitip || 0),
        Number(data?.detected || 0),
        Number(data?.detected_raw || data?.detected || 0),
        Number(data?.detected_effective || data?.detected || 0),
        JSON.stringify(Array.isArray(data?.ips) ? data.ips.filter(Boolean).slice(0, 32) : []),
        String(data?.lock_reason || ''),
        String(data?.device_detected_label || ''),
        Number(data?.owner_telegram_id || 0) || null,
        Number(data?.owner_telegram_chat_id || 0) || null,
        Number(data?.locked_at || Math.floor(Date.now() / 1000)),
        Number(data?.locked_until || Math.floor(Date.now() / 1000))
      ]
    );
    return Number(out?.lastID || 0);
  } catch (err) {
    console.error(`[iplimit-history] gagal mencatat lock user=${String(data?.username || '-')}: ${err?.message || err}`);
    return 0;
  }
}

async function markIpLimitHistoryUnlocked(accountType, username, nowTs, reason) {
  await run(
    `UPDATE iplimit_lock_history
     SET unlocked_at=?, unlock_reason=?
     WHERE id=(
       SELECT id FROM iplimit_lock_history
       WHERE account_type=? AND LOWER(username)=LOWER(?) AND unlocked_at IS NULL
       ORDER BY locked_at DESC LIMIT 1
     )`,
    [Number(nowTs || Math.floor(Date.now() / 1000)), String(reason || 'unlock'), String(accountType || ''), String(username || '')]
  ).catch((err) => {
    console.error(`[iplimit-history] gagal mencatat unlock user=${String(username || '-')}: ${err?.message || err}`);
  });
}

async function retryPendingLockNotifications(nowTs) {
  const rows = await all(
    `SELECT * FROM iplimit_lock_history
     WHERE locked_at >= ? AND locked_at <= ?
       AND ((admin_notify_status IN ('pending','failed') AND admin_notify_attempts < 5)
         OR (webhook_notify_status IN ('pending','failed') AND webhook_notify_attempts < 5))
     ORDER BY locked_at ASC LIMIT 10`,
    [Number(nowTs) - 86400, Number(nowTs) - 30]
  ).catch((err) => {
    console.error(`[iplimit-notify] gagal membaca antrean retry: ${err?.message || err}`);
    return [];
  });
  for (const row of rows) {
    let ips = [];
    try {
      const parsed = JSON.parse(String(row?.ips_json || '[]'));
      if (Array.isArray(parsed)) ips = parsed;
    } catch (_) {}
    const service = String(row?.service || row?.account_type || '-').toUpperCase();
    const evidence = normalizeMultiLoginEvidence(service, Number(row?.detected || 0), ips, {
      detected_raw: Number(row?.detected_raw || 0),
      detected_effective: Number(row?.detected_effective || row?.detected || 0),
      device_detected_label: String(row?.device_detected_label || '')
    });
    const event = {
      event: 'MULTI_LOGIN',
      action: 'LOCK_TMP',
      source_domain: DOMAIN || null,
      service,
      username: String(row?.username || '-'),
      limitip: Number(row?.limitip || 0),
      detected: evidence.effective,
      detected_raw: evidence.reportedRaw > 0 ? evidence.reportedRaw : null,
      detected_effective: evidence.effective,
      observed_ip_raw_count: evidence.observedRaw > 0 ? evidence.observedRaw : null,
      device_detected_label: evidence.label || null,
      lock_reason: String(row?.lock_reason || '') || null,
      ips: evidence.ips,
      unlock_minutes: Math.max(1, Math.ceil((Number(row?.locked_until || 0) - Number(row?.locked_at || 0)) / 60)),
      owner_telegram_id: Number(row?.owner_telegram_id || 0) || null,
      owner_telegram_chat_id: Number(row?.owner_telegram_chat_id || 0) || null,
      occurred_at: new Date(Number(row?.locked_at || nowTs) * 1000).toISOString()
    };
    await deliverMultiLoginNotifications(event, Number(row.id || 0), row);
  }
}

function quotaToBytes(quotaGb) {
  const n = Number(quotaGb || 0);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.floor(n * QUOTA_BYTES_PER_GB);
}

async function getQuotaUsage(type, username) {
  const row = await get(
    "SELECT used_bytes, last_counter_bytes FROM account_quota_usage WHERE account_type=? AND LOWER(username)=LOWER(?)",
    [type, username]
  ).catch(() => null);
  return {
    exists: !!row,
    used: Number(row?.used_bytes || 0),
    lastCounter: Number(row?.last_counter_bytes || 0)
  };
}

async function saveQuotaUsage(type, username, usedBytes, lastCounterBytes = null) {
  const now = Math.floor(Date.now() / 1000);
  await run(
    `INSERT INTO account_quota_usage(account_type, username, used_bytes, last_counter_bytes, updated_at)
     VALUES(?, ?, ?, ?, ?)
     ON CONFLICT(account_type, username) DO UPDATE SET
       used_bytes=excluded.used_bytes,
       last_counter_bytes=excluded.last_counter_bytes,
       updated_at=excluded.updated_at`,
    [type, username, Math.max(0, Math.floor(Number(usedBytes || 0))), Math.max(0, Math.floor(Number(lastCounterBytes || 0))), now]
  ).catch(() => {});
}

async function addQuotaDelta(type, username, deltaBytes, lastCounterBytes = null) {
  const current = await getQuotaUsage(type, username);
  const delta = Math.max(0, Math.floor(Number(deltaBytes || 0)));
  const nextUsed = current.used + delta;
  const nextCounter = lastCounterBytes === null ? current.lastCounter : Math.max(0, Math.floor(Number(lastCounterBytes || 0)));
  await saveQuotaUsage(type, username, nextUsed, nextCounter);
  return nextUsed;
}

function readProcIoTotal(pid) {
  try {
    const p = String(pid || '').trim();
    if (!/^\d+$/.test(p)) return 0;
    const out = fs.readFileSync(`/proc/${p}/io`, 'utf8');
    let rchar = 0;
    let wchar = 0;
    for (const line of out.split(/\r?\n/)) {
      const m = line.match(/^(rchar|wchar):\s*([0-9]+)/);
      if (!m) continue;
      if (m[1] === 'rchar') rchar = Number(m[2] || 0);
      if (m[1] === 'wchar') wchar = Number(m[2] || 0);
    }
    const total = rchar + wchar;
    return Number.isFinite(total) && total > 0 ? total : 0;
  } catch (_) {
    return 0;
  }
}

function readProcStartTicks(pid) {
  try {
    const p = String(pid || '').trim();
    if (!/^\d+$/.test(p)) return '0';
    const stat = fs.readFileSync(`/proc/${p}/stat`, 'utf8');
    const end = stat.lastIndexOf(')');
    if (end < 0) return '0';
    const fields = stat.slice(end + 2).trim().split(/\s+/);
    return String(fields[19] || '0');
  } catch (_) {
    return '0';
  }
}

function sshQuotaUserFromProcessArgs(argsInput) {
  const args = String(argsInput || '').trim();
  let user = '';
  if (/^sshd:\s+/i.test(args)) {
    if (/\[(priv|preauth|listener)\]/i.test(args)) return '';
    user = args.replace(/^sshd:\s*/i, '').split(/\s+/)[0] || '';
    user = user.replace(/@.*$/, '').replace(/\[.*$/, '');
  } else if (/^dropbear[^\s]*\s+\[[^\]]+\]/i.test(args) || /\/dropbear-[^\s]+\s+\[[^\]]+\]/i.test(args)) {
    const m = args.match(/\[([^\]]+)\]/);
    user = String(m?.[1] || '').trim();
  }
  user = user.toLowerCase();
  if (!/^[a-z0-9._-]+$/.test(user)) return '';
  if (user === 'root' || user === 'priv' || user === 'net') return '';
  return user;
}

function readSshProcessQuotaCounters() {
  const map = new Map();
  let psOut = '';
  try {
    psOut = execFileSync('ps', ['-eo', 'pid=,args='], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  } catch (_) {
    return map;
  }
  for (const lineRaw of String(psOut || '').split('\n')) {
    const m = String(lineRaw || '').match(/^\s*(\d+)\s+(.*)$/);
    if (!m) continue;
    const pid = String(m[1] || '').trim();
    const user = sshQuotaUserFromProcessArgs(m[2]);
    if (!user) continue;
    const counter = readProcIoTotal(pid);
    if (counter <= 0) continue;
    const startTicks = readProcStartTicks(pid);
    const sessionKey = `proc:${pid}:${startTicks}`;
    if (!map.has(user)) map.set(user, new Map());
    map.get(user).set(sessionKey, counter);
  }
  return map;
}

let dropbearAuthPortUserMapCache = null;

function readDropbearAuthPortUserMap() {
  if (dropbearAuthPortUserMapCache instanceof Map) return dropbearAuthPortUserMapCache;
  const map = new Map();
  try {
    const liveStateFile = '/run/sc-1forcr/ssh-live.map';
    if (fs.existsSync(liveStateFile)) {
      const state = fs.readFileSync(liveStateFile, 'utf8');
      for (const lineRaw of String(state || '').split(/\r?\n/)) {
        const parts = String(lineRaw || '').trim().split('|');
        const port = String(parts[0] || '').trim();
        const user = String(parts[2] || '').trim().toLowerCase();
        if (/^[0-9]{1,5}$/.test(port) && /^[a-z0-9._-]+$/.test(user) && user !== 'root') {
          map.set(port, user);
        }
      }
    }
  } catch (_) {}
  const logs = [
    readJournalOnce(['-u', 'dropbear', '-n', String(DROPBEAR_LOG_MAX_LINES), '--no-pager']),
    readJournalOnce(['-u', 'dropbear', '--since', `-${RECENT_AUTH_WINDOW_MINUTES} min`, '-n', String(DROPBEAR_RECENT_LOG_MAX_LINES), '--no-pager'])
  ].join('\n');
  for (const lineRaw of String(logs || '').split('\n')) {
    const parsed = parseDropbearAuthLine(lineRaw);
    if (!parsed) continue;
    const user = String(parsed.username || '').trim().toLowerCase();
    const port = String(parsed.port || '').trim();
    if (!user || !/^[0-9]{1,5}$/.test(port)) continue;
    map.set(port, user);
  }
  dropbearAuthPortUserMapCache = map;
  return map;
}

// Setelah HP berganti IP, sesi lama bisa tetap tercatat aktif sampai keepalive
// memutusnya, lalu terbaca sebagai IP kedua. Sesi dihitung hanya kalau klien
// masih mengirim data (kolom ClientToSSH naik) sejak pengecekan sebelumnya.
const SSHWS_ACTIVITY_STATE_FILE = '/var/lib/sc-1forcr/iplimit-sshws-activity.json';
const SSHWS_ACTIVITY_MAX_AGE_SECONDS = Math.max(900, CHECK_INTERVAL_MINUTES * 180);
let sshWsActivePortIpCache = null;
function readSshWsActivePortIpMap() {
  if (sshWsActivePortIpCache) return sshWsActivePortIpCache;
  const out = new Map();
  const nowTs = Math.floor(Date.now() / 1000);
  let previous = {};
  try {
    const state = JSON.parse(fs.readFileSync(SSHWS_ACTIVITY_STATE_FILE, 'utf8'));
    const age = nowTs - Number(state?.updatedAt || 0);
    if (age >= 0 && age <= SSHWS_ACTIVITY_MAX_AGE_SECONDS && state?.sessions && typeof state.sessions === 'object') {
      previous = state.sessions;
    }
  } catch (_) {}
  const current = {};
  try {
    if (SSHWS_QUOTA_STATE_FILE && fs.existsSync(SSHWS_QUOTA_STATE_FILE)) {
      const raw = fs.readFileSync(SSHWS_QUOTA_STATE_FILE, 'utf8');
      for (const lineRaw of String(raw || '').split(/\r?\n/)) {
        const line = String(lineRaw || '').trim();
        if (!line || line.startsWith('#')) continue;
        const parts = line.split('\t');
        if (parts.length < 7) continue;
        const id = String(parts[0] || '').trim();
        const port = String(parts[1] || '').trim();
        const clientBytes = Number(parts[2] || 0);
        const active = String(parts[5] || '').trim();
        const ip = extractIp(String(parts[6] || '').trim());
        if (!/^[0-9]{1,5}$/.test(port) || active !== '1' || !ip || isLoopbackIp(ip)) continue;
        if (id && Number.isFinite(clientBytes)) current[id] = clientBytes;
        // Sesi baru belum punya pembanding, jadi tetap dihitung; konfirmasi dua
        // siklus memastikan sesi yang ternyata mati tidak ikut memicu lock.
        const previousBytes = id ? previous[id] : undefined;
        if (previousBytes !== undefined && !(clientBytes > Number(previousBytes))) continue;
        out.set(port, ip);
      }
    }
  } catch (_) {}
  try {
    const tmp = `${SSHWS_ACTIVITY_STATE_FILE}.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify({ updatedAt: nowTs, sessions: current }), { mode: 0o600 });
    fs.renameSync(tmp, SSHWS_ACTIVITY_STATE_FILE);
  } catch (_) {}
  sshWsActivePortIpCache = out;
  return out;
}

function readSshWsActiveIpMap() {
  const out = new Map();
  const portIp = readSshWsActivePortIpMap();
  if (portIp.size < 1) return out;
  const portUser = readDropbearAuthPortUserMap();
  for (const [port, ip] of portIp.entries()) {
    const user = String(portUser.get(port) || '').trim().toLowerCase();
    if (!user || user === 'root') continue;
    addIpToUserMap(out, user, ip);
  }
  return out;
}

function readSshWsQuotaCounters() {
  const out = new Map();
  try {
    if (!SSHWS_QUOTA_STATE_FILE || !fs.existsSync(SSHWS_QUOTA_STATE_FILE)) return out;
    const portUser = readDropbearAuthPortUserMap();
    if (portUser.size < 1) return out;
    const now = Math.floor(Date.now() / 1000);
    const maxAge = Math.max(3600, CHECK_INTERVAL_MINUTES * 60 * 12);
    const raw = fs.readFileSync(SSHWS_QUOTA_STATE_FILE, 'utf8');
    for (const lineRaw of String(raw || '').split(/\r?\n/)) {
      const line = String(lineRaw || '').trim();
      if (!line || line.startsWith('#')) continue;
      const parts = line.split('\t');
      if (parts.length < 6) continue;
      const sessionId = String(parts[0] || '').trim();
      const port = String(parts[1] || '').trim();
      const up = Number(parts[2] || 0);
      const down = Number(parts[3] || 0);
      const updatedAt = Number(parts[4] || 0);
      if (!sessionId || !/^[0-9]{1,5}$/.test(port)) continue;
      if (!Number.isFinite(updatedAt) || updatedAt <= 0 || updatedAt < now - maxAge) continue;
      const total = Math.max(0, Math.floor((Number.isFinite(up) ? up : 0) + (Number.isFinite(down) ? down : 0)));
      if (total <= 0) continue;
      const user = String(portUser.get(port) || '').trim().toLowerCase();
      if (!user || user === 'root') continue;
      if (!out.has(user)) out.set(user, new Map());
      out.get(user).set(`sshws:${sessionId}:${port}`, total);
    }
  } catch (_) {}
  return out;
}

async function addQuotaSessionDeltas(type, username, sessionCounters, cleanupPrefix = '', countFirstSample = false) {
  const t = String(type || '').trim().toLowerCase();
  const user = String(username || '').trim();
  if (!t || !user || !(sessionCounters instanceof Map) || sessionCounters.size < 1) return 0;
  const now = Math.floor(Date.now() / 1000);
  let totalDelta = 0;
  const activeKeys = [];
  for (const [sessionKeyRaw, counterRaw] of sessionCounters.entries()) {
    const sessionKey = String(sessionKeyRaw || '').trim();
    const counter = Math.max(0, Math.floor(Number(counterRaw || 0)));
    if (!sessionKey || counter <= 0) continue;
    activeKeys.push(sessionKey);
    const row = await get(
      "SELECT last_counter_bytes FROM account_quota_session_counters WHERE account_type=? AND LOWER(username)=LOWER(?) AND session_key=?",
      [t, user, sessionKey]
    ).catch(() => null);
    const prev = Number(row?.last_counter_bytes || 0);
    const delta = row ? (counter >= prev ? counter - prev : counter) : (countFirstSample ? counter : 0);
    if (delta > 0) totalDelta += delta;
    await run(
      `INSERT INTO account_quota_session_counters(account_type, username, session_key, last_counter_bytes, updated_at)
       VALUES(?, ?, ?, ?, ?)
       ON CONFLICT(account_type, username, session_key) DO UPDATE SET
         last_counter_bytes=excluded.last_counter_bytes,
         updated_at=excluded.updated_at`,
      [t, user, sessionKey, counter, now]
    ).catch(() => {});
  }
  if (activeKeys.length > 0) {
    const placeholders = activeKeys.map(() => '?').join(',');
    const prefix = String(cleanupPrefix || '').trim();
    const sqlPrefix = prefix ? ' AND session_key LIKE ?' : '';
    const params = prefix ? [t, user, `${prefix}%`, ...activeKeys] : [t, user, ...activeKeys];
    await run(
      `DELETE FROM account_quota_session_counters
       WHERE account_type=? AND LOWER(username)=LOWER(?)${sqlPrefix} AND session_key NOT IN (${placeholders})`,
      params
    ).catch(() => {});
  }
  await run("DELETE FROM account_quota_session_counters WHERE updated_at < ?", [now - 86400]).catch(() => {});
  return Math.max(0, Math.floor(totalDelta));
}

// Penghitung kuota SSH berbasis owner (V.1FSC.136). Satu rule per UID akun
// aktif. Dulu rule tidak pernah dibuang saat akun dihapus: di id2 ada 88 rule
// untuk 68 UID, dan rule akun lama (scquota:slowdnstest, UID 1000) berada di
// atas rule akun baru yang memakai ulang UID itu, sehingga trafik akun baru
// masuk ke penghitung akun lama (iptables berhenti di RETURN pertama).
const SSH_QUOTA_CHAIN = 'SC_1FORCR_QUOTA_OUT';
// Rule yang harus tetap di atas jump kuota: gerbang ON/OFF dan ACCEPT balasan
// dnstt (setiap jawaban DNS dulu menelusuri semua rule owner di chain ini).
const SSH_QUOTA_PINNED_OUT = /^-A OUTPUT (-j SC1FORCR_SVC_OUT$|.* --comment sc-slowdns( |$))/;

function readPasswdUids() {
  const map = new Map();
  try {
    for (const line of fs.readFileSync('/etc/passwd', 'utf8').split(/\r?\n/)) {
      const f = line.split(':');
      if (f.length >= 3 && f[0] && /^\d+$/.test(f[2]) && !map.has(f[0])) map.set(f[0], f[2]);
    }
  } catch (_) {}
  return map;
}

// Rule yang terpasang beserta counter-nya, urut seperti di chain. null = chain
// belum ada. foreign = rule lain yang bukan bentuk penghitung SC.
function readSshQuotaRules() {
  const out = readExec('iptables', ['-w', '10', '-L', SSH_QUOTA_CHAIN, '-vxn']);
  if (!out.trim()) return null;
  const rules = [];
  let foreign = 0;
  let num = 0;
  for (const line of out.split(/\r?\n/)) {
    if (!/^\s*\d+\s+\d+\s/.test(line)) continue;
    num++;
    const m = line.match(/^\s*(\d+)\s+(\d+)\s+RETURN\s.*\bowner UID match (\d+) \/\*\s*scquota:([^*\s]+)\s*\*\//);
    if (!m) {
      foreign++;
      continue;
    }
    rules.push({ num, pkts: m[1], bytes: m[2], uid: m[3], user: m[4].toLowerCase() });
  }
  return { rules, foreign };
}

// Akun aktif -> [{uid, user}]: satu rule per UID dan per username. UID 0 dan
// akun tanpa UID dilewati. UID dibaca dari /etc/passwd sekali per siklus (dulu
// satu proses `id` per akun tiap 5 menit).
function desiredSshQuotaRules(rows) {
  const passwd = readPasswdUids();
  const out = [];
  const uids = new Set();
  const users = new Set();
  for (const row of rows) {
    const user = String(row?.username || '').trim();
    const key = user.toLowerCase();
    if (!user || users.has(key)) continue;
    let uid = passwd.get(user);
    if (uid === undefined) uid = readExec('id', ['-u', user]).trim();
    if (!/^\d+$/.test(uid) || uid === '0' || uids.has(uid)) continue;
    uids.add(uid);
    users.add(key);
    out.push({ uid, user: key });
  }
  return out;
}

const sshQuotaRuleKey = (r) => `${r.uid}|${r.user}`;
const sshQuotaRuleSpec = (r) => ['-m', 'owner', '--uid-owner', r.uid, '-m', 'comment', '--comment', `scquota:${r.user}`, '-j', 'RETURN'];

// Bangun ulang chain dalam satu commit iptables-restore (--noflush hanya
// mengosongkan chain ini). Counter rule yang tetap (UID dan akun sama) dibawa
// ke rule baru, jadi byte yang sudah terhitung tidak hilang; hanya trafik di
// antara pembacaan counter dan commit (milidetik) yang tidak terhitung.
function rebuildSshQuotaChain(want, currentRules) {
  const carry = new Map();
  for (const r of currentRules) {
    if (!carry.has(sshQuotaRuleKey(r))) carry.set(sshQuotaRuleKey(r), r);
  }
  const lines = ['*filter', `:${SSH_QUOTA_CHAIN} - [0:0]`];
  for (const r of want) {
    const c = carry.get(sshQuotaRuleKey(r));
    lines.push(`${c ? `[${c.pkts}:${c.bytes}] ` : ''}-A ${SSH_QUOTA_CHAIN} ${sshQuotaRuleSpec(r).join(' ')}`);
  }
  lines.push('COMMIT', '');
  return safeExec('iptables-restore', ['-w', '10', '--noflush', '--counters'], lines.join('\n'));
}

// Posisi jump kuota: tepat di bawah rule yang dipin (gerbang + ACCEPT dnstt).
function sshQuotaJumpPosition() {
  let pos = 1;
  for (const line of readExec('iptables', ['-w', '10', '-S', 'OUTPUT']).split(/\r?\n/)) {
    if (!line.startsWith('-A OUTPUT ')) continue;
    if (!SSH_QUOTA_PINNED_OUT.test(line)) break;
    pos++;
  }
  return pos;
}

// Jump hanya untuk paket milik rentang UID akun (dibulatkan per 1000 supaya
// jarang berubah). Paket Xray (nobody), root, dnstt, dan user sistem lain tidak
// lagi menelusuri semua rule owner. Rentang ditolak kernel = jump polos lama.
function ensureSshQuotaJump(want) {
  const uids = want.map((r) => Number(r.uid));
  const lo = Math.min(...uids);
  const hi = Math.max(...uids);
  const from = lo >= 1000 ? Math.floor(lo / 1000) * 1000 : lo;
  let to = Math.max(hi, Math.ceil((hi + 1) / 1000) * 1000 - 1);
  // nobody (65534, Xray) jangan ikut kecuali memang ada akun di atasnya.
  if (hi < 65534) to = Math.min(to, 65533);
  const desired = ['-m', 'owner', '--uid-owner', `${from}-${to}`, '-j', SSH_QUOTA_CHAIN];
  const jumps = readExec('iptables', ['-w', '10', '-S', 'OUTPUT']).split(/\r?\n/)
    .filter((l) => l.startsWith('-A OUTPUT ') && new RegExp(`-j ${SSH_QUOTA_CHAIN}(\\s|$)`).test(l));
  if (jumps.length === 1 && safeExec('iptables', ['-w', '10', '-C', 'OUTPUT', ...desired])) return;
  for (const line of jumps) safeExec('iptables', ['-w', '10', '-D', ...line.slice(3).trim().split(/\s+/)]);
  const pos = String(sshQuotaJumpPosition());
  if (!safeExec('iptables', ['-w', '10', '-I', 'OUTPUT', pos, ...desired])) {
    safeExec('iptables', ['-w', '10', '-I', 'OUTPUT', pos, '-j', SSH_QUOTA_CHAIN]);
  }
}

function setupSshQuotaAccounting(rows = []) {
  // Daftar akun kosong bisa berarti database gagal dibaca: rule yang ada dibiarkan.
  if (!Array.isArray(rows) || rows.length === 0) return new Map();
  const want = desiredSshQuotaRules(rows);
  if (want.length === 0) return new Map();
  let current = readSshQuotaRules();
  if (!current) {
    safeExec('iptables', ['-w', '10', '-N', SSH_QUOTA_CHAIN]);
    current = readSshQuotaRules() || { rules: [], foreign: 0 };
  }
  const wantKeys = new Set(want.map(sshQuotaRuleKey));
  const seen = new Set();
  let stale = current.foreign > 0;
  for (const r of current.rules) {
    const k = sshQuotaRuleKey(r);
    if (!wantKeys.has(k) || seen.has(k)) stale = true;
    seen.add(k);
  }
  const missing = want.filter((r) => !seen.has(sshQuotaRuleKey(r)));
  if (stale && !rebuildSshQuotaChain(want, current.rules)) {
    // iptables-restore gagal: buang rule basi satu per satu menurut nomor
    // rule, dari bawah supaya nomor di atasnya tetap. "-D spec" menghapus
    // salinan pertama, padahal salinan pertama yang dipertahankan (counter
    // rule yang tetap tidak tersentuh). Rule asing tanpa bentuk SC dibiarkan.
    const kept = new Set();
    const drop = [];
    for (const r of current.rules) {
      const k = sshQuotaRuleKey(r);
      if (wantKeys.has(k) && !kept.has(k)) {
        kept.add(k);
        continue;
      }
      drop.push(r.num);
    }
    for (const num of drop.sort((a, b) => b - a)) {
      safeExec('iptables', ['-w', '10', '-D', SSH_QUOTA_CHAIN, String(num)]);
    }
    for (const r of missing) safeExec('iptables', ['-w', '10', '-A', SSH_QUOTA_CHAIN, ...sshQuotaRuleSpec(r)]);
  } else if (!stale) {
    for (const r of missing) safeExec('iptables', ['-w', '10', '-A', SSH_QUOTA_CHAIN, ...sshQuotaRuleSpec(r)]);
  }
  ensureSshQuotaJump(want);
  const map = new Map();
  for (const r of (readSshQuotaRules() || { rules: [] }).rules) {
    const bytes = Number(r.bytes);
    if (wantKeys.has(sshQuotaRuleKey(r)) && !map.has(r.user) && Number.isFinite(bytes)) map.set(r.user, bytes);
  }
  return map;
}

function parseXrayStatsOutput(out, username) {
  const userKey = String(username || '').trim().toLowerCase();
  if (!out || !userKey) return 0;
  let total = 0;
  const addIfMatch = (name, value) => {
    const n = String(name || '').toLowerCase();
    const v = Number(value || 0);
    if (!Number.isFinite(v) || v <= 0) return;
    if (n.includes(`user>>>${userKey}>>>traffic>>>`)) total += v;
  };
  try {
    const parsed = JSON.parse(out);
    const walk = (node) => {
      if (!node || typeof node !== 'object') return;
      if (node.name !== undefined && node.value !== undefined) addIfMatch(node.name, node.value);
      for (const v of Object.values(node)) {
        if (Array.isArray(v)) v.forEach(walk);
        else if (v && typeof v === 'object') walk(v);
      }
    };
    walk(parsed);
  } catch (_) {}
  for (const m of out.matchAll(/name:\s*"([^"]+)"[\s\S]*?value:\s*([0-9]+)/g)) {
    addIfMatch(m[1], m[2]);
  }
  for (const m of out.matchAll(/"name"\s*:\s*"([^"]+)"[\s\S]*?"value"\s*:\s*([0-9]+)/g)) {
    addIfMatch(m[1], m[2]);
  }
  return total;
}

function queryXrayUserTrafficDelta(username) {
  const user = String(username || '').trim();
  if (!user) return 0;
  const pattern = `user>>>${user}>>>traffic`;
  const bins = ['/usr/local/bin/xray', '/usr/bin/xray', 'xray'];
  const argSets = [
    ['api', 'statsquery', '--server=127.0.0.1:10085', '-pattern', pattern, '-reset=true'],
    ['api', 'statsquery', '--server=127.0.0.1:10085', '-pattern', pattern, '-reset']
  ];
  for (const bin of bins) {
    for (const args of argSets) {
      const out = readExec(bin, args);
      const value = parseXrayStatsOutput(out, user);
      if (value > 0) return value;
    }
  }
  return 0;
}

// Total trafik per email dari satu output statsquery. JSON (Xray modern)
// dibaca utuh; format teks lama dibaca per blok stat, karena nilai 0 tidak
// dicetak dan pencocokan bebas bisa memasangkan nama dengan nilai stat lain.
function parseXrayAllUserTraffic(out) {
  const totals = new Map();
  const add = (name, value) => {
    const match = String(name || '').toLowerCase().match(/^user>>>(.+)>>>traffic>>>(?:uplink|downlink)$/);
    const bytes = Number(value || 0);
    if (!match || !Number.isFinite(bytes) || bytes <= 0) return;
    totals.set(match[1], (totals.get(match[1]) || 0) + bytes);
  };
  try {
    const walk = (node) => {
      if (!node || typeof node !== 'object') return;
      if (node.name !== undefined && node.value !== undefined) add(node.name, node.value);
      for (const v of Object.values(node)) {
        if (Array.isArray(v)) v.forEach(walk);
        else if (v && typeof v === 'object') walk(v);
      }
    };
    walk(JSON.parse(out));
    return totals;
  } catch (_) {}
  for (const block of String(out || '').split(/(?=name:\s*")/)) {
    const name = block.match(/^name:\s*"([^"]+)"/);
    if (!name) continue;
    const value = block.match(/value:\s*"?([0-9]+)/);
    add(name[1], value ? value[1] : 0);
  }
  return totals;
}

// Satu query untuk semua akun per siklus. Dulu tiap akun menjalankan program
// xray sendiri, hingga 4 proses untuk akun tanpa trafik (±20 ms CPU tiap
// proses). Reset sekaligus aman karena loop kuota memproses semua akun Xray
// aktif. null berarti perintahnya gagal (belum ada counter yang ter-reset),
// dan pemanggil kembali ke query per akun.
function queryAllXrayUserTraffic() {
  const bins = ['/usr/local/bin/xray', '/usr/bin/xray', 'xray'];
  const argSets = [
    ['api', 'statsquery', '--server=127.0.0.1:10085', '-pattern', 'user>>>', '-reset=true'],
    ['api', 'statsquery', '--server=127.0.0.1:10085', '-pattern', 'user>>>', '-reset']
  ];
  for (const bin of bins) {
    for (const args of argSets) {
      const out = readExec(bin, args);
      if (String(out || '').trim()) return parseXrayAllUserTraffic(out);
    }
  }
  return null;
}

async function isQuotaLocked(type, username) {
  const row = await get("SELECT 1 AS ok FROM account_quota_locks WHERE account_type=? AND LOWER(username)=LOWER(?)", [type, username]).catch(() => null);
  return !!row;
}

async function lockSshForQuota(row, usedBytes, quotaBytes) {
  const user = String(row?.username || '').trim();
  const pass = String(row?.password || '').trim();
  if (!user || await isQuotaLocked('ssh', user)) return { zivpnChanged: false, udpcustomChanged: false };
  // Sama seperti lock multi-login: bunuh per-PID dulu, pkill pola sebagai cadangan.
  killSshSessionsForUser(user);
  safeExec('pkill', ['-KILL', '-u', user]);
  safeExec('pkill', ['-KILL', '-f', `sshd: ${user}`]);
  safeExec('pkill', ['-KILL', '-f', `dropbear.*\\[${user}\\]`]);
  safeExec('passwd', ['-l', user]);
  killSshSessionsForUser(user);
  await verifySshSessionsClosed(user, 'quota');
  const zivpnChanged = removeZivpnUser(user);
  let udpcustomChanged = false;
  if (pass && removeUdpcustomUser(pass)) udpcustomChanged = true;
  if (removeUdpcustomUser(user)) udpcustomChanged = true;
  await run("UPDATE account_sshs SET status='LOCK_QUOTA' WHERE LOWER(username)=LOWER(?)", [user]).catch(() => {});
  await run(
    "INSERT OR REPLACE INTO account_quota_locks(account_type, username, quota_bytes, used_bytes, locked_at) VALUES('ssh', ?, ?, ?, strftime('%s','now'))",
    [user, quotaBytes, usedBytes]
  ).catch(() => {});
  await notifyQuotaLock('ssh/zivpn/udphc', user, quotaBytes, usedBytes, Number(row?.owner_telegram_id || 0) || null, Number(row?.owner_telegram_chat_id || 0) || null);
  return { zivpnChanged, udpcustomChanged };
}

async function lockXrayForQuota(type, table, row, usedBytes, quotaBytes) {
  const user = String(row?.username || '').trim();
  if (!user || await isQuotaLocked(type, user)) return false;
  await run(`UPDATE ${table} SET status='LOCK_QUOTA' WHERE LOWER(username)=LOWER(?)`, [user]).catch(() => {});
  await run(
    "INSERT OR REPLACE INTO account_quota_locks(account_type, username, quota_bytes, used_bytes, locked_at) VALUES(?, ?, ?, ?, strftime('%s','now'))",
    [type, user, quotaBytes, usedBytes]
  ).catch(() => {});
  await notifyQuotaLock(type, user, quotaBytes, usedBytes, Number(row?.owner_telegram_id || 0) || null, Number(row?.owner_telegram_chat_id || 0) || null);
  return true;
}

async function enforceQuotaLimits() {
  if (!QUOTA_LOCK_ENABLED) return { zivpnChanged: false, udpcustomChanged: false, xrayChanged: false };
  let zivpnChanged = false;
  let udpcustomChanged = false;
  let xrayChanged = false;

  const sshRows = await all(
    "SELECT username, password, quota, owner_telegram_id, owner_telegram_chat_id FROM account_sshs " +
    "WHERE UPPER(TRIM(COALESCE(status,'')))='AKTIF'"
  ).catch(() => []);
  const sshCounters = setupSshQuotaAccounting(sshRows);
  const sshProcCounters = readSshProcessQuotaCounters();
  const sshWsCounters = readSshWsQuotaCounters();
  const slowdnsCounters = sshRows.length ? readSlowdnsQuotaCounters(Math.floor(Date.now() / 1000)) : new Map();
  for (const row of sshRows) {
    const user = String(row?.username || '').trim();
    const key = user.toLowerCase();
    const quotaBytes = quotaToBytes(row?.quota);
    if (!user) continue;
    const counter = Number(sshCounters.get(key) || 0);
    const current = await getQuotaUsage('ssh', user);
    let ownerDelta = 0;
    if (current.exists) {
      ownerDelta = counter >= current.lastCounter ? counter - current.lastCounter : counter;
    }
    const procDelta = await addQuotaSessionDeltas('ssh', user, sshProcCounters.get(key) || new Map(), 'proc:');
    const sshWsDelta = await addQuotaSessionDeltas('ssh', user, sshWsCounters.get(key) || new Map(), 'sshws:', true);
    // SlowDNS lewat DNSTT -> Dropbear tidak tumpang tindih dengan tiga sumber
    // di atas (Dropbear jalan sebagai root, tanpa mux), jadi ditambahkan.
    const slowdnsDelta = await addQuotaSessionDeltas('ssh', user, slowdnsCounters.get(key) || new Map(), 'slowdns:', true);
    const delta = Math.max(ownerDelta, procDelta, sshWsDelta) + slowdnsDelta;
    const used = await addQuotaDelta('ssh', user, delta, counter);
    if (IPLIMIT_DEBUG) console.log(`[quota-debug][ssh] user=${user} quota=${quotaBytes} used=${used} delta=${delta} owner_delta=${ownerDelta} proc_delta=${procDelta} sshws_delta=${sshWsDelta} slowdns_delta=${slowdnsDelta} counter=${counter}`);
    if (quotaBytes > 0 && used >= quotaBytes) {
      const out = await lockSshForQuota(row, used, quotaBytes);
      if (out.zivpnChanged) zivpnChanged = true;
      if (out.udpcustomChanged) udpcustomChanged = true;
    }
  }

  const xrayScan = [
    { type: 'vmess', table: 'account_vmesses' },
    { type: 'vless', table: 'account_vlesses' },
    { type: 'trojan', table: 'account_trojans' }
  ];
  const xrayTraffic = queryAllXrayUserTraffic();
  for (const item of xrayScan) {
    const rows = await all(
      `SELECT username, quota, owner_telegram_id, owner_telegram_chat_id FROM ${item.table} ` +
      "WHERE UPPER(TRIM(COALESCE(status,'')))='AKTIF'"
    ).catch(() => []);
    for (const row of rows) {
      const user = String(row?.username || '').trim();
      const quotaBytes = quotaToBytes(row?.quota);
      if (!user) continue;
      const delta = xrayTraffic
        ? Number(xrayTraffic.get(user.toLowerCase()) || 0)
        : queryXrayUserTrafficDelta(user);
      const used = await addQuotaDelta(item.type, user, delta, null);
      if (IPLIMIT_DEBUG) console.log(`[quota-debug][${item.type}] user=${user} quota=${quotaBytes} used=${used} delta=${delta}`);
      if (quotaBytes > 0 && used >= quotaBytes) {
        if (await lockXrayForQuota(item.type, item.table, row, used, quotaBytes)) xrayChanged = true;
      }
    }
  }

  return { zivpnChanged, udpcustomChanged, xrayChanged };
}

async function pruneIpLimitLockHistory(nowTs) {
  let lastPrune = 0;
  try {
    lastPrune = Number(String(fs.readFileSync(LOCK_HISTORY_PRUNE_STATE_FILE, 'utf8') || '').trim()) || 0;
  } catch (_) {}
  // Checker dapat berjalan tiap beberapa menit; pruning cukup sekali per 24 jam.
  if (lastPrune > 0 && nowTs >= lastPrune && nowTs - lastPrune < 86400) return;

  const cutoff = nowTs - (LOCK_HISTORY_RETENTION_DAYS * 86400);
  let result;
  try {
    result = await run(
      `DELETE FROM iplimit_lock_history
       WHERE locked_at < ?
         AND (unlocked_at IS NOT NULL OR locked_until < ?)`,
      [cutoff, cutoff]
    );
  } catch (err) {
    console.error(`[iplimit-history] pruning gagal: ${err?.message || err}`);
    return;
  }

  try {
    fs.mkdirSync(require('path').dirname(LOCK_HISTORY_PRUNE_STATE_FILE), { recursive: true });
    const tmp = `${LOCK_HISTORY_PRUNE_STATE_FILE}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, `${nowTs}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, LOCK_HISTORY_PRUNE_STATE_FILE);
  } catch (err) {
    console.error(`[iplimit-history] gagal menyimpan waktu pruning: ${err?.message || err}`);
  }
  const removed = Number(result?.changes || 0);
  if (removed > 0 || IPLIMIT_DEBUG) {
    console.log(`[iplimit-history] retention=${LOCK_HISTORY_RETENTION_DAYS}d removed=${removed}`);
  }
}

async function cleanupExpiredGrace(nowTs) {
  await run("DELETE FROM temp_ip_lock_grace WHERE grace_until <= ?", [nowTs]).catch(() => {});
  const pendingCutoff = nowTs - Math.max(3600, SSHWS_HARD_LIMIT_MAX_GAP_SECONDS * 2);
  await run("DELETE FROM iplimit_violation_pending WHERE last_seen < ?", [pendingCutoff]).catch(() => {});
  // Bersihkan long-term IP history lebih dari 24 jam.
  const longTermCutoff = nowTs - (24 * 3600);
  await run("DELETE FROM temp_ip_long_history WHERE last_seen < ?", [longTermCutoff]).catch(() => {});
  await run("DELETE FROM iplimit_longterm_alerts WHERE last_alert_at < ?", [nowTs - (7 * 86400)]).catch(() => {});
  await pruneIpLimitLockHistory(nowTs);
}

// Identitas tunnel berasal dari DNSTT, bukan jumlah socket SSH/IP resolver.
// Hanya tunnel berumur >=90 detik dengan trafik klien baru sejak sampel sebelumnya
// yang menjadi bukti. Baseline hilang/gagal disimpan atau metadata tidak lengkap
// selalu menghasilkan nol bukti, sehingga akun tidak terkunci karena data rusak.
function readSlowdnsTunnelUsage(nowTs) {
  const result = new Map();
  result.xray = new Map();
  // Tunnel yang juga punya bukti aktif di pengecekan sebelumnya (V.1FSC.168).
  result.stable = new Map();
  result.xrayStable = new Map();
  let configured = SLOWDNS_AUTO_LOCK_ENABLED;
  try {
    const conf = fs.readFileSync('/etc/sc-1forcr.env', 'utf8');
    const values = [...conf.matchAll(/^SLOWDNS_AUTO_LOCK_ENABLE=([^\r\n]*)/gm)];
    if (values.length) configured = /^(1|true|on|yes)$/i.test(values.at(-1)[1].replace(/["'\s]/g, '') || '1');
  } catch (_) {}
  if (!configured) return result;
  try {
    const state = fs.readFileSync('/var/lib/sc-1forcr/slowdns.state', 'utf8');
    if (!/^ENABLED=1\s*$/m.test(state)) return result;
    const snap = readSlowdnsSnapshot();
    if (!snap) return result;
    lastSlowdnsSnapshot = { at: Date.now(), snap };
    const instance = snap.instance;
    let previous = null;
    try { previous = JSON.parse(fs.readFileSync(SLOWDNS_ACTIVITY_FILE, 'utf8')); } catch (_) {}
    const age = nowTs - Number(previous?.updatedAt || 0);
    const baselineValid = previous?.instance === instance && age > 0 && age <= SSHWS_HARD_LIMIT_MAX_GAP_SECONDS;
    const baseline = baselineValid && previous?.rows && typeof previous.rows === 'object' ? previous.rows : {};
    // Tunnel aktif pengecekan sebelumnya hanya dipakai kalau jaraknya wajar:
    // pengecekan yang terlalu rapat tidak boleh menjadi "dua pengecekan".
    const prevActive = baselineValid && age >= SSHWS_HARD_LIMIT_MIN_GAP_SECONDS &&
      previous?.active && typeof previous.active === 'object' ? previous.active : {};
    const active = Object.create(null);
    const noteActive = (stableMap, accountKey, id) => {
      const k = `${stableMap === result.stable ? 's' : 'x'}|${accountKey}`;
      (active[k] || (active[k] = [])).push(id);
      const before = prevActive[k];
      if (Array.isArray(before) && before.includes(id)) {
        if (!stableMap.has(accountKey)) stableMap.set(accountKey, new Set());
        stableMap.get(accountKey).add(id);
      }
    };
    const current = Object.create(null);
    for (const row of snap.live) {
      const { user, cid, up, port, started } = row;
      const key = `${user}|${cid}|${port}|${started}`;
      current[key] = up;
      const old = baseline[key];
      const startedSec = Number(started.slice(0, -9));
      if (!baselineValid || !Number.isSafeInteger(old) || up <= old || nowTs - startedSec < 90) continue;
      if (!result.has(user)) result.set(user, new Set());
      if (!result.get(user).has(`${instance}:${cid}`)) noteActive(result.stable, user, `${instance}:${cid}`);
      result.get(user).add(`${instance}:${cid}`);
    }
    // SlowDNS Xray: aturan bukti sama (umur >=90 detik, byte klien baru sejak
    // baseline). Kunci "x|" terpisah dari SSH; hasil di result.xray dengan
    // kunci "protokol|akun".
    for (const row of snap.xray || []) {
      const { proto, user, cid, up, port, started } = row;
      const key = `x|${proto}|${user}|${cid}|${port}|${started}`;
      current[key] = up;
      const old = baseline[key];
      const startedSec = Number(started.slice(0, -9));
      if (!baselineValid || !Number.isSafeInteger(old) || up <= old || nowTs - startedSec < 90) continue;
      const accountKey = `${proto}|${user}`;
      if (!result.xray.has(accountKey)) result.xray.set(accountKey, new Set());
      if (!result.xray.get(accountKey).has(`${instance}:${cid}`)) noteActive(result.xrayStable, accountKey, `${instance}:${cid}`);
      result.xray.get(accountKey).add(`${instance}:${cid}`);
    }
    fs.mkdirSync(require('path').dirname(SLOWDNS_ACTIVITY_FILE), { recursive: true });
    const tmp = `${SLOWDNS_ACTIVITY_FILE}.tmp.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify({ instance, updatedAt: nowTs, rows: current, active }), { mode: 0o600 });
    fs.renameSync(tmp, SLOWDNS_ACTIVITY_FILE);
    return result;
  } catch (_) {
    try { fs.unlinkSync(`${SLOWDNS_ACTIVITY_FILE}.tmp.${process.pid}`); } catch (_) {}
    return new Map();
  }
}

// Output helper `sessions 2` (V2) atau `sessions` lama (V1). V2 membawa versi
// monitor DNSTT: 2 = byte download dan stream yang sudah putus ("E|") tersedia.
// Satu baris rusak, port ganda, atau END hilang = null, jadi tidak ada bukti
// lock maupun pemakaian kuota dari data yang tidak utuh.
function parseSlowdnsSessions(raw) {
  const lines = String(raw || '').trim().split(/\r?\n/);
  const head = lines.shift() || '';
  // V3 (V.1FSC.135) = V2 + baris X|protokol|akun|cid|up|port|started|down
  // untuk SlowDNS Xray. Port X terpisah dari port SSH (koneksi ke tujuan lain).
  let m = /^SC_SLOWDNS_USERS_V([23])\|([0-9]+\.[0-9]+)\|([12])$/.exec(head);
  let v2 = true, v3 = false, bytes = false, instance = '';
  if (m) {
    v3 = m[1] === '3';
    instance = m[2];
    bytes = m[3] === '2';
  } else {
    m = /^SC_SLOWDNS_USERS_V1\|([0-9]+\.[0-9]+)$/.exec(head);
    if (!m) return null;
    v2 = false;
    instance = m[1];
  }
  if (lines.pop() !== 'END') return null;
  const live = [], ended = [], xray = [], observed = new Set(), observedX = new Set();
  for (const line of lines) {
    if (v3 && line.startsWith('X|')) {
      const x = /^X\|(vmess|vless|trojan)\|([a-z0-9._-]+)\|([0-9a-f]{16})\|([0-9]+)\|([0-9]+)\|([0-9]{10,20})\|([0-9]+)$/.exec(line);
      if (!x) return null;
      const up = Number(x[4]), port = Number(x[5]), down = Number(x[7]);
      if (!Number.isSafeInteger(up) || !Number.isSafeInteger(down) || port < 1 || port > 65535 || observedX.has(port)) return null;
      observedX.add(port);
      xray.push({ proto: x[1], user: x[2], cid: x[3], up, port, started: x[6], down });
      continue;
    }
    if (v2 && line.startsWith('E|')) {
      const e = /^E\|([0-9a-f]{16})\|([0-9]+)\|([0-9]+)\|([0-9]{10,20})\|([0-9]+)\|([0-9]{10,20})$/.exec(line);
      if (!e || !bytes) return null;
      const up = Number(e[2]), port = Number(e[3]), down = Number(e[5]);
      if (!Number.isSafeInteger(up) || !Number.isSafeInteger(down) || port < 1 || port > 65535) return null;
      ended.push({ cid: e[1], up, port, started: e[4], down });
      continue;
    }
    const r = v2
      ? /^([a-z0-9._-]+)\|([0-9a-f]{16})\|([0-9]+)\|([0-9]+)\|([0-9]{10,20})\|([0-9]+|-)$/.exec(line)
      : /^([a-z0-9._-]+)\|([0-9a-f]{16})\|([0-9]+)\|([0-9]+)\|([0-9]{10,20})$/.exec(line);
    if (!r) return null;
    const up = Number(r[3]), port = Number(r[4]);
    const down = v2 && r[6] !== '-' ? Number(r[6]) : null;
    if (!Number.isSafeInteger(up) || !Number.isInteger(port) || port < 1 || port > 65535 || observed.has(port)) return null;
    if (bytes && !Number.isSafeInteger(down)) return null;
    observed.add(port);
    live.push({ user: r[1], cid: r[2], up, port, started: r[5], down });
  }
  return { instance, bytes, live, ended, xray };
}

function readSlowdnsSnapshot() {
  const read = (mode) => execFileSync('/usr/local/sbin/sc-1forcr-slowdns', ['sessions', mode], {
    encoding: 'utf8', timeout: 12000, maxBuffer: 2 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore']
  });
  try {
    let raw = read('3');
    // Helper lama belum mengenal mode 3 dan mencetak V1 (tanpa byte kuota):
    // ulangi dengan mode 2 supaya kuota SSH SlowDNS tetap terhitung.
    if (/^SC_SLOWDNS_USERS_V1\|/.test(raw)) raw = read('2');
    return parseSlowdnsSessions(raw);
  } catch (_) {
    return null;
  }
}

// Kuota SSH lewat SlowDNS (V.1FSC.130). Trafik SlowDNS masuk ke Dropbear dari
// DNSTT, jadi tidak terhitung counter iptables/proses sshd/mux SSH-WS. Per
// stream dihitung upload+download dari monitor DNSTT (sc-fast10), dengan kunci
// unik instance:cid:port:started. Stream yang sudah putus tidak membawa
// username, jadi dipetakan dari sampel sebelumnya saat stream itu masih hidup
// (SLOWDNS_QUOTA_STREAMS_FILE). Stream yang lahir dan putus di antara dua
// pemeriksaan tidak terpetakan dan tidak dihitung: lebih baik kurang hitung
// daripada membebankan trafik ke akun yang salah.
function readSlowdnsQuotaCounters(nowTs) {
  const out = new Map();
  try {
    const state = fs.readFileSync('/var/lib/sc-1forcr/slowdns.state', 'utf8');
    if (!/^ENABLED=1\s*$/m.test(state)) return out;
    const fresh = lastSlowdnsSnapshot && Date.now() - lastSlowdnsSnapshot.at < 120000;
    const snap = fresh ? lastSlowdnsSnapshot.snap : readSlowdnsSnapshot();
    if (!snap || !snap.bytes) return out;
    let memory = Object.create(null);
    try {
      const prev = JSON.parse(fs.readFileSync(SLOWDNS_QUOTA_STREAMS_FILE, 'utf8'));
      if (prev?.instance === snap.instance && prev.streams && typeof prev.streams === 'object') memory = prev.streams;
    } catch (_) {}
    const next = Object.create(null);
    const add = (user, key, bytes) => {
      if (!out.has(user)) out.set(user, new Map());
      out.get(user).set(`slowdns:${snap.instance}:${key}`, bytes);
    };
    for (const s of snap.live) {
      const key = `${s.cid}:${s.port}:${s.started}`;
      next[key] = s.user;
      add(s.user, key, s.up + s.down);
    }
    for (const s of snap.ended) {
      const key = `${s.cid}:${s.port}:${s.started}`;
      const user = String(memory[key] || '');
      if (!/^[a-z0-9._-]+$/.test(user) || key in next) continue;
      next[key] = user;
      add(user, key, s.up + s.down);
    }
    try {
      fs.mkdirSync(require('path').dirname(SLOWDNS_QUOTA_STREAMS_FILE), { recursive: true });
      const tmp = `${SLOWDNS_QUOTA_STREAMS_FILE}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify({ instance: snap.instance, updatedAt: nowTs, streams: next }), { mode: 0o600 });
      fs.renameSync(tmp, SLOWDNS_QUOTA_STREAMS_FILE);
    } catch (_) {}
    return out;
  } catch (_) {
    return new Map();
  }
}

// Tanda perangkat 1FTunnel di ClientID DNSTT (V.1FSC.162). Aplikasi baru
// membuat ClientID = tag 3 byte (acak sekali per proses aplikasi, sama untuk
// semua tunnel HP itu, termasuk dua tunnel Load Balance) + cek 2 byte
// (sha256(garam+tag)) + 3 byte acak. ClientID acak klien lain cocok dengan cek
// itu hanya 1 banding 65536. Tunnel bertanda dihitung per perangkat; tunnel
// tanpa tanda memakai aturan lama (SSH: satu tunnel satu perangkat, Xray: dua
// tunnel satu perangkat karena Load Balance).
const SLOWDNS_DEVICE_TAG_SALT = 'sc-slowdns-device-v1';

function slowdnsTunnelDeviceTag(id) {
  const cid = String(id || '').split(':').pop();
  if (!/^[0-9a-f]{16}$/.test(cid)) return '';
  const tag = cid.slice(0, 6);
  const check = crypto.createHash('sha256').update(SLOWDNS_DEVICE_TAG_SALT).update(Buffer.from(tag, 'hex')).digest('hex').slice(0, 4);
  return check === cid.slice(6, 10) ? tag : '';
}

function countSlowdnsDevices(ids, untaggedPerDevice) {
  const tags = new Set();
  let untagged = 0;
  for (const id of ids || []) {
    const tag = slowdnsTunnelDeviceTag(id);
    if (tag) tags.add(tag); else untagged += 1;
  }
  return tags.size + Math.ceil(untagged / Math.max(1, Number(untaggedPerDevice) || 1));
}

// Konfirmasi lock SlowDNS (V.1FSC.168). Dulu sidik jari = daftar tunnel yang
// PERSIS sama di dua pengecekan, sehingga akun yang dibagi ke banyak HP lolos
// selamanya: tunnel-nya terus berganti (HP reconnect, tunnel baru) dan daftar
// tidak pernah sama dua kali. Terjadi sungguhan di id2 07-12-2026 (akun VLESS
// limit 2: 14 tunnel serentak lewat 5 pasangan resolver XL, >= 9 HP, tidak
// pernah terkunci). Sekarang lock dikonfirmasi kalau tunnel yang punya bukti
// aktif di DUA pengecekan berturut-turut (stableTunnels, dari
// readSlowdnsTunnelUsage) saja sudah melebihi limit. Tunnel yang baru muncul,
// tunnel yang sudah tidak mengirim data, dan tunnel lama HP yang reconnect tidak
// ikut dihitung, jadi satu HP tidak pernah terbaca sebagai dua perangkat hanya
// karena berganti tunnel.
async function sampleSlowdnsStableLimit(accountType, user, prefix, tunnels, stableTunnels, limit, untaggedPerDevice, nowTs) {
  const ids = [...new Set(tunnels || [])].sort();
  const current = new Set(ids);
  const stable = [...new Set(stableTunnels || [])].filter((id) => current.has(id)).sort();
  const devices = countSlowdnsDevices(ids, untaggedPerDevice);
  const stableDevices = countSlowdnsDevices(stable, untaggedPerDevice);
  const candidate = Number(limit) > 0 && devices > Number(limit);
  const confirmed = candidate && stableDevices > Number(limit);
  const signal = candidate ? `${prefix}stable` : '';
  await run(
    `DELETE FROM iplimit_violation_pending WHERE account_type=? AND username=? AND signal LIKE '${prefix}%' AND signal<>?`,
    [accountType, user, signal]
  ).catch(() => {});
  if (!candidate) return { candidate: false, confirmed: false, hits: 0, devices, stableDevices, stableTunnels: stable.length };
  const previous = await get(
    "SELECT first_seen FROM iplimit_violation_pending WHERE account_type=? AND username=? AND signal=?",
    [accountType, user, signal]
  ).catch(() => null);
  const hits = confirmed ? XRAY_LIMIT_CONFIRM_CYCLES : 1;
  await run(
    `INSERT OR REPLACE INTO iplimit_violation_pending
       (account_type, username, signal, first_seen, last_seen, hits, detected)
     VALUES(?, ?, ?, ?, ?, ?, ?)`,
    [accountType, user, signal, Number(previous?.first_seen || nowTs), nowTs, hits, confirmed ? stableDevices : devices]
  ).catch(() => {});
  // Saat lock, angka yang dilaporkan adalah perangkat yang terbukti (stabil).
  return {
    candidate: true, confirmed, hits,
    devices: confirmed ? stableDevices : devices,
    stableDevices, stableTunnels: stable.length
  };
}

// SlowDNS SSH: satu tunnel tanpa tanda = satu perangkat, ambang = limit akun.
async function sampleSlowdnsTunnelLimit(username, tunnels, limit, nowTs, stableTunnels) {
  const user = String(username || '').trim().toLowerCase();
  if (!/^[a-z0-9._-]+$/.test(user)) return { candidate: false, confirmed: false, hits: 0, devices: 0 };
  return sampleSlowdnsStableLimit('ssh', user, 'slowdns-', tunnels, stableTunnels, limit, 1, nowTs);
}

// SlowDNS Xray (V.1FSC.135): identitas tunnel DNSTT per akun Xray. Dihitung per
// perangkat (V.1FSC.162): tunnel bertanda perangkat per tag, tunnel tanpa tanda
// (aplikasi lama) dua tunnel = satu perangkat karena 1FTunnel Load Balance
// membuka dua tunnel dari satu HP. Lock kalau perangkat dari tunnel yang aktif
// di dua pengecekan berturut-turut > limit akun (V.1FSC.168).
async function sampleXraySlowdnsLimit(accountTypeRaw, username, tunnels, limit, nowTs, stableTunnels) {
  const accountType = String(accountTypeRaw || '').trim().toLowerCase();
  const user = String(username || '').trim().toLowerCase();
  if (!/^(vmess|vless|trojan)$/.test(accountType) || !/^[a-z0-9._-]+$/.test(user)) {
    return { candidate: false, confirmed: false, hits: 0 };
  }
  return sampleSlowdnsStableLimit(accountType, user, 'xray-slowdns-', tunnels, stableTunnels, limit, 2, nowTs);
}

async function sampleSshwsViolation(username, signalRaw, detected, candidate, nowTs) {
  const user = String(username || '').trim().toLowerCase();
  const count = Math.max(0, Number(detected || 0));
  const signal = String(signalRaw || '').trim().toLowerCase();
  if (!user || !/^[a-z0-9._-]+$/.test(signal)) {
    return { candidate: false, confirmed: false, hits: 0 };
  }
  if (!candidate) {
    if (user) {
      await run(
        "DELETE FROM iplimit_violation_pending WHERE account_type='ssh' AND username=? AND signal=?",
        [user, signal]
      ).catch(() => {});
    }
    return { candidate: false, confirmed: false, hits: 0 };
  }

  const previous = await get(
    "SELECT first_seen, last_seen, hits FROM iplimit_violation_pending WHERE account_type='ssh' AND username=? AND signal=?",
    [user, signal]
  ).catch(() => null);
  const previousLastSeen = Number(previous?.last_seen || 0);
  const elapsed = nowTs - previousLastSeen;
  const validPrevious = previousLastSeen > 0 && previousLastSeen <= nowTs + 60;
  const tooSoon = validPrevious && elapsed >= 0 && elapsed < SSHWS_HARD_LIMIT_MIN_GAP_SECONDS;
  const consecutive = validPrevious
    && elapsed >= SSHWS_HARD_LIMIT_MIN_GAP_SECONDS
    && elapsed <= SSHWS_HARD_LIMIT_MAX_GAP_SECONDS;
  const firstSeen = (tooSoon || consecutive) ? Number(previous?.first_seen || nowTs) : nowTs;
  const hits = consecutive
    ? Math.min(SSHWS_HARD_LIMIT_CONFIRM_CYCLES, Number(previous?.hits || 0) + 1)
    : (tooSoon ? Math.max(1, Number(previous?.hits || 1)) : 1);
  const lastSeen = tooSoon ? previousLastSeen : nowTs;
  await run(
    `INSERT OR REPLACE INTO iplimit_violation_pending
       (account_type, username, signal, first_seen, last_seen, hits, detected)
     VALUES('ssh', ?, ?, ?, ?, ?, ?)`,
    [user, signal, firstSeen, lastSeen, hits, count]
  ).catch(() => {});
  return {
    candidate: true,
    confirmed: hits >= SSHWS_HARD_LIMIT_CONFIRM_CYCLES,
    hits
  };
}

async function sampleSshwsHardLimit(username, detected, nowTs) {
  const count = Math.max(0, Number(detected || 0));
  return sampleSshwsViolation(
    username,
    'sshws-hard-session',
    count,
    count > SSHWS_ACCOUNT_SESSION_HARD_LIMIT,
    nowTs
  );
}

// Pelanggaran limit akun SSH (SSH langsung, SSH-WS, UDPHC, ZIVPN) baru
// terkonfirmasi kalau kelompok IP yang sama melewati limit di dua pengecekan
// berturut-turut. 'sshws-real-ip' adalah sinyal lama yang ikut dibersihkan.
async function sampleSshDeviceLimit(username, evidenceIps, detected, limit, nowTs) {
  const user = String(username || '').trim().toLowerCase();
  const count = Math.max(0, Number(detected || 0));
  const accountLimit = Math.max(0, Number(limit || 0));
  const candidate = accountLimit > 0 && count > accountLimit && evidenceIps.size > 0;
  if (!candidate) {
    await run(
      "DELETE FROM iplimit_violation_pending WHERE account_type='ssh' AND username=? AND (signal LIKE 'ssh-dev-%' OR signal='sshws-real-ip')",
      [user]
    ).catch(() => {});
    return { candidate: false, confirmed: false, hits: 0 };
  }
  const signal = `ssh-dev-${ipGroupFingerprint(evidenceIps)}`;
  await run(
    "DELETE FROM iplimit_violation_pending WHERE account_type='ssh' AND username=? AND (signal LIKE 'ssh-dev-%' OR signal='sshws-real-ip') AND signal<>?",
    [user, signal]
  ).catch(() => {});
  return sampleSshwsViolation(user, signal, count, true, nowTs);
}

async function sampleXrayIpLimit(accountTypeRaw, username, ipSet, detected, limit, nowTs) {
  const accountType = String(accountTypeRaw || '').trim().toLowerCase();
  const user = String(username || '').trim().toLowerCase();
  const count = Math.max(0, Number(detected || 0));
  const accountLimit = Math.max(0, Number(limit || 0));
  if (!/^(vmess|vless|trojan)$/.test(accountType) || !/^[a-z0-9._-]+$/.test(user)) {
    return { candidate: false, confirmed: false, hits: 0, signal: '' };
  }

  const candidate = accountLimit > 0 && count > accountLimit;
  if (!candidate) {
    await run(
      "DELETE FROM iplimit_violation_pending WHERE account_type=? AND username=? AND signal LIKE 'xray-ip-%'",
      [accountType, user]
    ).catch(() => {});
    return { candidate: false, confirmed: false, hits: 0, signal: '' };
  }

  const signal = xrayViolationSignal(ipSet);
  await run(
    "DELETE FROM iplimit_violation_pending WHERE account_type=? AND username=? AND signal LIKE 'xray-ip-%' AND signal<>?",
    [accountType, user, signal]
  ).catch(() => {});
  const previous = await get(
    "SELECT first_seen, last_seen, hits FROM iplimit_violation_pending WHERE account_type=? AND username=? AND signal=?",
    [accountType, user, signal]
  ).catch(() => null);
  const previousLastSeen = Number(previous?.last_seen || 0);
  const elapsed = nowTs - previousLastSeen;
  const validPrevious = previousLastSeen > 0 && previousLastSeen <= nowTs + 60;
  const tooSoon = validPrevious && elapsed >= 0 && elapsed < XRAY_LIMIT_MIN_GAP_SECONDS;
  const consecutive = validPrevious
    && elapsed >= XRAY_LIMIT_MIN_GAP_SECONDS
    && elapsed <= XRAY_LIMIT_MAX_GAP_SECONDS;
  const firstSeen = (tooSoon || consecutive) ? Number(previous?.first_seen || nowTs) : nowTs;
  const hits = consecutive
    ? Math.min(XRAY_LIMIT_CONFIRM_CYCLES, Number(previous?.hits || 0) + 1)
    : (tooSoon ? Math.max(1, Number(previous?.hits || 1)) : 1);
  const lastSeen = tooSoon ? previousLastSeen : nowTs;
  await run(
    `INSERT OR REPLACE INTO iplimit_violation_pending
       (account_type, username, signal, first_seen, last_seen, hits, detected)
     VALUES(?, ?, ?, ?, ?, ?, ?)`,
    [accountType, user, signal, firstSeen, lastSeen, hits, count]
  ).catch(() => {});
  return {
    candidate: true,
    confirmed: hits >= XRAY_LIMIT_CONFIRM_CYCLES,
    hits,
    signal
  };
}

async function enforceExpiredAccounts() {
  const today = ymdLocalNow();
  let zivpnChanged = false;
  let udpcustomChanged = false;
  let xrayChanged = false;
  const expiredBatch = {
    'ssh/zivpn/udphc': [],
    vmess: [],
    vless: [],
    trojan: []
  };

  // A live API owns SSH expiry and sends the reason to active Dropbear sessions.
  const apiActive = safeExec('systemctl', ['is-active', '--quiet', 'sc-1forcr-api.service']);
  const sshRows = apiActive ? [] : await all(
    "SELECT username, password, date_exp, limitip, owner_telegram_id, owner_telegram_chat_id FROM account_sshs " +
    "WHERE UPPER(TRIM(COALESCE(status,'')))='AKTIF' " +
    "AND TRIM(COALESCE(date_exp,'')) <> ''"
  ).catch(() => []);
  for (const row of sshRows) {
    const user = String(row?.username || '').trim();
    const pass = String(row?.password || '').trim();
    const exp = String(row?.date_exp || '').trim();
    if (!user || !isExpiredDate(exp, today)) continue;
    const marked = await run(
      "UPDATE account_sshs SET status='EXPIRED' WHERE LOWER(username)=LOWER(?) AND date_exp=? AND UPPER(TRIM(COALESCE(status,'')))='AKTIF'",
      [user, exp]
    ).catch(() => null);
    if (Number(marked?.changes || 0) < 1) continue;
    expiredBatch['ssh/zivpn/udphc'].push({
      username: user,
      exp,
      limitip: Number(row?.limitip || 0)
    });

    if (!safeExec('userdel', ['-r', user])) {
      safeExec('passwd', ['-l', user]);
      safeExec('usermod', ['-s', '/usr/sbin/nologin', user]);
    }

    if (removeZivpnUser(user)) zivpnChanged = true;
    let udphcSecretChanged = false;
    if (pass) {
      if (removeUdpcustomUser(pass)) udphcSecretChanged = true;
    }
    if (removeUdpcustomUser(user)) udphcSecretChanged = true;
    if (udphcSecretChanged) udpcustomChanged = true;

    await markIpLimitHistoryUnlocked('ssh', user, Math.floor(Date.now() / 1000), 'account-expired');
    await run("DELETE FROM temp_ip_lock_ips WHERE account_type='ssh' AND username=?", [user]).catch(() => {});
    await run("DELETE FROM temp_ip_locks WHERE account_type='ssh' AND username=?", [user]).catch(() => {});
    await run("DELETE FROM temp_ip_long_history WHERE account_type='ssh' AND username=?", [String(user || '').toLowerCase()]).catch(() => {});
    await run("DELETE FROM iplimit_longterm_alerts WHERE account_type='ssh' AND LOWER(username)=LOWER(?)", [user]).catch(() => {});
    await run("DELETE FROM iplimit_violation_pending WHERE account_type='ssh' AND LOWER(username)=LOWER(?)", [user]).catch(() => {});
  }

  const xrayTargets = [
    { type: 'vmess', table: 'account_vmesses' },
    { type: 'vless', table: 'account_vlesses' },
    { type: 'trojan', table: 'account_trojans' }
  ];
  for (const item of xrayTargets) {
    const rows = await all(
      `SELECT username, date_exp, limitip, owner_telegram_id, owner_telegram_chat_id FROM ${item.table} ` +
      "WHERE UPPER(TRIM(COALESCE(status,'')))='AKTIF' " +
      "AND TRIM(COALESCE(date_exp,'')) <> ''"
    ).catch(() => []);
    for (const row of rows) {
      const user = String(row?.username || '').trim();
      const exp = String(row?.date_exp || '').trim();
      if (!user || !isExpiredDate(exp, today)) continue;
      const marked = await run(
        `UPDATE ${item.table} SET status='EXPIRED' WHERE LOWER(username)=LOWER(?) AND date_exp=? AND UPPER(TRIM(COALESCE(status,'')))='AKTIF'`,
        [user, exp]
      ).catch(() => null);
      if (Number(marked?.changes || 0) < 1) continue;
      expiredBatch[item.type].push({
        username: user,
        exp,
        limitip: Number(row?.limitip || 0)
      });
      await markIpLimitHistoryUnlocked(item.type, user, Math.floor(Date.now() / 1000), 'account-expired');
      await run("DELETE FROM temp_ip_lock_ips WHERE account_type=? AND username=?", [item.type, user]).catch(() => {});
      await run("DELETE FROM temp_ip_locks WHERE account_type=? AND username=?", [item.type, user]).catch(() => {});
      xrayChanged = true;
    }
  }

  await notifyExpiredAccountsBatch('ssh/zivpn/udphc', expiredBatch['ssh/zivpn/udphc']);
  await notifyExpiredAccountsBatch('vmess', expiredBatch.vmess);
  await notifyExpiredAccountsBatch('vless', expiredBatch.vless);
  await notifyExpiredAccountsBatch('trojan', expiredBatch.trojan);

  return { zivpnChanged, udpcustomChanged, xrayChanged };
}

async function unlockExpired(nowTs) {
  const rows = await all("SELECT account_type, username, zivpn_removed FROM temp_ip_locks WHERE locked_until <= ?", [nowTs]);
  if (rows.length === 0) return { zivpnChanged: false, udpcustomChanged: false, xrayChanged: false };

  const udpLockPort = getActiveUdpLockPort();
  let zivpnChanged = false;
  let udpcustomChanged = false;
  let xrayChanged = false;
  for (const row of rows) {
    const t = String(row.account_type || '');
    const u = String(row.username || '');
    const ipRows = await all("SELECT ip FROM temp_ip_lock_ips WHERE account_type=? AND username=?", [t, u]).catch(() => []);
    if (t === 'ssh') {
      for (const item of ipRows) {
        removeUdpDropRule(String(item?.ip || ''), udpLockPort);
      }
    } else if (t === 'vmess' || t === 'vless' || t === 'trojan') {
      for (const item of ipRows) {
        const ip = String(item?.ip || '');
        for (const p of XRAY_BLOCK_TCP_PORTS) {
          removeTcpDropRule(ip, p);
        }
      }
    }
    if (t === 'ssh') {
      const sshRow = await get("SELECT password, date_exp FROM account_sshs WHERE LOWER(username)=LOWER(?)", [u]).catch(() => null);
      const pass = String(sshRow?.password || '').trim();
      const expDate = String(sshRow?.date_exp || '').trim();
      if (isExpiredDate(expDate)) {
        const marked = await run(
          "UPDATE account_sshs SET status='EXPIRED' WHERE LOWER(username)=LOWER(?) AND date_exp=?",
          [u, expDate]
        ).catch(() => null);
        if (Number(marked?.changes || 0) < 1) {
          continue;
        }
        if (!safeExec('userdel', ['-r', u])) {
          safeExec('passwd', ['-l', u]);
          safeExec('usermod', ['-s', '/usr/sbin/nologin', u]);
        }
        if (removeZivpnUser(u)) zivpnChanged = true;
        let expiredUdphcChanged = false;
        if (pass && removeUdpcustomUser(pass)) expiredUdphcChanged = true;
        if (removeUdpcustomUser(u)) expiredUdphcChanged = true;
        if (expiredUdphcChanged) udpcustomChanged = true;
        await markIpLimitHistoryUnlocked(t, u, nowTs, 'account-expired');
        await run("DELETE FROM zivpn_live_sessions WHERE LOWER(username)=LOWER(?)", [u]).catch(() => {});
        await run("DELETE FROM temp_ip_lock_ips WHERE account_type=? AND username=?", [t, u]).catch(() => {});
        await run("DELETE FROM temp_ip_locks WHERE account_type=? AND username=?", [t, u]).catch(() => {});
        await run("DELETE FROM temp_ip_lock_grace WHERE account_type=? AND username=?", [t, u]).catch(() => {});
        continue;
      }
      // Selalu sinkronkan ulang kredensial Linux dari DB saat unlock.
      if (pass) {
        safeExec('chpasswd', [], `${u}:${pass}\n`);
      }
      safeExec('usermod', ['-s', ensureTunnelShellAllowed(), u]);
      if (/^\d{4}-\d{2}-\d{2}$/.test(expDate)) {
        safeExec('chage', ['-E', expDate, u]);
      }
      let unlocked = safeExec('passwd', ['-u', u]) || safeExec('usermod', ['-U', u]);
      if (!unlocked && pass) {
        safeExec('chpasswd', [], `${u}:${pass}\n`);
        unlocked = safeExec('passwd', ['-u', u]) || safeExec('usermod', ['-U', u]);
      }
      await run("UPDATE account_sshs SET status='AKTIF' WHERE LOWER(username)=LOWER(?)", [u]).catch(() => {});
      if (Number(row.zivpn_removed || 0) === 1) {
        if (addZivpnUser(u)) zivpnChanged = true;
      }
      if (pass) {
        if (addUdpcustomUser(pass)) udpcustomChanged = true;
      } else if (addUdpcustomUser(u)) {
        udpcustomChanged = true;
      }
    } else if (t === 'vmess') {
      await run("UPDATE account_vmesses SET status='AKTIF' WHERE LOWER(username)=LOWER(?)", [u]).catch(() => {});
      xrayChanged = true;
    } else if (t === 'vless') {
      await run("UPDATE account_vlesses SET status='AKTIF' WHERE LOWER(username)=LOWER(?)", [u]).catch(() => {});
      xrayChanged = true;
    } else if (t === 'trojan') {
      await run("UPDATE account_trojans SET status='AKTIF' WHERE LOWER(username)=LOWER(?)", [u]).catch(() => {});
      xrayChanged = true;
    }
    await markIpLimitHistoryUnlocked(t, u, nowTs, 'auto-timeout');
    await run("DELETE FROM temp_ip_lock_ips WHERE account_type=? AND username=?", [t, u]).catch(() => {});
    await run("DELETE FROM temp_ip_locks WHERE account_type=? AND username=?", [t, u]).catch(() => {});
    // Reset long-term IP history saat unlock (beri kesempatan bersih).
    await run("DELETE FROM temp_ip_long_history WHERE account_type=? AND username=?", [t, String(u || '').toLowerCase()]).catch(() => {});
    await run("DELETE FROM iplimit_longterm_alerts WHERE account_type=? AND LOWER(username)=LOWER(?)", [t, u]).catch(() => {});
    // Simpan grace dengan username lowercase agar cocok dengan lookup
    // graceMap di lockIfExceeded (yang memakai userKey lowercase).
    await run(
      "INSERT OR REPLACE INTO temp_ip_lock_grace(account_type, username, grace_until) VALUES(?, ?, ?)",
      [t, String(u || '').toLowerCase(), nowTs + LOCK_RECHECK_GRACE_SECONDS]
    ).catch(() => {});
  }
  return { zivpnChanged, udpcustomChanged, xrayChanged };
}

async function lockIfExceeded(nowTs) {
  if (!AUTO_LOCK_ENABLED) {
    if (IPLIMIT_DEBUG) console.log('[iplimit-debug] auto lock disabled by IPLIMIT_AUTO_LOCK_ENABLE=0');
    return { ssh: 0, xray: 0 };
  }
  const sshUsage = parseSshAndUdpUsage();
  const slowdnsTunnels = readSlowdnsTunnelUsage(nowTs);
  const slowdnsXrayTunnels = slowdnsTunnels.xray || new Map();
  const slowdnsStableTunnels = slowdnsTunnels.stable || new Map();
  const slowdnsXrayStableTunnels = slowdnsTunnels.xrayStable || new Map();
  const zivpnLive = await readZivpnLiveMap(nowTs);
  const sshIpMap = sshUsage.ipMap;
  const sshSessionMap = sshUsage.sessionMap;
  const sshRecentAuthMap = sshUsage.recentAuthMap || new Map();
  const sshProcSessionMap = sshUsage.procSessionMap || new Map();
  const sshWsClientPortMap = sshUsage.wsClientPortMap || new Map();
  const sshWsIpMap = sshUsage.sshWsIpMap || new Map();
  const sshUdphcSessionMap = sshUsage.udphcSessionMap || new Map();
  const sshUdphcIpMap = sshUsage.udphcIpMap || new Map();
  const sshZivpnSessionMap = sshUsage.zivpnSessionMap || new Map();
  const sshZivpnIpMap = sshUsage.zivpnIpMap || new Map();
  const sshZivpnLiveSessionMap = zivpnLive.sessionMap || new Map();
  const sshZivpnLiveIpMap = zivpnLive.ipMap || new Map();
  const xrayMap = parseXrayRecentIpMap();
  const xrayLive = readXrayLiveSocketMap();
  const udpLockPort = getActiveUdpLockPort();
  let zivpnChanged = false;
  let udpcustomChanged = false;
  let xrayChanged = false;
  const graceRows = await all(
    "SELECT account_type, username, grace_until FROM temp_ip_lock_grace WHERE grace_until > ?",
    [nowTs]
  ).catch(() => []);
  const graceMap = new Map();
  for (const g of graceRows) {
    const t = String(g?.account_type || '').trim().toLowerCase();
    const u = String(g?.username || '').trim().toLowerCase();
    if (!t || !u) continue;
    graceMap.set(`${t}|${u}`, Number(g?.grace_until || 0));
  }
  if (IPLIMIT_DEBUG && ZIVPN_AUTH_MODE === 'http') {
    let liveUsers = 0;
    let liveIps = 0;
    for (const [, ips] of sshZivpnLiveIpMap.entries()) {
      const n = Number(ips?.size || 0);
      if (n > 0) {
        liveUsers += 1;
        liveIps += n;
      }
    }
    console.log(`[iplimit-debug][zivpn-live] users=${liveUsers} ips=${liveIps} ttl=${ZIVPN_ACTIVE_WINDOW_SECONDS}s`);
  }

  const sshRows = await all(
    "SELECT username, password, limitip, owner_telegram_id, owner_telegram_chat_id " +
    "FROM account_sshs WHERE UPPER(TRIM(COALESCE(status,'')))='AKTIF'"
  );
  for (const r of sshRows) {
    const user = String(r.username || '').trim();
    const pass = String(r.password || '').trim();
    const userKey = user.toLowerCase();
    const passKey = pass.toLowerCase();
    const keyCandidates = passKey && passKey !== userKey ? [userKey, passKey] : [userKey];
    const setMaxSize = (m) => {
      let max = 0;
      for (const k of keyCandidates) {
        if (m.has(k)) {
          const n = m.get(k).size;
          if (n > max) max = n;
        }
      }
      return max;
    };
    const setUnionValues = (m) => {
      const out = new Set();
      for (const k of keyCandidates) {
        if (!m.has(k)) continue;
        for (const v of m.get(k)) out.add(v);
      }
      return out;
    };
    const lim = Number(r.limitip || 0);
    // Toleransi CGNAT dan dual-stack sama dengan checker Xray: IP dalam subnet
    // yang sama, atau pasangan IPv4+IPv6 yang aktif bersamaan, dihitung 1 device.
    const countGroupedForMap = (m) => {
      let max = 0;
      for (const k of keyCandidates) {
        if (!m.has(k)) continue;
        const grouped = XRAY_IP_GROUP_MASK < 32
          ? countEffectiveDevices(m.get(k), XRAY_IP_GROUP_MASK)
          : m.get(k).size;
        if (grouped > max) max = grouped;
      }
      return max;
    };
    const cntIpRaw = setMaxSize(sshIpMap);
    const cntIp = XRAY_IP_GROUP_MASK < 32 ? countGroupedForMap(sshIpMap) : cntIpRaw;
    const cntWsIpRaw = setMaxSize(sshWsIpMap);
    const sshCombinedIpSet = new Set([
      ...Array.from(setUnionValues(sshIpMap)),
      ...Array.from(setUnionValues(sshWsIpMap))
    ]);
    const cntSshCombinedRaw = sshCombinedIpSet.size;
    // Dulu IP SSH-WS dihitung mentah, sehingga dua IP satu pool operator atau
    // pasangan IPv4+IPv6 dari satu HP terbaca dua perangkat.
    const cntSshCombined = XRAY_IP_GROUP_MASK < 32
      ? countEffectiveDevices(sshCombinedIpSet, XRAY_IP_GROUP_MASK)
      : cntSshCombinedRaw;
    const cntSession = setMaxSize(sshSessionMap);
    const cntWsPorts = setMaxSize(sshWsClientPortMap);
    const cntRecent = setMaxSize(sshRecentAuthMap);
    const cntProc = setMaxSize(sshProcSessionMap);
    const cntUdphc = setMaxSize(sshUdphcSessionMap);
    const cntUdphcIpRaw = setMaxSize(sshUdphcIpMap);
    const cntUdphcIp = XRAY_IP_GROUP_MASK < 32 ? countGroupedForMap(sshUdphcIpMap) : cntUdphcIpRaw;
    const cntZivpn = setMaxSize(sshZivpnSessionMap);
    const cntZivpnIpRaw = setMaxSize(sshZivpnIpMap);
    const cntZivpnIpGrouped = XRAY_IP_GROUP_MASK < 32 ? countGroupedForMap(sshZivpnIpMap) : cntZivpnIpRaw;
    const cntZivpnLive = setMaxSize(sshZivpnLiveSessionMap);
    const cntZivpnLiveIpRaw = setMaxSize(sshZivpnLiveIpMap);
    const cntZivpnLiveIpGrouped = XRAY_IP_GROUP_MASK < 32 ? countGroupedForMap(sshZivpnLiveIpMap) : cntZivpnLiveIpRaw;
    const hasLiveZivpn = cntZivpnLive > 0 || cntZivpnLiveIpRaw > 0;
    const cntZivpnRaw = (ZIVPN_AUTH_MODE === 'http' && hasLiveZivpn)
      ? cntZivpnLiveIpRaw
      : Math.max(cntZivpnIpRaw, cntZivpnLiveIpRaw);
    const cntZivpnGrouped = (ZIVPN_AUTH_MODE === 'http' && hasLiveZivpn)
      ? cntZivpnLiveIpGrouped
      : Math.max(cntZivpnIpGrouped, cntZivpnLiveIpGrouped);
    // Toleransi dual-stack hanya untuk akun berlimit 1. Akun berlimit >1
    // memakai jumlah realtime sebenarnya agar limit 3 dengan 4 IP tetap lock.
    let cntZivpnEffective = cntZivpnGrouped;
    if (lim === 1 && cntZivpnRaw > 0 && cntZivpnRaw <= 2) {
      cntZivpnEffective = 1;
    }
    // limitip hanya memakai sinyal IP/device nyata; sesi/proses/client-port
    // tidak dianggap device.
    const zivpnIpSet = (ZIVPN_AUTH_MODE === 'http' && hasLiveZivpn)
      ? setUnionValues(sshZivpnLiveIpMap)
      : new Set([...setUnionValues(sshZivpnIpMap), ...setUnionValues(sshZivpnLiveIpMap)]);
    const cntImmediate = Math.max(cntIp, cntUdphcIp, cntZivpnEffective);
    const cnt = Math.max(cntImmediate, cntSshCombined);
    // Semua sumber wajib melewati limit di dua pengecekan berturut-turut dengan
    // kelompok IP yang sama, seperti Xray. Satu sampel sesaat (reconnect,
    // pindah jaringan) tidak cukup untuk mengunci akun pembeli.
    // UDP (ZIVPN/UDP Custom) memberi toleransi limit x2 karena operator seluler
    // memecah satu HP ke banyak IP/subnet: limit 1 aman sampai 2 jaringan, limit
    // 2 sampai 4. SSH langsung dan SSH-WS tetap di limit (biasanya jaringan tetap).
    const udpDeviceLimit = lim > 0 ? lim * 2 : 0;
    const deviceEvidenceIps = new Set();
    for (const [count, ips, threshold] of [
      [cntSshCombined, sshCombinedIpSet, lim],
      [cntUdphcIp, setUnionValues(sshUdphcIpMap), udpDeviceLimit],
      [cntZivpnEffective, zivpnIpSet, udpDeviceLimit]
    ]) {
      if (threshold > 0 && count > threshold) for (const ip of ips) deviceEvidenceIps.add(ip);
    }
    const deviceSample = await sampleSshDeviceLimit(userKey, deviceEvidenceIps, cnt, lim, nowTs);
    // SSHWS menutupi IP asal dengan 127.0.0.1. Jumlah socket hanya menjadi
    // pengaman abuse terpisah dan wajib bertahan dua siklus pemeriksaan.
    const sshwsHardSample = await sampleSshwsHardLimit(userKey, cntWsPorts, nowTs);
    const hardSessionExceeded = sshwsHardSample.confirmed;
    const userSlowdnsTunnels = slowdnsTunnels.get(userKey) || new Set();
    const slowdnsSample = await sampleSlowdnsTunnelLimit(userKey, userSlowdnsTunnels, lim, nowTs, slowdnsStableTunnels.get(userKey));
    const slowdnsExceeded = slowdnsSample.confirmed;
    // Long-term IP tracker: audit pola sharing dalam 24 jam.
    // Banyak IP historis tidak membuktikan sesi serentak, jadi tidak auto-lock.
    const LONG_TERM_HOURS = 24;
    const longTermCutoff = nowTs - (LONG_TERM_HOURS * 3600);
    const currentUserIps = sshCombinedIpSet;
    for (const ip of currentUserIps) {
      if (isLoopbackIp(ip)) continue;
      await run(
        `INSERT OR REPLACE INTO temp_ip_long_history(account_type, username, ip, first_seen, last_seen)
         VALUES('ssh', ?, ?, COALESCE((SELECT first_seen FROM temp_ip_long_history WHERE account_type='ssh' AND username=? AND ip=?), ?), ?)`,
        // Disimpan lowercase supaya konsisten dengan subselect dan supaya
        // SELECT di bawah bisa memakai primary key index.
        [userKey, ip, userKey, ip, nowTs, nowTs]
      ).catch(() => {});
    }
    // Hitung unique IP 24 jam dengan toleransi subnet CGNAT.
    const longTermRows = await all(
      // Tanpa LOWER() di kolom: query ini jalan untuk SETIAP akun tiap siklus,
      // dan LOWER(username) membuat SQLite tidak bisa memakai primary key
      // index sehingga biayanya tumbuh kuadratik saat akun banyak.
      "SELECT ip FROM temp_ip_long_history WHERE account_type='ssh' AND username=? AND last_seen >= ?",
      [userKey, longTermCutoff]
    ).catch(() => []);
    const longTermIpSet = new Set();
    for (const row of longTermRows) {
      const ip = extractIp(String(row?.ip || '').trim());
      if (!ip || isLoopbackIp(ip)) continue;
      longTermIpSet.add(ip);
    }
    const longTermIpCount = XRAY_IP_GROUP_MASK < 32
      ? countIpGroups(longTermIpSet, XRAY_IP_GROUP_MASK)
      : longTermIpSet.size;
    const longTermAlert = lim > 0 && longTermIpCount > lim * 3;
    // Riwayat 24 jam tidak membuktikan pemakaian serentak. Mode pesawat,
    // CGNAT dan pergantian gateway operator dapat menghasilkan banyak IP.
    // Karena itu, hanya kirim audit warning; jangan jadikan alasan auto-lock.
    const accountLimitExceeded = deviceSample.confirmed;
    if (IPLIMIT_DEBUG) {
      console.log(`[iplimit-debug][ssh] user=${user} lim=${lim} hard=${SSHWS_ACCOUNT_SESSION_HARD_LIMIT} hardCandidate=${sshwsHardSample.candidate ? 1 : 0} hardHits=${sshwsHardSample.hits}/${SSHWS_HARD_LIMIT_CONFIRM_CYCLES} hardExceeded=${hardSessionExceeded ? 1 : 0} cntIp=${cntIp} cntIpRaw=${cntIpRaw} cntWsIpRaw=${cntWsIpRaw} cntSshCombinedRaw=${cntSshCombinedRaw} cntSshCombined=${cntSshCombined} deviceCandidate=${deviceSample.candidate ? 1 : 0} deviceHits=${deviceSample.hits}/${SSHWS_HARD_LIMIT_CONFIRM_CYCLES} deviceExceeded=${accountLimitExceeded ? 1 : 0} cntSession=${cntSession} cntWsPorts=${cntWsPorts} cntUdphc=${cntUdphc} cntUdphcIp=${cntUdphcIp} cntZivpn=${cntZivpn} cntZivpnIpG=${cntZivpnIpGrouped} cntZivpnLive=${cntZivpnLive} cntZivpnLiveIpG=${cntZivpnLiveIpGrouped} cntZivpnRaw=${cntZivpnRaw} cntZivpnEff=${cntZivpnEffective} useLive=${hasLiveZivpn ? 1 : 0} cntProc=${cntProc} cntRecent=${cntRecent} cntImmediate=${cntImmediate} cntDeviceIp=${cnt} mask=${XRAY_IP_GROUP_MASK} cnt24h=${longTermIpCount} longTermAlert=${longTermAlert ? 1 : 0}`);
    }
    if (longTermAlert) {
      await notifyLongTermIpWarning(user, lim, longTermIpCount, Array.from(longTermIpSet), nowTs);
    }
    if (!accountLimitExceeded && !hardSessionExceeded && !slowdnsExceeded) continue;
    if (graceMap.has(`ssh|${userKey}`)) continue;
    const exists = await get("SELECT 1 AS ok FROM temp_ip_locks WHERE account_type='ssh' AND username=?", [user]);
    if (exists) continue;

    const lockBySlowdns = slowdnsExceeded && !accountLimitExceeded && !hardSessionExceeded;
    const accountLockSeconds = lockBySlowdns ? SLOWDNS_LOCK_SECONDS : LOCK_SECONDS;
    if (lockBySlowdns) {
      // Simpan dan buktikan jalur pemulihan SEBELUM password/sesi diubah.
      // Jika DB bermasalah, jangan meninggalkan password terkunci tanpa expiry.
      try {
        await run("INSERT OR REPLACE INTO temp_ip_locks(account_type, username, locked_until, zivpn_removed) VALUES('ssh', ?, ?, 0)", [user, nowTs + accountLockSeconds]);
        await run("UPDATE account_sshs SET status='LOCK_TMP' WHERE LOWER(username)=LOWER(?)", [user]);
        const prepared = await get("SELECT l.locked_until, a.status FROM temp_ip_locks l JOIN account_sshs a ON LOWER(a.username)=LOWER(l.username) WHERE l.account_type='ssh' AND l.username=?", [user]);
        if (Number(prepared?.locked_until) !== nowTs + accountLockSeconds || String(prepared?.status).toUpperCase() !== 'LOCK_TMP') continue;
      } catch (_) { continue; }
    }

    // Tutup autentikasi baru sebelum memutus sesi, agar reconnect tidak lolos
    // di sela sapuan pertama dan penguncian password.
    if (!safeExec('passwd', ['-l', user]) && !safeExec('usermod', ['-L', user])) {
      console.error(`[iplimit-lock] multi-login user=${user}: gagal mengunci password Linux.`);
    }
    // Putuskan sesi aktif SSH user yang baru di-lock.
    // PID terverifikasi menangani Dropbear root; UID menangani proses user.
    // Hindari pkill -f berbasis prefix nama: user lain dengan nama lebih panjang
    // bisa ikut cocok dengan pola seperti "sshd: alice".
    killSshSessionsForUser(user);
    safeExec('pkill', ['-KILL', '-u', user]);
    const activeWsPorts = Array.from(setUnionValues(sshWsClientPortMap));
    const recentAuthPorts = Array.from(extractClientPortsFromSessionKeys(setUnionValues(sshRecentAuthMap)));
    const sessionPorts = Array.from(extractClientPortsFromSessionKeys(setUnionValues(sshSessionMap)));
    disconnectSshWsByClientPorts(Array.from(new Set([...activeWsPorts, ...recentAuthPorts, ...sessionPorts])));
    safeExec('passwd', ['-l', user]);
    // Sapuan kedua: sesi yang sempat lolos saat proses pertama masih hidup.
    killSshSessionsForUser(user);
    await verifySshSessionsClosed(user, 'multi-login');

    // Untuk UDPHC: drop semua src IP aktif user ini selama masa lock.
    const zivpnLockIps = Array.from(zivpnIpSet);
    const lockIps = Array.from(new Set([
      ...Array.from(setUnionValues(sshIpMap)),
      ...Array.from(setUnionValues(sshWsIpMap)),
      ...Array.from(setUnionValues(sshUdphcIpMap)),
      ...zivpnLockIps
    ])).filter((ip) => ip && !isLoopbackIp(ip));
    await run("DELETE FROM temp_ip_lock_ips WHERE account_type='ssh' AND username=?", [user]).catch(() => {});
    for (const ip of lockIps) {
      if (addUdpDropRule(ip, udpLockPort)) {
        await run("INSERT OR IGNORE INTO temp_ip_lock_ips(account_type, username, ip) VALUES('ssh', ?, ?)", [user, ip]).catch(() => {});
      }
    }

    const removed = removeZivpnUser(user) ? 1 : 0;
    if (removed) zivpnChanged = true;
    await run("DELETE FROM zivpn_live_sessions WHERE LOWER(username)=LOWER(?)", [user]).catch(() => {});
    let udphcSecretChanged = false;
    if (pass) {
      if (removeUdpcustomUser(pass)) udphcSecretChanged = true;
    }
    if (removeUdpcustomUser(user)) udphcSecretChanged = true;
    if (udphcSecretChanged) udpcustomChanged = true;
    await run("UPDATE account_sshs SET status='LOCK_TMP' WHERE LOWER(username)=LOWER(?)", [user]).catch(() => {});
    await run("INSERT OR REPLACE INTO temp_ip_locks(account_type, username, locked_until, zivpn_removed) VALUES('ssh', ?, ?, ?)", [user, nowTs + accountLockSeconds, removed]).catch(() => {});
    await run("DELETE FROM iplimit_violation_pending WHERE account_type='ssh' AND username=?", [userKey]).catch(() => {});
    let zivpnNotifyLabel = '';
    if (lim === 1 && cntZivpnRaw === 2 && cntZivpnEffective === 1) {
      zivpnNotifyLabel = `ZIVPN multi-login: ${cntZivpnRaw} IP terdeteksi bersamaan, dihitung ${cntZivpnEffective} IP/device`;
    }
    const lockByHardSession = hardSessionExceeded && !accountLimitExceeded;
    const lockReasonText = lockBySlowdns
      ? `tunnel SlowDNS aktif melewati limit akun selama ${SSHWS_HARD_LIMIT_CONFIRM_CYCLES} kali pengecekan (bukan hitungan HP/IP resolver)`
      : lockByHardSession
      ? `sesi SSHWS aktif melewati batas aman ${SSHWS_ACCOUNT_SESSION_HARD_LIMIT} selama ${SSHWS_HARD_LIMIT_CONFIRM_CYCLES} kali pengecekan`
      : `pemakaian perangkat/IP melewati limit akun selama ${SSHWS_HARD_LIMIT_CONFIRM_CYCLES} kali pengecekan`;
    // Urutan stabil: kalau SSH langsung dan SSH-WS sama besar, SSH langsung
    // yang disebut; SSH-WS disebut hanya kalau IP-nya yang menambah hitungan.
    const ipSourceCounts = [
      { service: 'ssh', count: cntIp },
      { service: 'sshws-real-ip', count: cntSshCombined },
      { service: 'udphc', count: cntUdphcIp },
      { service: 'zivpn', count: cntZivpnEffective }
    ].sort((a, b) => b.count - a.count);
    const notifyService = lockBySlowdns ? 'slowdns' : lockByHardSession
      ? 'sshws'
      : (ipSourceCounts[0]?.service || 'ssh');
    const notifyLimit = lockByHardSession ? SSHWS_ACCOUNT_SESSION_HARD_LIMIT : lim;
    const notifyDetected = lockBySlowdns ? slowdnsSample.devices : lockByHardSession ? cntWsPorts : cnt;
    const notifyDetectedRaw = lockBySlowdns ? slowdnsSample.devices : lockByHardSession
      ? cntWsPorts
      : Math.max(cntIpRaw, cntWsIpRaw, cntSshCombinedRaw, cntUdphcIpRaw, cntZivpnRaw);
    const historyId = await createIpLimitLockHistory({
      account_type: 'ssh',
      service: notifyService,
      username: user,
      limitip: notifyLimit,
      detected: notifyDetected,
      detected_raw: notifyDetectedRaw,
      detected_effective: notifyDetected,
      ips: lockIps,
      lock_reason: lockReasonText,
      device_detected_label: lockBySlowdns ? `${slowdnsSample.devices} perangkat SlowDNS (${slowdnsSample.stableTunnels ?? userSlowdnsTunnels.size} tunnel aktif); batas ${lim}` : zivpnNotifyLabel,
      owner_telegram_id: Number(r.owner_telegram_id || 0) || null,
      owner_telegram_chat_id: Number(r.owner_telegram_chat_id || 0) || null,
      locked_at: nowTs,
      locked_until: nowTs + accountLockSeconds
    });
    await notifyMultiLoginLock(
      notifyService,
      user,
      notifyLimit,
      notifyDetected,
      lockIps,
      Number(r.owner_telegram_id || 0) || null,
      Number(r.owner_telegram_chat_id || 0) || null,
      {
        detected_raw: notifyDetectedRaw,
        detected_effective: notifyDetected,
        device_detected_label: lockBySlowdns ? `${slowdnsSample.devices} perangkat SlowDNS (${slowdnsSample.stableTunnels ?? userSlowdnsTunnels.size} tunnel aktif); batas ${lim}` : zivpnNotifyLabel,
        lock_reason: lockReasonText,
        unlock_minutes: accountLockSeconds / 60,
        account_type: 'ssh'
      },
      historyId
    );
  }

  const scan = [
    { type: 'vmess', table: 'account_vmesses' },
    { type: 'vless', table: 'account_vlesses' },
    { type: 'trojan', table: 'account_trojans' }
  ];
  for (const item of scan) {
    const rows = await all(
      `SELECT username, limitip, owner_telegram_id, owner_telegram_chat_id ` +
      `FROM ${item.table} WHERE UPPER(TRIM(COALESCE(status,'')))='AKTIF' AND CAST(COALESCE(limitip,0) AS INTEGER) > 0`
    );
    for (const r of rows) {
      const user = String(r.username || '').trim();
      const userKey = user.toLowerCase();
      const lim = Number(r.limitip || 0);
      const lockIpSet = xrayMap.has(userKey) ? xrayMap.get(userKey) : new Set();
      const cntRaw = lockIpSet.size;
      // CGNAT tolerance: grup IP dalam subnet yang sama sebagai 1 device.
      // XRAY_IP_GROUP_MASK: 24 = /24 (moderate), 16 = /16 (aggressive), 32 = exact match.
      const cntGrouped = countEffectiveDevices(lockIpSet, XRAY_IP_GROUP_MASK);
      const cnt = cntGrouped;
      // Xray memberi toleransi limit x2 karena operator seluler memecah satu HP
      // ke banyak subnet: limit 1 aman sampai 2 jaringan, limit 2 sampai 4.
      const xrayDeviceLimit = lim > 0 ? lim * 2 : 0;
      const liveSocketCount = Number(xrayLive.sockets.get(`${item.type}|${userKey}`) || 0);
      const hasSocketEvidence = xrayLive.available && liveSocketCount > 0;
      // Parser log hanya mengembalikan IP yang overlap dalam window aktif.
      // Bukti ini tetap wajib stabil dua siklus sebelum lock, sehingga tracker
      // socket yang gagal memetakan proxy lokal tidak mematikan limit akun.
      const hasStrongLogEvidence = cnt > 0 && lockIpSet.size > 0;
      const hasLiveEvidence = hasSocketEvidence || hasStrongLogEvidence;
      const violation = await sampleXrayIpLimit(
        item.type,
        userKey,
        lockIpSet,
        cnt,
        hasLiveEvidence ? xrayDeviceLimit : Number.MAX_SAFE_INTEGER,
        nowTs
      );
      // SlowDNS Xray: perangkat dari tunnel DNSTT per akun (bukan IP resolver), ambang = limit.
      const xraySlowdnsTunnels = slowdnsXrayTunnels.get(`${item.type}|${userKey}`) || new Set();
      const slowdnsSample = await sampleXraySlowdnsLimit(item.type, userKey, xraySlowdnsTunnels, lim, nowTs, slowdnsXrayStableTunnels.get(`${item.type}|${userKey}`));
      if (IPLIMIT_DEBUG) {
        const ips = Array.from(lockIpSet).slice(0, 8).join(',');
        console.log(`[iplimit-debug][${item.type}] user=${user} lim=${lim} cntRaw=${cntRaw} cntGrouped=${cntGrouped} cnt=${cnt} mask=${XRAY_IP_GROUP_MASK} liveTracker=${xrayLive.available ? 1 : 0} liveSockets=${liveSocketCount} socketEvidence=${hasSocketEvidence ? 1 : 0} logEvidence=${hasStrongLogEvidence ? 1 : 0} candidate=${violation.candidate ? 1 : 0} confirm=${violation.hits}/${XRAY_LIMIT_CONFIRM_CYCLES} slowdnsTunnels=${xraySlowdnsTunnels.size} slowdnsConfirm=${slowdnsSample.hits}/${XRAY_LIMIT_CONFIRM_CYCLES} ips=${ips}`);
      }
      if (!violation.confirmed && !slowdnsSample.confirmed) continue;
      if (graceMap.has(`${item.type}|${userKey}`)) continue;
      const exists = await get("SELECT 1 AS ok FROM temp_ip_locks WHERE account_type=? AND username=?", [item.type, user]);
      if (exists) continue;
      const lockBySlowdns = slowdnsSample.confirmed && !violation.confirmed;
      const lockSeconds = lockBySlowdns ? SLOWDNS_LOCK_SECONDS : LOCK_SECONDS;
      // Lock karena SlowDNS: tidak ada IP pembeli untuk diblokir (sumbernya
      // dnstt di 127.0.0.1); akun dicabut dari config Xray seperti biasa.
      const lockIps = lockBySlowdns ? [] : Array.from(lockIpSet);
      await run("DELETE FROM temp_ip_lock_ips WHERE account_type=? AND username=?", [item.type, user]).catch(() => {});
      for (const ipRaw of lockIps) {
        const ip = String(ipRaw || '').trim();
        if (!ip) continue;
        let blocked = false;
        for (const p of XRAY_BLOCK_TCP_PORTS) {
          if (addTcpDropRule(ip, p)) blocked = true;
        }
        if (blocked) {
          // Force-cut active session so lock is effective immediately.
          disconnectXrayIpNow(ip);
        }
        if (blocked) {
          await run("INSERT OR IGNORE INTO temp_ip_lock_ips(account_type, username, ip) VALUES(?, ?, ?)", [item.type, user, ip]).catch(() => {});
        }
      }
      await run(`UPDATE ${item.table} SET status='LOCK_TMP' WHERE LOWER(username)=LOWER(?)`, [user]).catch(() => {});
      await run("INSERT OR REPLACE INTO temp_ip_locks(account_type, username, locked_until, zivpn_removed) VALUES(?, ?, ?, 0)", [item.type, user, nowTs + lockSeconds]).catch(() => {});
      await run(
        "DELETE FROM iplimit_violation_pending WHERE account_type=? AND username=? AND (signal LIKE 'xray-ip-%' OR signal LIKE 'xray-slowdns-%')",
        [item.type, userKey]
      ).catch(() => {});
      // Terapkan lock ke runtime sebelum menunggu webhook/Telegram.
      await rebuildXrayFromDb();
      const leakedAfterLock = await detectLockedUsersStillInXrayConfig();
      if (leakedAfterLock.changed) {
        stopXrayFailClosed(`locked credential remains after immediate lock users=${leakedAfterLock.users.join(',')}`);
        throw new Error('Immediate Xray lock verification failed.');
      }
      const slowdnsLabel = `${item.type.toUpperCase()} lewat SlowDNS: ${slowdnsSample.devices} perangkat (${slowdnsSample.stableTunnels ?? xraySlowdnsTunnels.size} tunnel aktif); batas ${lim}`;
      const lockReasonText = lockBySlowdns
        ? `tunnel SlowDNS aktif melewati batas akun selama ${XRAY_LIMIT_CONFIRM_CYCLES} kali pengecekan (bukan hitungan HP/IP resolver)`
        : 'pemakaian IP aktif bersamaan melewati limit akun';
      const notifyService = lockBySlowdns ? 'slowdns' : item.type;
      const notifyLimit = lim;
      const notifyDetected = lockBySlowdns ? slowdnsSample.devices : cnt;
      const historyId = await createIpLimitLockHistory({
        account_type: item.type,
        service: notifyService,
        username: user,
        limitip: notifyLimit,
        detected: notifyDetected,
        detected_raw: lockBySlowdns ? notifyDetected : cntRaw,
        detected_effective: notifyDetected,
        ips: lockIps,
        lock_reason: lockReasonText,
        ...(lockBySlowdns ? { device_detected_label: slowdnsLabel } : {}),
        owner_telegram_id: Number(r.owner_telegram_id || 0) || null,
        owner_telegram_chat_id: Number(r.owner_telegram_chat_id || 0) || null,
        locked_at: nowTs,
        locked_until: nowTs + lockSeconds
      });
      await notifyMultiLoginLock(
        notifyService,
        user,
        notifyLimit,
        notifyDetected,
        lockIps,
        Number(r.owner_telegram_id || 0) || null,
        Number(r.owner_telegram_chat_id || 0) || null,
        {
          detected_raw: lockBySlowdns ? notifyDetected : cntRaw,
          detected_effective: notifyDetected,
          lock_reason: lockReasonText,
          unlock_minutes: lockSeconds / 60,
          account_type: item.type,
          ...(lockBySlowdns ? { device_detected_label: slowdnsLabel } : {})
        },
        historyId
      );
    }
  }
  return { zivpnChanged, udpcustomChanged, xrayChanged };
}

function normalizeXrayCredential(value, secretColumn) {
  const credential = String(value || '').trim();
  return secretColumn === 'uuid' ? credential.toLowerCase() : credential;
}

function selectEnforceableXrayRows(rows, secretColumn) {
  const source = Array.isArray(rows) ? rows : [];
  const blockedCredentials = new Set();
  for (const row of source) {
    const status = String(row?.status || '').trim().toUpperCase();
    const credential = normalizeXrayCredential(row?.[secretColumn], secretColumn);
    if (status !== 'AKTIF' && credential) blockedCredentials.add(credential);
  }

  const selected = [];
  const selectedCredentials = new Set();
  const collisions = [];
  for (const row of source) {
    const status = String(row?.status || '').trim().toUpperCase();
    if (status !== 'AKTIF') continue;
    const credential = normalizeXrayCredential(row?.[secretColumn], secretColumn);
    const username = String(row?.username || '').trim();
    if (!credential || !username) continue;
    if (blockedCredentials.has(credential)) {
      collisions.push({ username, reason: 'credential-owned-by-blocked-account' });
      continue;
    }
    if (selectedCredentials.has(credential)) {
      collisions.push({ username, reason: 'duplicate-active-credential' });
      continue;
    }
    selectedCredentials.add(credential);
    selected.push({ username, secret: String(row?.[secretColumn] || '').trim() });
  }
  return { rows: selected, collisions, blockedCredentials };
}

async function loadEnforceableXrayRows(table, secretColumn, protocol) {
  const rows = await all(`SELECT username, ${secretColumn}, status FROM ${table}`);
  const selected = selectEnforceableXrayRows(rows, secretColumn);
  if (selected.collisions.length > 0) {
    const users = selected.collisions.map((item) => `${item.username}:${item.reason}`).join(',');
    console.error(`[xray-enforcement] ${protocol} credential collision blocked users=${users}`);
  }
  return selected.rows;
}

function readXrayConfigAuthSnapshot() {
  const snapshot = {
    emails: { vmess: new Set(), vless: new Set(), trojan: new Set() },
    credentials: { vmess: new Set(), vless: new Set(), trojan: new Set() },
    configsRead: 0
  };
  const candidates = ['/usr/local/etc/xray/config.json', '/etc/xray/config.json'];
  for (const cfgPath of candidates) {
    try {
      if (!fs.existsSync(cfgPath)) continue;
      const root = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
      snapshot.configsRead += 1;
      const inbounds = Array.isArray(root?.inbounds) ? root.inbounds : [];
      for (const inbound of inbounds) {
        const protocol = String(inbound?.protocol || '').trim().toLowerCase();
        if (!snapshot.credentials[protocol]) continue;
        const clients = Array.isArray(inbound?.settings?.clients) ? inbound.settings.clients : [];
        for (const client of clients) {
          const email = String(client?.email || '').trim().toLowerCase();
          const secretColumn = protocol === 'trojan' ? 'password' : 'uuid';
          const credential = normalizeXrayCredential(
            protocol === 'trojan' ? client?.password : client?.id,
            secretColumn
          );
          if (email) snapshot.emails[protocol].add(email);
          if (credential) snapshot.credentials[protocol].add(credential);
        }
      }
    } catch (_) {
      // Config rusak atau belum selesai ditulis dianggap tidak dapat diverifikasi.
    }
  }
  return snapshot;
}

function validateXrayConfig(configPath) {
  const commands = ['/usr/local/bin/xray', '/usr/bin/xray', 'xray'];
  for (const command of commands) {
    if (safeExec(command, ['run', '-test', '-config', configPath])) return true;
    if (safeExec(command, ['-test', '-config', configPath])) return true;
  }
  return false;
}

function stopXrayFailClosed(reason) {
  console.error(`[xray-enforcement] fail-closed: ${String(reason || 'unknown error')}`);
  safeExec('systemctl', ['stop', 'xray']);
  safeExec('service', ['xray', 'stop']);
}

function restartXrayChecked() {
  // Cegah crash-loop "access.log: permission denied" saat xray jalan sebagai
  // nobody tetapi folder log dibuat ulang oleh root (install/restore/rotasi).
  ensureXrayLogWritable();
  const restarted = safeExec('systemctl', ['restart', 'xray']) || safeExec('service', ['xray', 'restart']);
  if (!restarted) return false;
  const requiredPorts = [10001, 10002, 10003, 11001, 11002, 11003];
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const active = safeExec('systemctl', ['is-active', '--quiet', 'xray']) || safeExec('service', ['xray', 'status']);
    if (active && requiredPorts.every(isTcpPortListening)) return true;
    safeExec('sleep', ['0.25']);
  }
  return false;
}

function applyXrayConfigAndRestart(cfg) {
  const cfgText = `${JSON.stringify(cfg, null, 2)}\n`;
  const primaryPath = '/usr/local/etc/xray/config.json';
  const primaryTmpPath = `/usr/local/etc/xray/.config.${process.pid}.tmp.json`;
  try {
    fs.mkdirSync('/usr/local/etc/xray', { recursive: true });
    fs.writeFileSync(primaryTmpPath, cfgText, { encoding: 'utf8', mode: 0o644 });
    if (!validateXrayConfig(primaryTmpPath)) {
      throw new Error('generated Xray config did not pass validation');
    }
    fs.renameSync(primaryTmpPath, primaryPath);

    fs.mkdirSync('/etc/xray', { recursive: true });
    const legacyPath = '/etc/xray/config.json';
    const legacyTmpPath = `${legacyPath}.tmp`;
    fs.writeFileSync(legacyTmpPath, cfgText, { encoding: 'utf8', mode: 0o644 });
    fs.renameSync(legacyTmpPath, legacyPath);

    if (!restartXrayChecked()) {
      throw new Error('Xray restart or inbound verification failed');
    }
  } catch (error) {
    try { if (fs.existsSync(primaryTmpPath)) fs.unlinkSync(primaryTmpPath); } catch (_) {}
    stopXrayFailClosed(error?.message || error);
    throw error;
  }
}

function findLockedXrayUsersInSnapshot(lockedRows, snapshot) {
  const rows = Array.isArray(lockedRows) ? lockedRows : [];
  if (!rows.length) return { changed: false, users: [] };
  if (!snapshot || snapshot.configsRead === 0) {
    return {
      changed: true,
      users: rows.map((row) => String(row?.username || '').trim()).filter(Boolean)
    };
  }

  const leaked = [];
  for (const row of rows) {
    const protocol = String(row?.account_type || '').trim().toLowerCase();
    const username = String(row?.username || '').trim().toLowerCase();
    const credential = normalizeXrayCredential(row?.credential, protocol === 'trojan' ? 'password' : 'uuid');
    if (snapshot.emails[protocol]?.has(username) || (credential && snapshot.credentials[protocol]?.has(credential))) {
      leaked.push(username);
    }
  }
  return { changed: leaked.length > 0, users: Array.from(new Set(leaked)) };
}

async function detectLockedUsersStillInXrayConfig() {
  const lockedRows = await all(
    "SELECT 'vmess' AS account_type, LOWER(username) AS username, LOWER(TRIM(COALESCE(uuid,''))) AS credential FROM account_vmesses WHERE UPPER(TRIM(COALESCE(status,''))) IN ('LOCK','LOCK_TMP','LOCK_QUOTA','EXPIRED') " +
    "UNION ALL SELECT 'vless' AS account_type, LOWER(username) AS username, LOWER(TRIM(COALESCE(uuid,''))) AS credential FROM account_vlesses WHERE UPPER(TRIM(COALESCE(status,''))) IN ('LOCK','LOCK_TMP','LOCK_QUOTA','EXPIRED') " +
    "UNION ALL SELECT 'trojan' AS account_type, LOWER(username) AS username, TRIM(COALESCE(password,'')) AS credential FROM account_trojans WHERE UPPER(TRIM(COALESCE(status,''))) IN ('LOCK','LOCK_TMP','LOCK_QUOTA','EXPIRED')"
  ).catch(() => []);
  if (!lockedRows.length) return { changed: false, users: [] };
  return findLockedXrayUsersInSnapshot(lockedRows, readXrayConfigAuthSnapshot());
}

// Harus sama dengan xrayApiServices di api.js supaya config dari checker dan
// API berstruktur sama. HandlerService (tambah/hapus user) hanya aktif kalau
// port API tertutup untuk pengguna tunnel dan Xray tidak jalan sebagai root.
let xrayApiServicesCache = null;
function xrayApiServices() {
  if (xrayApiServicesCache === null) {
    const ruleOk = safeExec('iptables', ['-w', '5', '-C', 'OUTPUT', '-o', 'lo', '-p', 'tcp', '-d', '127.0.0.1',
      '--dport', '10085', '-m', 'owner', '!', '--uid-owner', '0', '-j', 'REJECT', '--reject-with', 'tcp-reset']);
    const xrayUser = String(readExec('systemctl', ['show', 'xray', '-p', 'User', '--value']) || '').trim();
    xrayApiServicesCache = ruleOk && xrayUser !== '' && xrayUser !== 'root'
      ? ['HandlerService', 'StatsService']
      : ['StatsService'];
  }
  return xrayApiServicesCache.slice();
}

function buildXrayRuntimeConfig(vmessRows, vlessRows, trojanRows) {
  // XHTTP VLESS opsional dan mati default (hemat RAM di VPS 1 GB). Diaktifkan
  // lewat XRAY_XHTTP_ENABLE=1 di /etc/sc-1forcr.env, lalu render ulang config.
  const xhttpVlessEnabled = /^(1|true|yes|on)$/i.test(
    String((typeof process !== 'undefined' && process.env && process.env.XRAY_XHTTP_ENABLE) || '').trim()
  );
  return {
    log: {
      access: '/var/log/xray/access.log',
      error: '/var/log/xray/error.log',
      loglevel: 'warning'
    },
    inbounds: [
      {
        tag: 'api',
        listen: '127.0.0.1',
        port: 10085,
        protocol: 'dokodemo-door',
        settings: { address: '127.0.0.1' }
      },
      {
        tag: 'vmess-ws', port: 10001, listen: '127.0.0.1', protocol: 'vmess',
        settings: { clients: vmessRows.map((r) => ({ id: r.secret, alterId: 0, email: r.username })) },
        streamSettings: withXrayRealIp({ network: 'ws', wsSettings: { path: XRAY_PATH_VMESS } })
      },
      {
        tag: 'vless-ws', port: 10002, listen: '127.0.0.1', protocol: 'vless',
        settings: { clients: vlessRows.map((r) => ({ id: r.secret, email: r.username })), decryption: 'none' },
        streamSettings: withXrayRealIp({ network: 'ws', security: 'none', wsSettings: { path: XRAY_PATH_VLESS } })
      },
      {
        tag: 'trojan-ws', port: 10003, listen: '127.0.0.1', protocol: 'trojan',
        settings: { clients: trojanRows.map((r) => ({ password: r.secret, email: r.username })) },
        streamSettings: withXrayRealIp({ network: 'ws', security: 'none', wsSettings: { path: XRAY_PATH_TROJAN } })
      },
      {
        tag: 'vmess-grpc', port: 11001, listen: '127.0.0.1', protocol: 'vmess',
        settings: { clients: vmessRows.map((r) => ({ id: r.secret, alterId: 0, email: r.username })) },
        streamSettings: withXrayRealIp({ network: 'grpc', grpcSettings: { serviceName: 'vmess-grpc' } })
      },
      {
        tag: 'vless-grpc', port: 11002, listen: '127.0.0.1', protocol: 'vless',
        settings: { clients: vlessRows.map((r) => ({ id: r.secret, email: r.username })), decryption: 'none' },
        streamSettings: withXrayRealIp({ network: 'grpc', security: 'none', grpcSettings: { serviceName: 'vless-grpc' } })
      },
      {
        tag: 'trojan-grpc', port: 11003, listen: '127.0.0.1', protocol: 'trojan',
        settings: { clients: trojanRows.map((r) => ({ password: r.secret, email: r.username })) },
        streamSettings: withXrayRealIp({ network: 'grpc', security: 'none', grpcSettings: { serviceName: 'trojan-grpc' } })
      },
      {
        tag: 'vmess-hu', port: 10004, listen: '127.0.0.1', protocol: 'vmess',
        settings: { clients: vmessRows.map((r) => ({ id: r.secret, alterId: 0, email: r.username })) },
        streamSettings: withXrayRealIp({ network: 'httpupgrade', httpupgradeSettings: { path: '/upvmess' } })
      },
      {
        tag: 'vless-hu', port: 10005, listen: '127.0.0.1', protocol: 'vless',
        settings: { clients: vlessRows.map((r) => ({ id: r.secret, email: r.username })), decryption: 'none' },
        streamSettings: withXrayRealIp({ network: 'httpupgrade', security: 'none', httpupgradeSettings: { path: '/upvless' } })
      },
      {
        tag: 'trojan-hu', port: 10006, listen: '127.0.0.1', protocol: 'trojan',
        settings: { clients: trojanRows.map((r) => ({ password: r.secret, email: r.username })) },
        streamSettings: withXrayRealIp({ network: 'httpupgrade', security: 'none', httpupgradeSettings: { path: '/uptrojan' } })
      },
      ...(xhttpVlessEnabled ? [{
        tag: 'vless-xhttp', port: 12002, listen: '127.0.0.1', protocol: 'vless',
        settings: { clients: vlessRows.map((r) => ({ id: r.secret, email: r.username })), decryption: 'none' },
        streamSettings: withXrayRealIp({ network: 'xhttp', security: 'none', xhttpSettings: { path: '/xhvless', scMaxBufferedPosts: 16 } })
      }] : [])
    ],
    outbounds: [{
      protocol: 'freedom',
      tag: 'direct',
      settings: { domainStrategy: XRAY_OUTBOUND_DOMAIN_STRATEGY }
    }],
    stats: {},
    api: { tag: 'api', services: xrayApiServices() },
    policy: {
      levels: { '0': xrayLevelZeroStatsPolicy() },
      system: {
        statsInboundUplink: true,
        statsInboundDownlink: true,
        statsOutboundUplink: true,
        statsOutboundDownlink: true
      }
    },
    routing: {
      rules: [{ type: 'field', inboundTag: ['api'], outboundTag: 'api' }]
    }
  };
}

async function rebuildXrayFromDb() {
  const vmessRows = await loadEnforceableXrayRows('account_vmesses', 'uuid', 'vmess');
  const vlessRows = await loadEnforceableXrayRows('account_vlesses', 'uuid', 'vless');
  const trojanRows = await loadEnforceableXrayRows('account_trojans', 'password', 'trojan');
  applyXrayConfigAndRestart(buildXrayRuntimeConfig(vmessRows, vlessRows, trojanRows));
}

// Info akun untuk banner Dropbear: semua akun SSH AKTIF dengan kuota terpakai
// terbaru. DB gagal dibaca = file lama dibiarkan (tidak dihapus massal).
async function syncSshAccountBanners() {
  if (!scAccountBanner) return;
  const rows = await all(
    `SELECT a.username, a.date_exp, a.quota,
       COALESCE((SELECT MAX(q.used_bytes) FROM account_quota_usage q
         WHERE q.account_type='ssh' AND LOWER(q.username)=LOWER(a.username)), 0) AS used_bytes
     FROM account_sshs a WHERE UPPER(TRIM(COALESCE(a.status,'')))='AKTIF'`
  ).catch(() => null);
  if (!Array.isArray(rows)) return;
  const out = scAccountBanner.sync(rows);
  if (IPLIMIT_DEBUG) console.log(`[account-banner] tulis=${out.written} hapus=${out.removed} mati=${out.disabled}`);
}

async function main() {
  const now = Math.floor(Date.now() / 1000);
  await ensureTables();
  await retryPendingLockNotifications(now);
  await flushBotEvents(now);
  await cleanupExpiredGrace(now);
  const e = await enforceExpiredAccounts();
  const u = await unlockExpired(now);
  const q = await enforceQuotaLimits();
  const l = await lockIfExceeded(now);
  await flushBotEvents(Math.floor(Date.now() / 1000));
  await enforceTemporarySshLocks(now);
  await syncSshAccountBanners().catch((e) => console.error('[account-banner]', e?.message || e));
  const staleLockSync = await detectLockedUsersStillInXrayConfig().catch(() => ({ changed: false, users: [] }));
  await cleanupOrphanXrayDropRules().catch(() => {});
  if (staleLockSync.changed && IPLIMIT_DEBUG) {
    console.log(`[iplimit-debug][xray] stale-locked-user-in-config -> force rebuild users=${staleLockSync.users.join(',')}`);
  }
  if (e.xrayChanged || u.xrayChanged || q.xrayChanged || l.xrayChanged || staleLockSync.changed) {
    await rebuildXrayFromDb();
    const leakedAfterRebuild = await detectLockedUsersStillInXrayConfig();
    if (leakedAfterRebuild.changed) {
      stopXrayFailClosed(`locked credential remains in config users=${leakedAfterRebuild.users.join(',')}`);
      throw new Error('Xray lock enforcement verification failed.');
    }
  }
  if ((e.zivpnChanged || u.zivpnChanged || q.zivpnChanged || l.zivpnChanged) && shouldRestartZivpn()) {
    restartService(ZIVPN_SERVICE);
  }
  if ((e.udpcustomChanged || u.udpcustomChanged || q.udpcustomChanged || l.udpcustomChanged) && shouldRestartUdpcustom()) {
    restartService(UDPCUSTOM_SERVICE);
  }
  ensureXrayInboundsHealthy();
  db.close();
}

main().catch((e) => {
  try { db.close(); } catch (_) {}
  console.error('[iplimit-checker] error:', e?.message || e);
  process.exit(1);
});
