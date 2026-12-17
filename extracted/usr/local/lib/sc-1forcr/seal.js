'use strict';
// SC 1FORCR (V.1FSC.160): keamanan config via server untuk 1FTunnel.
//
// Config yang diekspor dengan "keamanan via server" tidak memuat password akun:
// isinya dikunci dengan kunci acak K, dan K hanya tersimpan di VPS ini. Saat
// menyambung, aplikasi meminta K lewat /vps/seal/unlock sambil mengirim rantai
// sertifikat "key attestation" Android: bukti dari chip keamanan HP (TEE /
// StrongBox, ditandatangani Google) bahwa kunci RSA itu dibuat di HP asli oleh
// aplikasi 1FTunnel asli (nama paket + sertifikat tanda tangan APK). K dikirim
// terenkripsi RSA-OAEP ke kunci itu, jadi hanya chip HP tersebut yang bisa
// membukanya. Tool di PC/emulator tidak punya kunci seperti itu, sehingga
// membongkar APK tidak lagi cukup untuk membaca akun.
//
// Batas yang tidak bisa ditutup dari server: HP yang memakai config secara sah
// dan sudah di-root masih bisa mengintip memori aplikasi (opsi lockedBoot menolak
// bootloader terbuka), dan kunci attestation pabrik yang bocor (keybox) bisa
// memalsukan bukti chip (ditekan dengan daftar cabut resmi Google).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');

const SEAL_DIR = process.env.SC_SEAL_DIR || '/var/lib/sc-1forcr/seals';
const KEY_DESCRIPTION_OID = '1.3.6.1.4.1.11129.2.1.17';
// Tantangan tetap: K dienkripsi ke kunci yang dibuktikan chip, jadi memutar
// ulang rantai milik HP lain tidak memberi apa-apa (tanpa chip itu K tak terbuka).
const DEVICE_CHALLENGE = crypto.createHash('sha256').update('1FTunnel seal device v1').digest();
// Akar attestation Google (SHA-256 SubjectPublicKeyInfo), dari
// https://android.googleapis.com/attestation/root: RSA (serialNumber
// f92009e853b6b045, semua terbitan 2016-2022 memakai kunci yang sama) dan
// "Key Attestation CA1" (EC P-384, mulai dipakai 2026-02-01).
const GOOGLE_ROOT_SPKI_SHA256 = [
  'feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae',
  '3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec',
];
// Aplikasi yang boleh meminta kunci: paket:SHA-256 sertifikat APK (dipisah koma).
const DEFAULT_ALLOWED_APPS = 'com.oneftunnel.app:d5d6665868244981a7ce3e9ea543610af83ed3b9c00322f0a7ffed88d327d589';
const STATUS_URL = 'https://android.googleapis.com/attestation/status';
const STATUS_REFRESH_MS = 6 * 60 * 60 * 1000;
const MAX_DEVICES = 50;
const KM_PURPOSE_DECRYPT = 1;
const KM_ALGORITHM_RSA = 1;
const KM_ORIGIN_GENERATED = 0;
const SECURITY_LEVEL_SOFTWARE = 0;
const VERIFIED_BOOT_VERIFIED = 0;

// ── DER ─────────────────────────────────────────────────────────────────────
function readTlv(buf, pos) {
  if (pos >= buf.length) throw new Error('der: truncated');
  const first = buf[pos++];
  const cls = first >> 6;
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    let b;
    let n = 0;
    do {
      if (pos >= buf.length || ++n > 4) throw new Error('der: bad tag');
      b = buf[pos++];
      tag = tag * 128 + (b & 0x7f);
    } while (b & 0x80);
  }
  if (pos >= buf.length) throw new Error('der: truncated');
  let len = buf[pos++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('der: bad length');
    len = 0;
    for (let i = 0; i < n; i++) {
      if (pos >= buf.length) throw new Error('der: truncated');
      len = len * 256 + buf[pos++];
    }
  }
  const end = pos + len;
  if (end > buf.length) throw new Error('der: overflow');
  return { cls, constructed, tag, valueStart: pos, end, value: buf.subarray(pos, end) };
}

function children(buf, node) {
  const out = [];
  let pos = node.valueStart;
  while (pos < node.end) {
    const child = readTlv(buf, pos);
    out.push(child);
    pos = child.end;
  }
  return out;
}

function derInt(node) {
  if (node.value.length === 0 || node.value.length > 6) throw new Error('der: integer size');
  let v = 0;
  for (const b of node.value) v = v * 256 + b;
  return v;
}

function derOid(node) {
  const v = node.value;
  if (v.length === 0) throw new Error('der: empty oid');
  const parts = [Math.floor(v[0] / 40), v[0] % 40];
  let acc = 0;
  for (let i = 1; i < v.length; i++) {
    acc = acc * 128 + (v[i] & 0x7f);
    if (!(v[i] & 0x80)) { parts.push(acc); acc = 0; }
  }
  return parts.join('.');
}

function certExtension(der, oid) {
  const cert = readTlv(der, 0);
  const tbs = children(der, cert)[0];
  for (const field of children(der, tbs)) {
    if (field.cls !== 2 || field.tag !== 3) continue;
    const exts = children(der, field)[0];
    for (const ext of children(der, exts)) {
      const parts = children(der, ext);
      if (parts.length >= 2 && derOid(parts[0]) === oid) return parts[parts.length - 1].value;
    }
  }
  return null;
}

// AuthorizationList: SEQUENCE berisi [tag] EXPLICIT; hasil map tag -> TLV isi.
function authorizationList(buf, node) {
  const map = new Map();
  for (const item of children(buf, node)) {
    if (item.cls !== 2) continue;
    const inner = children(buf, item)[0];
    if (inner) map.set(item.tag, inner);
  }
  return map;
}

function parseKeyDescription(ext) {
  const root = readTlv(ext, 0);
  const f = children(ext, root);
  if (f.length < 8) throw new Error('attestation: short key description');
  const sw = authorizationList(ext, f[6]);
  const hw = authorizationList(ext, f[7]);
  const out = {
    attestationSecurityLevel: derInt(f[1]),
    keymasterSecurityLevel: derInt(f[3]),
    challenge: Buffer.from(f[4].value),
    purposes: [],
    algorithm: null,
    origin: null,
    packages: [],
    signatureDigests: [],
    rootOfTrust: null,
  };
  const purpose = hw.get(1) || sw.get(1);
  if (purpose) for (const p of children(ext, purpose)) out.purposes.push(derInt(p));
  const algorithm = hw.get(2) || sw.get(2);
  if (algorithm) out.algorithm = derInt(algorithm);
  const origin = hw.get(702);
  if (origin) out.origin = derInt(origin);
  const appId = sw.get(709) || hw.get(709);
  if (appId) {
    const inner = appId.value;
    const seq = readTlv(inner, 0);
    const [pkgSet, digestSet] = children(inner, seq);
    if (pkgSet) {
      for (const info of children(inner, pkgSet)) {
        const [name] = children(inner, info);
        if (name) out.packages.push(Buffer.from(name.value).toString('utf8'));
      }
    }
    if (digestSet) for (const d of children(inner, digestSet)) out.signatureDigests.push(Buffer.from(d.value).toString('hex'));
  }
  const rot = hw.get(704);
  if (rot) {
    const r = children(ext, rot);
    out.rootOfTrust = {
      deviceLocked: r[1] ? r[1].value.length > 0 && r[1].value[0] !== 0 : false,
      verifiedBootState: r[2] ? derInt(r[2]) : -1,
    };
  }
  return out;
}

// ── Daftar cabut Google ─────────────────────────────────────────────────────
let statusCache = { at: 0, entries: null, loading: null };

function fetchJson(url, timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: timeoutMs }, (res) => {
      if (res.statusCode !== 200) { res.resume(); reject(new Error(`status ${res.statusCode}`)); return; }
      const chunks = [];
      let size = 0;
      res.on('data', (c) => { size += c.length; if (size > 8 << 20) req.destroy(new Error('too large')); else chunks.push(c); });
      res.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (e) { reject(e); } });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

async function revokedSerials(opts) {
  if (opts.statusEntries) return opts.statusEntries;
  const now = Date.now();
  if (statusCache.entries && now - statusCache.at < STATUS_REFRESH_MS) return statusCache.entries;
  if (!statusCache.loading) {
    const cacheFile = path.join(opts.sealDir || SEAL_DIR, '.attestation-status.json');
    statusCache.loading = fetchJson(STATUS_URL, 8000)
      .then((json) => {
        const entries = json && typeof json.entries === 'object' ? json.entries : {};
        statusCache = { at: Date.now(), entries, loading: null };
        try { writeFileAtomic(cacheFile, JSON.stringify({ at: statusCache.at, entries })); } catch (_) {}
        return entries;
      })
      .catch(() => {
        // Tanpa internet: pakai salinan terakhir; kalau tidak ada, lewati cek ini.
        let entries = statusCache.entries;
        if (!entries) {
          try { entries = JSON.parse(fs.readFileSync(cacheFile, 'utf8')).entries || null; } catch (_) {}
        }
        statusCache = { at: Date.now() - STATUS_REFRESH_MS + 10 * 60 * 1000, entries: entries || {}, loading: null };
        return statusCache.entries;
      });
  }
  return statusCache.loading;
}

function normalizeSerial(hex) {
  return String(hex || '').toLowerCase().replace(/^0+/, '') || '0';
}

function parseAllowedApps(raw) {
  const out = new Map();
  for (const item of String(raw || '').split(',')) {
    const [pkg, digest] = item.trim().split(':');
    if (!pkg || !/^[0-9a-f]{64}$/i.test(digest || '')) continue;
    if (!out.has(pkg)) out.set(pkg, new Set());
    out.get(pkg).add(digest.toLowerCase());
  }
  return out;
}

class SealError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

// Memeriksa rantai attestation (DER base64, sertifikat kunci perangkat di depan).
// Hasil: { publicKey, fingerprint }. Gagal = SealError 403.
async function verifyAttestation(chainB64, policy = {}, opts = {}) {
  if (!Array.isArray(chainB64) || chainB64.length < 2 || chainB64.length > 10) {
    throw new SealError(400, 'rantai attestation tidak valid');
  }
  let certs;
  try {
    certs = chainB64.map((b64) => {
      const der = Buffer.from(String(b64), 'base64');
      if (der.length < 64 || der.length > 16384) throw new Error('size');
      return { der, x509: new crypto.X509Certificate(der) };
    });
  } catch (_) {
    throw new SealError(400, 'rantai attestation tidak valid');
  }
  for (let i = 0; i < certs.length - 1; i++) {
    if (!certs[i].x509.verify(certs[i + 1].x509.publicKey)) throw new SealError(403, 'rantai attestation tidak sah');
  }
  const root = certs[certs.length - 1].x509;
  const anchors = new Set(opts.rootSpkiSha256 || GOOGLE_ROOT_SPKI_SHA256);
  const rootHash = crypto.createHash('sha256').update(root.publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  if (!anchors.has(rootHash) || !root.verify(root.publicKey)) throw new SealError(403, 'perangkat tidak terverifikasi Google');

  const revoked = await revokedSerials(opts);
  for (const c of certs) {
    const entry = revoked && revoked[normalizeSerial(c.x509.serialNumber)];
    if (entry && (entry.status === 'REVOKED' || entry.status === 'SUSPENDED')) {
      throw new SealError(403, 'sertifikat perangkat dicabut Google');
    }
  }

  const ext = certExtension(certs[0].der, KEY_DESCRIPTION_OID);
  if (!ext) throw new SealError(403, 'bukan kunci attestation');
  let kd;
  try { kd = parseKeyDescription(ext); } catch (_) { throw new SealError(403, 'attestation tidak bisa dibaca'); }
  if (kd.attestationSecurityLevel === SECURITY_LEVEL_SOFTWARE || kd.keymasterSecurityLevel === SECURITY_LEVEL_SOFTWARE) {
    throw new SealError(403, 'kunci perangkat bukan dari chip keamanan');
  }
  if (!kd.challenge.equals(DEVICE_CHALLENGE)) throw new SealError(403, 'tantangan attestation salah');
  if (kd.origin !== KM_ORIGIN_GENERATED) throw new SealError(403, 'kunci perangkat tidak dibuat di chip');
  if (kd.algorithm !== KM_ALGORITHM_RSA || !kd.purposes.includes(KM_PURPOSE_DECRYPT)) {
    throw new SealError(403, 'jenis kunci perangkat salah');
  }
  const allowed = opts.allowedApps || parseAllowedApps(process.env.SC_SEAL_ALLOWED_APPS || DEFAULT_ALLOWED_APPS);
  const appOk = kd.packages.some((pkg) => {
    const digests = allowed.get(pkg);
    return digests && kd.signatureDigests.some((d) => digests.has(d));
  });
  if (!appOk) throw new SealError(403, 'aplikasi tidak resmi');
  if (policy.lockedBoot) {
    const rot = kd.rootOfTrust;
    if (!rot || !rot.deviceLocked || rot.verifiedBootState !== VERIFIED_BOOT_VERIFIED) {
      throw new SealError(403, 'HP root/bootloader terbuka ditolak config ini');
    }
  }
  const publicKey = certs[0].x509.publicKey;
  if (publicKey.asymmetricKeyType !== 'rsa' || (publicKey.asymmetricKeyDetails?.modulusLength || 0) < 2048) {
    throw new SealError(403, 'jenis kunci perangkat salah');
  }
  const fingerprint = crypto.createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  return { publicKey, fingerprint };
}

// ── Penyimpanan ─────────────────────────────────────────────────────────────
function writeFileAtomic(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function sealFile(dir, id) { return path.join(dir, `${id}.json`); }

function readSeal(dir, id) {
  try { return JSON.parse(fs.readFileSync(sealFile(dir, id), 'utf8')); } catch (_) { return null; }
}

const locks = new Map();
function withLock(id, fn) {
  const prev = locks.get(id) || Promise.resolve();
  const next = prev.then(fn, fn);
  const tail = next.catch(() => {});
  locks.set(id, tail);
  tail.then(() => { if (locks.get(id) === tail) locks.delete(id); });
  return next;
}

// Batas laju sederhana per kunci (jendela geser).
const hits = new Map();
function rateLimited(key, max, windowMs) {
  const now = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
  if (list.length >= max) { hits.set(key, list); return true; }
  list.push(now);
  hits.set(key, list);
  if (hits.size > 20000) hits.clear();
  return false;
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const ID_RE = /^[0-9a-f]{32}$/;
const SSH_USER_RE = /^[a-z_][a-z0-9_.-]{0,31}$/i;
// Akun per jenis config (V.1FSC.165: Xray ikut). SSH dicari dari username +
// password; Xray dari UUID (VMess/VLESS) atau password (Trojan), karena config
// Xray tidak memuat nama akun.
const SEAL_ACCOUNTS = {
  ssh: { table: 'account_sshs', secret: 'password' },
  vmess: { table: 'account_vmesses', secret: 'uuid' },
  vless: { table: 'account_vlesses', secret: 'uuid' },
  trojan: { table: 'account_trojans', secret: 'password' },
};

async function findSealAccount(deps, type, username, secret) {
  const spec = SEAL_ACCOUNTS[type];
  if (!spec) return null;
  if (type === 'ssh') {
    const row = await deps.get('SELECT username, password FROM account_sshs WHERE username = ?', [username]);
    return row && safeEqual(row.password ?? '', secret) ? row.username : null;
  }
  const row = await deps.get(`SELECT username, ${spec.secret} AS s FROM ${spec.table} WHERE ${spec.secret} = ?`, [secret]);
  return row && safeEqual(row.s ?? '', secret) ? row.username : null;
}

function clientKey(req) {
  return String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
}

async function register(body, deps, req) {
  const dir = deps.sealDir || SEAL_DIR;
  if (rateLimited(`reg:${clientKey(req)}`, 60, 10 * 60 * 1000)) throw new SealError(429, 'terlalu sering, coba lagi nanti');
  const id = String(body.id || '').toLowerCase();
  const key = Buffer.from(String(body.key || ''), 'base64');
  const type = String(body.type || '');
  const username = String(body.username || '');
  const password = String(body.password ?? '');
  if (!ID_RE.test(id) || key.length !== 32) throw new SealError(400, 'data seal tidak valid');
  if (!SEAL_ACCOUNTS[type] || (type === 'ssh' && !SSH_USER_RE.test(username)) ||
      password.length < 1 || password.length > 256) {
    throw new SealError(400, 'akun tidak valid');
  }
  const maxDevices = Math.max(1, Math.min(MAX_DEVICES, Number.parseInt(body.maxDevices, 10) || 1));
  const now = Date.now();
  let expiresAt = Number(body.expiresAt) || 0;
  if (expiresAt && (expiresAt <= now || expiresAt > now + 5 * 366 * 86400000)) throw new SealError(400, 'masa berlaku tidak valid');
  const accountName = await findSealAccount(deps, type, username, password);
  if (!accountName) throw new SealError(403, 'akun tidak cocok dengan server ini');
  return withLock(id, async () => {
    const existing = readSeal(dir, id);
    if (existing) {
      if (existing.key === key.toString('base64') && existing.account?.type === type &&
          existing.account?.username === accountName) return { id, created: false };
      throw new SealError(409, 'ID seal sudah dipakai');
    }
    writeFileAtomic(sealFile(dir, id), JSON.stringify({
      v: 1, id, key: key.toString('base64'),
      account: { type, username: accountName },
      maxDevices, expiresAt, lockedBoot: body.lockedBoot === true,
      createdAt: now, revoked: false, devices: [],
    }));
    return { id, created: true };
  });
}

async function unlock(body, deps) {
  const dir = deps.sealDir || SEAL_DIR;
  const id = String(body.id || '').toLowerCase();
  if (!ID_RE.test(id)) throw new SealError(400, 'data seal tidak valid');
  if (rateLimited(`unlock:${id}`, 30, 10 * 60 * 1000)) throw new SealError(429, 'terlalu sering, coba lagi nanti');
  const seal = readSeal(dir, id);
  if (!seal) throw new SealError(404, 'config tidak dikenal server ini');
  if (seal.revoked) throw new SealError(403, 'config sudah dicabut pemilik');
  if (seal.expiresAt && Date.now() > seal.expiresAt) throw new SealError(403, 'config sudah kedaluwarsa');
  const spec = SEAL_ACCOUNTS[seal.account?.type || 'ssh'];
  const account = spec && await deps.get(`SELECT username FROM ${spec.table} WHERE username = ?`, [seal.account?.username || '']);
  if (!account) throw new SealError(403, 'akun config sudah tidak ada');
  const device = await verifyAttestation(body.chain, { lockedBoot: seal.lockedBoot }, deps.attestation || {});
  return withLock(id, async () => {
    const current = readSeal(dir, id);
    if (!current || current.revoked) throw new SealError(403, 'config sudah dicabut pemilik');
    const devices = Array.isArray(current.devices) ? current.devices : [];
    const now = Date.now();
    let entry = devices.find((d) => d.fp === device.fingerprint);
    if (!entry) {
      if (devices.length >= (current.maxDevices || 1)) throw new SealError(403, 'batas perangkat config ini tercapai');
      entry = { fp: device.fingerprint, firstAt: now, lastAt: now, count: 0 };
      devices.push(entry);
    }
    entry.lastAt = now;
    entry.count = (entry.count || 0) + 1;
    current.devices = devices;
    writeFileAtomic(sealFile(dir, id), JSON.stringify(current));
    const wrapped = crypto.publicEncrypt({
      key: device.publicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha1',
    }, Buffer.from(current.key, 'base64'));
    return { key: wrapped.toString('base64'), devices: devices.length, maxDevices: current.maxDevices || 1 };
  });
}

function listSeals(dir = SEAL_DIR) {
  let files = [];
  try { files = fs.readdirSync(dir).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)); } catch (_) {}
  return files.map((f) => readSeal(dir, f.slice(0, 32))).filter(Boolean).map((s) => ({
    id: s.id, account: s.account, maxDevices: s.maxDevices, expiresAt: s.expiresAt, lockedBoot: !!s.lockedBoot,
    revoked: !!s.revoked, createdAt: s.createdAt, devices: (s.devices || []).length,
  }));
}

function updateSeal(dir, id, fn) {
  return withLock(id, async () => {
    const seal = readSeal(dir, id);
    if (!seal) throw new SealError(404, 'seal tidak ditemukan');
    fn(seal);
    writeFileAtomic(sealFile(dir, id), JSON.stringify(seal));
    return { id };
  });
}

function respond(res, deps, promise) {
  return promise.then(
    (data) => deps.ok(res, data),
    (err) => {
      if (err instanceof SealError) return deps.fail(res, err.code, err.message);
      console.error('[seal]', err?.stack || err);
      return deps.fail(res, 500, 'seal error');
    },
  );
}

// Rute publik (tanpa token): aplikasi memanggilnya lewat HTTPS ke domain VPS
// atau lewat jalur SlowDNS (dnstt meneruskan stream "POST /vps/seal/" ke sini).
function mountPublic(app, deps) {
  app.post('/vps/seal/register', (req, res) => respond(res, deps, register(req.body || {}, deps, req)));
  app.post('/vps/seal/unlock', (req, res) => respond(res, deps, unlock(req.body || {}, deps)));
}

// Rute admin (di belakang auth /vps): untuk bot/menu.
function mountAdmin(app, deps) {
  const dir = deps.sealDir || SEAL_DIR;
  app.get('/vps/seal/list', (_req, res) => deps.ok(res, listSeals(dir)));
  app.post('/vps/seal/revoke', (req, res) => respond(res, deps,
    updateSeal(dir, String(req.body?.id || '').toLowerCase(), (s) => { s.revoked = true; })));
  app.post('/vps/seal/reset-devices', (req, res) => respond(res, deps,
    updateSeal(dir, String(req.body?.id || '').toLowerCase(), (s) => { s.devices = []; })));
}

module.exports = {
  mountPublic, mountAdmin, register, unlock, verifyAttestation, listSeals,
  parseKeyDescription, certExtension, parseAllowedApps, SealError,
  DEVICE_CHALLENGE, GOOGLE_ROOT_SPKI_SHA256,
};
