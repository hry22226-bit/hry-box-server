'use strict';
/*
 * 頑張ったことログ用 アカウント・同期サーバー
 *  - 外部URLを取得する機能はありません（オープンプロキシにはしません）
 *  - 外部パッケージ不要（Node.js 18 以上で動作）
 *
 * API（すべて JSON）
 *   GET  /health            動作確認
 *   POST /api/register      { username, password }  → { token, username }
 *   POST /api/login         { username, password }  → { token, username }
 *   POST /api/logout        （要トークン）
 *   GET  /api/logs          （要トークン）          → { entries }
 *   PUT  /api/logs          （要トークン）{ entries } → { ok, entries }  ※既存の記録とIDで合わせる（消さない）
 *   DELETE /api/logs/:id    （要トークン）         → { ok }  ※削除。削除済みIDは再登録されない
 *   DELETE /api/account     （要トークン）{ password } → { ok }  ※アカウントと全記録を完全削除
 *
 * トークンには有効期限がありません。ログアウトするか、アカウントを削除すると無効になります。
 *
 * 認証: Authorization: Bearer <token>
 */
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data', 'db.json');
// 例: ALLOWED_ORIGINS=https://xxxx.e2b.app,null  （file:// で開いた場合は "null"）
// 未指定なら "*"。認証はクッキーではなくヘッダーのトークンなので、"*" でも乗っ取りの心配は小さめです。
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*')
  .split(',').map(s => s.trim()).filter(Boolean);

const MAX_BODY_BYTES = 512 * 1024;
const MAX_ENTRIES = 3000;
const MAX_TEXT = 120;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 20;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 200;
const MAX_TOMBSTONES = 5000;

const USER_RE = /^[a-z0-9_]{3,20}$/;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const TIME_RE = /^\d{2}:\d{2}$/;

/* ---------- データ保存（JSONファイル） ---------- */
function loadDb() {
  try {
    const d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return {
      users: Object.assign(Object.create(null), d.users),
      sessions: Object.assign(Object.create(null), d.sessions)
    };
  } catch (_) {
    return { users: Object.create(null), sessions: Object.create(null) };
  }
}
const db = loadDb();

let saveTimer = null;
function saveDb() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
      const tmp = DATA_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(db));
      fs.renameSync(tmp, DATA_FILE); // 書きかけで壊れないように一度tmpに書いてから置き換え
    } catch (e) {
      console.error('保存に失敗しました:', e);
    }
  }, 200);
}

/* ---------- 補助関数 ---------- */
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function hashPassword(pass, saltHex) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(pass, Buffer.from(saltHex, 'hex'), 64, { N: 16384, r: 8, p: 1 },
      (err, key) => (err ? reject(err) : resolve(key.toString('hex'))));
  });
}

function issueToken(user) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.sessions[sha256(token)] = { user, created: Date.now() }; // 期限なし
  saveDb();
  return token;
}

function userFromRequest(req) {
  const m = /^Bearer\s+(\S+)$/.exec(req.headers.authorization || '');
  if (!m) return null;
  const key = sha256(m[1]);
  const s = db.sessions[key];
  return s ? s.user : null;
}

function requireUser(req) {
  const user = userFromRequest(req);
  if (!user) throw new HttpError(401, 'ログインが必要です');
  return user;
}

const attempts = new Map(); // ip -> { count, reset }
function clientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.socket.remoteAddress || 'unknown';
}
function allowAttempt(ip) {
  const now = Date.now();
  let r = attempts.get(ip);
  if (!r || r.reset < now) {
    r = { count: 0, reset: now + LOGIN_WINDOW_MS };
    attempts.set(ip, r);
  }
  r.count += 1;
  return r.count <= LOGIN_MAX_ATTEMPTS;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(new HttpError(413, 'リクエストが大きすぎます'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch (_) {
        reject(new HttpError(400, 'JSONの形式が正しくありません'));
      }
    });
    req.on('error', reject);
  });
}

// 送られた記録を、サーバーの記録と ID で合わせる（送られていない記録は残す）
function mergeLogs(u, incoming) {
  const tomb = new Set(u.deleted || []);
  const map = new Map(u.logs.map((e) => [e.id, e]));
  for (const e of incoming) {
    if (tomb.has(e.id)) continue; // 削除済みの記録は戻さない
    map.set(e.id, e);
  }
  if (map.size > MAX_ENTRIES) throw new HttpError(400, `記録は${MAX_ENTRIES}件までです`);
  u.logs = [...map.values()].sort((a, b) => (b.day + b.time).localeCompare(a.day + a.time));
  return u.logs;
}

function deleteLog(u, id) {
  u.logs = u.logs.filter((e) => e.id !== id);
  if (!u.deleted) u.deleted = [];
  if (!u.deleted.includes(id)) u.deleted.push(id);
  if (u.deleted.length > MAX_TOMBSTONES) u.deleted.splice(0, u.deleted.length - MAX_TOMBSTONES);
}

function sanitizeEntries(list) {
  if (!Array.isArray(list) || list.length > MAX_ENTRIES) {
    throw new HttpError(400, `記録は${MAX_ENTRIES}件までです`);
  }
  return list.map((e) => {
    if (!e || typeof e.id !== 'string' || !e.id || typeof e.text !== 'string' || typeof e.day !== 'string' || !DAY_RE.test(e.day)) {
      throw new HttpError(400, '記録の形式が正しくありません');
    }
    const text = Array.from(e.text.trim()).slice(0, MAX_TEXT).join('');
    if (!text) throw new HttpError(400, '空の記録は保存できません');
    return {
      id: String(e.id || '').slice(0, 64),
      day: e.day,
      time: typeof e.time === 'string' && TIME_RE.test(e.time) ? e.time : '',
      text,
      tag: String(e.tag || 'other').slice(0, 20)
    };
  });
}

function send(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

function applyHeaders(req, res) {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes('*')) {
    res.setHeader('Access-Control-Allow-Origin', '*');
  } else if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Max-Age', '600');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
}

/* ---------- ルーティング ---------- */
async function handle(req, res, url) {
  const p = url.pathname;

  if (req.method === 'GET' && p === '/health') {
    return send(res, 200, { ok: true });
  }

  if (req.method === 'POST' && p === '/api/register') {
    if (!allowAttempt(clientIp(req))) throw new HttpError(429, '試行回数が多すぎます。しばらくしてからお試しください');
    const body = await readJson(req);
    const user = String(body.username || '').trim().toLowerCase();
    const pass = String(body.password || '');
    if (!USER_RE.test(user)) throw new HttpError(400, 'ユーザー名は英数字・_ の3〜20文字で入力してください');
    if (pass.length < MIN_PASSWORD || pass.length > MAX_PASSWORD) {
      throw new HttpError(400, `パスワードは${MIN_PASSWORD}〜${MAX_PASSWORD}文字で入力してください`);
    }
    if (db.users[user]) throw new HttpError(409, 'そのユーザー名は使われています');

    const salt = crypto.randomBytes(16).toString('hex');
    const hash = await hashPassword(pass, salt);
    if (db.users[user]) throw new HttpError(409, 'そのユーザー名は使われています'); // 同時登録の二重防止
    db.users[user] = { salt, hash, created: new Date().toISOString(), logs: [] };
    const token = issueToken(user);
    return send(res, 201, { token, username: user });
  }

  if (req.method === 'POST' && p === '/api/login') {
    if (!allowAttempt(clientIp(req))) throw new HttpError(429, '試行回数が多すぎます。しばらくしてからお試しください');
    const body = await readJson(req);
    const user = String(body.username || '').trim().toLowerCase();
    const pass = String(body.password || '');
    const acc = USER_RE.test(user) ? db.users[user] : null;
    let ok = false;
    if (acc && pass) {
      const hash = await hashPassword(pass, acc.salt);
      ok = crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(acc.hash, 'hex'));
    }
    if (!ok) throw new HttpError(401, 'ユーザー名かパスワードが違います'); // どちらが違うかは教えない
    const token = issueToken(user);
    return send(res, 200, { token, username: user });
  }

  if (req.method === 'POST' && p === '/api/logout') {
    const m = /^Bearer\s+(\S+)$/.exec(req.headers.authorization || '');
    if (m) {
      delete db.sessions[sha256(m[1])];
      saveDb();
    }
    return send(res, 200, { ok: true });
  }

  if (req.method === 'GET' && p === '/api/logs') {
    const user = requireUser(req);
    return send(res, 200, { entries: db.users[user].logs });
  }

  if (req.method === 'PUT' && p === '/api/logs') {
    const user = requireUser(req);
    const body = await readJson(req);
    const incoming = sanitizeEntries(body.entries);
    const entries = mergeLogs(db.users[user], incoming);
    saveDb();
    return send(res, 200, { ok: true, count: entries.length, entries });
  }

  if (req.method === 'DELETE' && p === '/api/account') {
    const user = requireUser(req);
    if (!allowAttempt(clientIp(req))) throw new HttpError(429, '試行回数が多すぎます。しばらくしてからお試しください');
    const body = await readJson(req);
    const pass = String(body.password || '');
    const acc = db.users[user];
    let ok = false;
    if (acc && pass) {
      const hash = await hashPassword(pass, acc.salt);
      ok = crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(acc.hash, 'hex'));
    }
    if (!ok) throw new HttpError(403, 'パスワードが違います');
    delete db.users[user];
    for (const k of Object.keys(db.sessions)) {
      if (db.sessions[k].user === user) delete db.sessions[k];
    }
    saveDb();
    return send(res, 200, { ok: true });
  }

  if (req.method === 'DELETE' && p.startsWith('/api/logs/')) {
    const user = requireUser(req);
    let id;
    try { id = decodeURIComponent(p.slice('/api/logs/'.length)); } catch (_) { id = ''; }
    if (!id || id.length > 64) throw new HttpError(400, 'IDが正しくありません');
    deleteLog(db.users[user], id);
    saveDb();
    return send(res, 200, { ok: true });
  }

  return send(res, 404, { error: '見つかりません' });
}

const server = http.createServer(async (req, res) => {
  applyHeaders(req, res);
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }
  try {
    const url = new URL(req.url, 'http://localhost');
    await handle(req, res, url);
  } catch (e) {
    const status = e instanceof HttpError ? e.status : 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) {
      send(res, status, { error: status === 500 ? 'サーバーエラーです' : e.message });
    }
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`log server listening on :${PORT}`);
});
