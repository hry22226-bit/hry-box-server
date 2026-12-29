'use strict';
/*
 * 頑張ったことログ用 アカウント・同期サーバー（保存先: Supabase）
 *  - 外部URLを取得する機能はありません（オープンプロキシにはしません）
 *  - 外部パッケージ不要（Node.js 18 以上。fetch を使用）
 *
 * 必要な環境変数
 *   SUPABASE_URL                 例: https://xxxx.supabase.co
 *   SUPABASE_SERVICE_ROLE_KEY    service_role（secret）キー。サーバーの中だけに置く
 *
 * API（すべて JSON）
 *   GET    /health              動作確認
 *   POST   /api/register        { username, password }  → { token, username }
 *   POST   /api/login           { username, password }  → { token, username }
 *   POST   /api/logout          （要トークン）
 *   GET    /api/logs            （要トークン）           → { entries }
 *   PUT    /api/logs            （要トークン）{ entries } → { ok, count, entries }  ※IDで合わせる（消さない）
 *   DELETE /api/logs/:id        （要トークン）           → { ok }  ※削除済みIDは再登録されない
 *   DELETE /api/account         （要トークン）{ password } → { ok }  ※アカウントと全記録を完全削除
 *
 * 認証: Authorization: Bearer <token>。トークンに有効期限はありません。
 */
const http = require('http');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
// 例: ALLOWED_ORIGINS=https://hry22226-bit.github.io,null  未指定なら "*"
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*')
  .split(',').map(s => s.trim()).filter(Boolean);

const MAX_BODY_BYTES = 512 * 1024;
const MAX_ENTRIES = 3000;
const MAX_TEXT = 120;
const MAX_TOMBSTONES = 5000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 20;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 200;

const USER_RE = /^[a-z0-9_]{3,20}$/;
const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const TIME_RE = /^\d{2}:\d{2}$/;

if (!SUPABASE_URL || !SUPABASE_KEY) {
  console.error('環境変数 SUPABASE_URL と SUPABASE_SERVICE_ROLE_KEY を設定してください');
  process.exit(1);
}

/* ---------- Supabase（PostgREST）への問い合わせ ---------- */
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function db(method, table, { query = '', body, prefer } = {}) {
  const headers = {
    apikey: SUPABASE_KEY,
    Authorization: 'Bearer ' + SUPABASE_KEY,
    'Content-Type': 'application/json'
  };
  if (prefer) headers.Prefer = prefer;
  let res;
  try {
    res = await fetch(`${SUPABASE_URL}/rest/v1/${table}${query}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
  } catch (e) {
    throw new Error('データベースに接続できません: ' + e.message);
  }
  const text = await res.text();
  if (!res.ok) {
    const err = new Error(`database ${res.status}: ${text}`);
    err.pgDuplicate = text.includes('23505') || text.includes('duplicate key');
    throw err;
  }
  return text ? JSON.parse(text) : null;
}

const eq = (v) => 'eq.' + encodeURIComponent(v);

async function getUser(username) {
  const rows = await db('GET', 'app_users', { query: `?username=${eq(username)}&select=*` });
  return rows[0] || null;
}

async function patchUser(username, fields) {
  await db('PATCH', 'app_users', { query: `?username=${eq(username)}`, body: fields, prefer: 'return=minimal' });
}

/* ---------- パスワードとトークン ---------- */
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function hashPassword(pass, saltHex) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(pass, Buffer.from(saltHex, 'hex'), 64, { N: 16384, r: 8, p: 1 },
      (err, key) => (err ? reject(err) : resolve(key.toString('hex'))));
  });
}

function checkPassword(pass, user) {
  return hashPassword(pass, user.salt).then((h) =>
    crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(user.hash, 'hex')));
}

async function issueToken(username) {
  const token = crypto.randomBytes(32).toString('base64url');
  await db('POST', 'app_sessions', {
    body: { token_hash: sha256(token), username },
    prefer: 'return=minimal'
  });
  return token;
}

function bearer(req) {
  const m = /^Bearer\s+(\S+)$/.exec(req.headers.authorization || '');
  return m ? m[1] : null;
}

async function requireUser(req) {
  const token = bearer(req);
  if (!token) throw new HttpError(401, 'ログインが必要です');
  const rows = await db('GET', 'app_sessions', {
    query: `?token_hash=${eq(sha256(token))}&select=username`
  });
  if (!rows[0]) throw new HttpError(401, 'ログインが必要です');
  return rows[0].username;
}

/* ---------- 試行回数の制限（総当たり対策） ---------- */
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

/* ---------- 記録の入出力 ---------- */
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

function sanitizeEntries(list) {
  if (!Array.isArray(list) || list.length > MAX_ENTRIES) {
    throw new HttpError(400, `記録は${MAX_ENTRIES}件までです`);
  }
  return list.map((e) => {
    if (!e || typeof e.id !== 'string' || !e.id || typeof e.text !== 'string' ||
        typeof e.day !== 'string' || !DAY_RE.test(e.day)) {
      throw new HttpError(400, '記録の形式が正しくありません');
    }
    const text = Array.from(e.text.trim()).slice(0, MAX_TEXT).join('');
    if (!text) throw new HttpError(400, '空の記録は保存できません');
    return {
      id: e.id.slice(0, 64),
      day: e.day,
      time: typeof e.time === 'string' && TIME_RE.test(e.time) ? e.time : '',
      text,
      tag: String(e.tag || 'other').slice(0, 20)
    };
  });
}

// 送られた記録を、保存済みの記録と ID で合わせる（送られていない記録は残す）
function mergeLogs(current, deleted, incoming) {
  const tomb = new Set(deleted || []);
  const map = new Map(current.map((e) => [e.id, e]));
  for (const e of incoming) {
    if (tomb.has(e.id)) continue; // 削除済みの記録は戻さない
    map.set(e.id, e);
  }
  if (map.size > MAX_ENTRIES) throw new HttpError(400, `記録は${MAX_ENTRIES}件までです`);
  return [...map.values()].sort((a, b) => (b.day + b.time).localeCompare(a.day + a.time));
}

function withDeleted(deleted, id) {
  const d = (deleted || []).filter((x) => x !== id);
  d.push(id);
  return d.length > MAX_TOMBSTONES ? d.slice(d.length - MAX_TOMBSTONES) : d;
}

/* ---------- 共通ヘッダーと返信 ---------- */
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
    // 保存先（Supabase）に実際につながるかを確認して返す
    let storage = 'ok';
    try {
      await db('GET', 'app_users', { query: '?select=username&limit=1' });
    } catch (e) {
      storage = 'error: ' + String(e.message).slice(0, 200);
    }
    return send(res, 200, { ok: true, storage: 'supabase', storage_check: storage });
  }

  if (req.method === 'POST' && p === '/api/register') {
    if (!allowAttempt(clientIp(req))) throw new HttpError(429, '試行回数が多すぎます。しばらくしてからお試しください');
    const body = await readJson(req);
    const username = String(body.username || '').trim().toLowerCase();
    const pass = String(body.password || '');
    if (!USER_RE.test(username)) throw new HttpError(400, 'ユーザー名は英数字・_ の3〜20文字で入力してください');
    if (pass.length < MIN_PASSWORD || pass.length > MAX_PASSWORD) {
      throw new HttpError(400, `パスワードは${MIN_PASSWORD}〜${MAX_PASSWORD}文字で入力してください`);
    }
    if (await getUser(username)) throw new HttpError(409, 'そのユーザー名は使われています');

    const salt = crypto.randomBytes(16).toString('hex');
    const hash = await hashPassword(pass, salt);
    try {
      await db('POST', 'app_users', {
        body: { username, salt, hash, logs: [], deleted_ids: [] },
        prefer: 'return=minimal'
      });
    } catch (e) {
      if (e.pgDuplicate) throw new HttpError(409, 'そのユーザー名は使われています'); // 同時登録の二重防止
      throw e;
    }
    const token = await issueToken(username);
    return send(res, 201, { token, username });
  }

  if (req.method === 'POST' && p === '/api/login') {
    if (!allowAttempt(clientIp(req))) throw new HttpError(429, '試行回数が多すぎます。しばらくしてからお試しください');
    const body = await readJson(req);
    const username = String(body.username || '').trim().toLowerCase();
    const pass = String(body.password || '');
    const user = USER_RE.test(username) ? await getUser(username) : null;
    const ok = !!user && !!pass && await checkPassword(pass, user);
    if (!ok) throw new HttpError(401, 'ユーザー名かパスワードが違います'); // どちらが違うかは教えない
    const token = await issueToken(username);
    return send(res, 200, { token, username });
  }

  if (req.method === 'POST' && p === '/api/logout') {
    const token = bearer(req);
    if (token) {
      await db('DELETE', 'app_sessions', { query: `?token_hash=${eq(sha256(token))}`, prefer: 'return=minimal' });
    }
    return send(res, 200, { ok: true });
  }

  if (req.method === 'GET' && p === '/api/logs') {
    const username = await requireUser(req);
    const user = await getUser(username);
    if (!user) throw new HttpError(401, 'ログインが必要です');
    return send(res, 200, { entries: user.logs || [] });
  }

  if (req.method === 'PUT' && p === '/api/logs') {
    const username = await requireUser(req);
    const body = await readJson(req);
    const incoming = sanitizeEntries(body.entries);
    const user = await getUser(username);
    if (!user) throw new HttpError(401, 'ログインが必要です');
    const entries = mergeLogs(user.logs || [], user.deleted_ids || [], incoming);
    await patchUser(username, { logs: entries });
    return send(res, 200, { ok: true, count: entries.length, entries });
  }

  if (req.method === 'DELETE' && p === '/api/account') {
    const username = await requireUser(req);
    if (!allowAttempt(clientIp(req))) throw new HttpError(429, '試行回数が多すぎます。しばらくしてからお試しください');
    const body = await readJson(req);
    const pass = String(body.password || '');
    const user = await getUser(username);
    const ok = !!user && !!pass && await checkPassword(pass, user);
    if (!ok) throw new HttpError(403, 'パスワードが違います');
    // セッションは外部キーの連動で一緒に消えます
    await db('DELETE', 'app_users', { query: `?username=${eq(username)}`, prefer: 'return=minimal' });
    return send(res, 200, { ok: true });
  }

  if (req.method === 'DELETE' && p.startsWith('/api/logs/')) {
    const username = await requireUser(req);
    let id;
    try { id = decodeURIComponent(p.slice('/api/logs/'.length)); } catch (_) { id = ''; }
    if (!id || id.length > 64) throw new HttpError(400, 'IDが正しくありません');
    const user = await getUser(username);
    if (!user) throw new HttpError(401, 'ログインが必要です');
    await patchUser(username, {
      logs: (user.logs || []).filter((e) => e.id !== id),
      deleted_ids: withDeleted(user.deleted_ids || [], id)
    });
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
