import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const scryptAsync = promisify(scrypt);
const here = dirname(fileURLToPath(import.meta.url));
const mattercoreRoot = resolve(here, '..');
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '127.0.0.1';
const sessionHours = 8;
const sessionCookie = 'mattercore_session';
const maxBodyBytes = 16 * 1024;
const secureCookie = process.env.NODE_ENV === 'production';
const publicOrigin = process.env.PUBLIC_ORIGIN || `http://localhost:${port}`;
const databasePath = resolve(process.env.DB_PATH || resolve(here, 'mattercore.sqlite'));
const db = new DatabaseSync(databasePath);
const liveStreams = new Set();
const loginAttempts = new Map();

if (secureCookie && !process.env.PUBLIC_ORIGIN) {
  throw new Error('Set PUBLIC_ORIGIN to the HTTPS origin when NODE_ENV=production.');
}

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'customer')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL,
    created_by TEXT,
    paid_at TEXT,
    granted_at TEXT,
    access_expires_at TEXT,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id TEXT,
    subject_id TEXT,
    action TEXT NOT NULL,
    created_at TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}'
  );
  CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_log(created_at DESC);
`);

const loginPage = await readFile(resolve(here, 'login.html'));
const appPage = await readFile(resolve(mattercoreRoot, 'adnan.html'));
const adminPage = await readFile(resolve(mattercoreRoot, 'adnan-admin.html'));

function nowIso() { return new Date().toISOString(); }
function sendJson(res, status, value, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(value));
}
function sendError(res, status, message) { sendJson(res, status, { error: message }); }
function sendHtml(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function redirect(res, path) {
  res.writeHead(303, { Location: path, 'Cache-Control': 'no-store' });
  res.end();
}
function secureHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}
function setSessionCookie(res, token) {
  const secure = secureCookie ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${sessionCookie}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${sessionHours * 3600}${secure}`);
}
function clearSessionCookie(res) {
  const secure = secureCookie ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${sessionCookie}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure}`);
}
function sessionToken(req) {
  const cookie = req.headers.cookie || '';
  const part = cookie.split(';').map(value => value.trim()).find(value => value.startsWith(sessionCookie + '='));
  return part ? decodeURIComponent(part.slice(sessionCookie.length + 1)) : '';
}
function hashToken(token) { return createHash('sha256').update(token).digest('hex'); }
function getSession(req) {
  const token = sessionToken(req);
  if (!token) return null;
  const row = db.prepare(`
    SELECT s.token_hash, s.expires_at AS session_expires_at, u.*
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(hashToken(token));
  if (!row) return null;
  const current = Date.now();
  const sessionExpires = Date.parse(row.session_expires_at);
  const accessExpires = row.access_expires_at ? Date.parse(row.access_expires_at) : 0;
  const hasAccess = row.role === 'admin' || (row.active === 1 && accessExpires >= current);
  if (sessionExpires <= current || !hasAccess) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(row.token_hash);
    return null;
  }
  return {
    id: row.id,
    email: row.email,
    role: row.role,
    active: row.active === 1,
    paidAt: row.paid_at,
    grantedAt: row.granted_at,
    accessExpiresAt: row.access_expires_at,
    sessionExpiresAt: row.session_expires_at,
    tokenHash: row.token_hash
  };
}
function sessionRequired(req, res, role) {
  const session = getSession(req);
  if (!session) {
    sendError(res, 401, 'Sign in is required.');
    return null;
  }
  if (role && session.role !== role) {
    sendError(res, 403, 'Administrator access is required.');
    return null;
  }
  return session;
}
function originAllowed(req) {
  return req.headers.origin === publicOrigin;
}
function requireSameOrigin(req, res) {
  if (originAllowed(req)) return true;
  sendError(res, 403, 'Request origin is not allowed.');
  return false;
}
async function readJson(req) {
  if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
    const error = new Error('Content-Type must be application/json.');
    error.status = 415;
    throw error;
  }
  const chunks = [];
  let length = 0;
  for await (const chunk of req) {
    length += chunk.length;
    if (length > maxBodyBytes) {
      const error = new Error('Request body is too large.');
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('Expected a JSON object.');
    return body;
  } catch (error) {
    const invalid = new Error('Request body must be valid JSON.');
    invalid.status = 400;
    throw invalid;
  }
}
function validateEmail(value) {
  const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    const error = new Error('Enter a valid email address.');
    error.status = 400;
    throw error;
  }
  return email;
}
function validatePassword(value) {
  if (typeof value !== 'string' || value.length < 12 || value.length > 256) {
    const error = new Error('Password must be 12–256 characters.');
    error.status = 400;
    throw error;
  }
  return value;
}
async function derivePassword(password, salt) {
  return scryptAsync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}
async function makePassword(password) {
  const salt = randomBytes(16);
  const key = await derivePassword(password, salt);
  return { salt: salt.toString('hex'), hash: Buffer.from(key).toString('hex') };
}
async function passwordMatches(password, saltHex, hashHex) {
  const key = Buffer.from(await derivePassword(password, Buffer.from(saltHex, 'hex')));
  const expected = Buffer.from(hashHex, 'hex');
  return expected.length === key.length && timingSafeEqual(expected, key);
}
function parsePaidAt(value) {
  if (value === undefined || value === null || value === '') return new Date();
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) {
    const error = new Error('Paid-at time must use YYYY-MM-DDTHH:mm in UTC.');
    error.status = 400;
    throw error;
  }
  const date = new Date(value + ':00.000Z');
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 16) !== value) {
    const error = new Error('Paid-at time is invalid.');
    error.status = 400;
    throw error;
  }
  if (date.getTime() > Date.now()) {
    const error = new Error('Paid-at time cannot be in the future.');
    error.status = 400;
    throw error;
  }
  return date;
}
function accessExpiry(paidAt) {
  const day = new Date(Date.UTC(paidAt.getUTCFullYear(), paidAt.getUTCMonth(), paidAt.getUTCDate()));
  let counted = 0;
  while (counted < 7) {
    const weekday = day.getUTCDay();
    if (weekday !== 0 && weekday !== 6) counted += 1;
    if (counted < 7) day.setUTCDate(day.getUTCDate() + 1);
  }
  day.setUTCHours(23, 59, 59, 999);
  return day.toISOString();
}
function accessStatus(user, at = Date.now()) {
  if (!user.active) return 'revoked';
  if (!user.access_expires_at) return 'not granted';
  return Date.parse(user.access_expires_at) >= at ? 'active' : 'expired';
}
function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    active: user.active === 1,
    status: accessStatus(user),
    createdAt: user.created_at,
    paidAt: user.paid_at,
    grantedAt: user.granted_at,
    accessExpiresAt: user.access_expires_at,
    updatedAt: user.updated_at
  };
}
function adminCount() {
  return db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'admin'").get().count;
}
function recordAudit(actorId, subjectId, action, at, details = {}) {
  db.prepare('INSERT INTO audit_log(actor_id, subject_id, action, created_at, details_json) VALUES (?, ?, ?, ?, ?)')
    .run(actorId, subjectId, action, at, JSON.stringify(details));
}
function emit(res, event, data) {
  if (!res.destroyed && !res.writableEnded) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}
function broadcastAccessChange(userId, action) {
  for (const stream of liveStreams) {
    if (stream.role === 'admin') emit(stream.res, 'update', { action, userId });
    else if (stream.userId === userId) emit(stream.res, 'access_update', { action });
  }
}
function beginStream(req, res, session, adminOnly = false) {
  if (adminOnly && session.role !== 'admin') {
    sendError(res, 403, 'Administrator access is required.');
    return;
  }
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no'
  });
  res.write(': connected\n\n');
  const stream = { res, userId: session.id, role: session.role };
  const heartbeat = setInterval(() => emit(res, 'ping', { at: nowIso() }), 25000);
  const remaining = Math.max(1000, Date.parse(session.sessionExpiresAt) - Date.now());
  const expiration = setTimeout(() => {
    emit(res, 'session_expired', {});
    res.end();
  }, Math.min(remaining, 2147480000));
  liveStreams.add(stream);
  req.on('close', () => {
    clearInterval(heartbeat);
    clearTimeout(expiration);
    liveStreams.delete(stream);
  });
}
function accountById(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}
function listUsers() {
  return db.prepare("SELECT * FROM users WHERE role = 'customer' ORDER BY created_at DESC").all().map(publicUser);
}
function auditRows() {
  return db.prepare(`
    SELECT a.id, a.action, a.created_at AS createdAt, a.details_json AS detailsJson,
           actor.email AS actorEmail, subject.email AS subjectEmail
    FROM audit_log a
    LEFT JOIN users actor ON actor.id = a.actor_id
    LEFT JOIN users subject ON subject.id = a.subject_id
    ORDER BY a.id DESC LIMIT 100
  `).all().map(row => ({
    id: row.id,
    action: row.action,
    createdAt: row.createdAt,
    actorEmail: row.actorEmail || 'system',
    subjectEmail: row.subjectEmail || '(deleted account)',
    details: JSON.parse(row.detailsJson)
  }));
}
function validLoginAttempt(key) {
  const item = loginAttempts.get(key);
  if (!item || Date.now() - item.startedAt >= 15 * 60 * 1000) {
    loginAttempts.set(key, { startedAt: Date.now(), count: 0 });
    return true;
  }
  return item.count < 8;
}
function failLoginAttempt(key) {
  const item = loginAttempts.get(key) || { startedAt: Date.now(), count: 0 };
  item.count += 1;
  loginAttempts.set(key, item);
}
function userSessionPayload(session) {
  return {
    id: session.id,
    email: session.email,
    role: session.role,
    paidAt: session.paidAt,
    grantedAt: session.grantedAt,
    accessExpiresAt: session.accessExpiresAt,
    sessionExpiresAt: session.sessionExpiresAt,
    serverTime: nowIso()
  };
}
function startSession(res, user) {
  const token = randomBytes(32).toString('base64url');
  const created = new Date();
  const expires = new Date(created.getTime() + sessionHours * 60 * 60 * 1000);
  const tokenHash = hashToken(token);
  db.prepare('INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .run(tokenHash, user.id, created.toISOString(), expires.toISOString());
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(created.toISOString(), user.id);
  setSessionCookie(res, token);
  return {
    id: user.id,
    email: user.email,
    role: user.role,
    paidAt: user.paid_at,
    grantedAt: user.granted_at,
    accessExpiresAt: user.access_expires_at,
    sessionExpiresAt: expires.toISOString(),
    serverTime: created.toISOString()
  };
}
function transaction(fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
function createCustomer(actor, email, password, paidAt) {
  const id = randomBytes(16).toString('hex');
  const timestamp = nowIso();
  const expiresAt = accessExpiry(paidAt);
  const credentials = password;
  const paidTimestamp = paidAt.toISOString();
  const record = {
    id,
    email,
    passwordHash: credentials.hash,
    passwordSalt: credentials.salt,
    role: 'customer',
    active: 1,
    createdAt: timestamp,
    createdBy: actor.id,
    paidAt: paidTimestamp,
    grantedAt: timestamp,
    accessExpiresAt: expiresAt,
    updatedAt: timestamp
  };
  transaction(() => {
    db.prepare(`INSERT INTO users(id,email,password_hash,password_salt,role,active,created_at,created_by,paid_at,granted_at,access_expires_at,updated_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(record.id, record.email, record.passwordHash, record.passwordSalt, record.role, record.active,
        record.createdAt, record.createdBy, record.paidAt, record.grantedAt, record.accessExpiresAt, record.updatedAt);
    recordAudit(actor.id, id, 'customer_created', timestamp, {});
    recordAudit(actor.id, id, 'access_granted', timestamp, { paidAt: paidTimestamp, expiresAt });
  });
  return publicUser(accountById(id));
}
function grantAccess(actor, user, paidAt) {
  if (!user || user.role !== 'customer') {
    const error = new Error('Customer account was not found.');
    error.status = 404;
    throw error;
  }
  const timestamp = nowIso();
  const paidTimestamp = paidAt.toISOString();
  const expiresAt = accessExpiry(paidAt);
  transaction(() => {
    db.prepare('UPDATE users SET active = 1, paid_at = ?, granted_at = ?, access_expires_at = ?, updated_at = ? WHERE id = ?')
      .run(paidTimestamp, timestamp, expiresAt, timestamp, user.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
    recordAudit(actor.id, user.id, 'access_granted', timestamp, { paidAt: paidTimestamp, expiresAt });
  });
  broadcastAccessChange(user.id, 'access_granted');
  return publicUser(accountById(user.id));
}
function revokeAccess(actor, user) {
  if (!user || user.role !== 'customer') {
    const error = new Error('Customer account was not found.');
    error.status = 404;
    throw error;
  }
  const timestamp = nowIso();
  transaction(() => {
    db.prepare('UPDATE users SET active = 0, updated_at = ? WHERE id = ?').run(timestamp, user.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
    recordAudit(actor.id, user.id, 'access_revoked', timestamp, {});
  });
  broadcastAccessChange(user.id, 'access_revoked');
  return publicUser(accountById(user.id));
}
async function handleApi(req, res, url) {
  const { pathname } = url;
  if (pathname === '/api/bootstrap' && req.method === 'GET') {
    sendJson(res, 200, { adminSetupRequired: adminCount() === 0, businessTimeZone: 'UTC', businessDays: 7 });
    return;
  }
  if ((pathname === '/api/setup-admin' || pathname === '/api/login' || pathname === '/api/logout' ||
       pathname.startsWith('/api/admin/')) && req.method !== 'GET' && !requireSameOrigin(req, res)) return;

  if (pathname === '/api/setup-admin' && req.method === 'POST') {
    if (adminCount() !== 0) { sendError(res, 409, 'Administrator setup has already been completed.'); return; }
    const body = await readJson(req);
    const email = validateEmail(body.email);
    const password = validatePassword(body.password);
    const credentials = await makePassword(password);
    const id = randomBytes(16).toString('hex');
    const timestamp = nowIso();
    transaction(() => {
      if (adminCount() !== 0) {
        const error = new Error('Administrator setup has already been completed.');
        error.status = 409;
        throw error;
      }
      db.prepare(`INSERT INTO users(id,email,password_hash,password_salt,role,active,created_at,updated_at)
        VALUES(?,?,?,?, 'admin', 1, ?, ?)`)
        .run(id, email, credentials.hash, credentials.salt, timestamp, timestamp);
      recordAudit(id, id, 'admin_bootstrapped', timestamp, {});
    });
    const user = accountById(id);
    sendJson(res, 201, { user: startSession(res, user) });
    return;
  }
  if (pathname === '/api/login' && req.method === 'POST') {
    const body = await readJson(req);
    const email = validateEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const key = `${req.socket.remoteAddress || 'unknown'}:${email}`;
    if (!validLoginAttempt(key)) { sendError(res, 429, 'Too many sign-in attempts. Try again in 15 minutes.'); return; }
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    let matches = false;
    if (user && password.length <= 256) matches = await passwordMatches(password, user.password_salt, user.password_hash);
    else await derivePassword(password.slice(0, 256), Buffer.alloc(16));
    const allowed = user && user.active === 1 &&
      (user.role === 'admin' || (user.access_expires_at && Date.parse(user.access_expires_at) >= Date.now()));
    if (!matches || !allowed) {
      failLoginAttempt(key);
      sendError(res, 401, 'Email or password is incorrect, or access has expired.');
      return;
    }
    loginAttempts.delete(key);
    sendJson(res, 200, { user: startSession(res, user) });
    return;
  }
  if (pathname === '/api/logout' && req.method === 'POST') {
    const token = sessionToken(req);
    if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
    clearSessionCookie(res);
    sendJson(res, 200, { ok: true });
    return;
  }
  if (pathname === '/api/me' && req.method === 'GET') {
    const session = sessionRequired(req, res);
    if (session) sendJson(res, 200, { user: userSessionPayload(session) });
    return;
  }
  if (pathname === '/api/events' && req.method === 'GET') {
    const session = sessionRequired(req, res);
    if (session) beginStream(req, res, session);
    return;
  }
  if (pathname === '/api/admin/events' && req.method === 'GET') {
    const session = sessionRequired(req, res, 'admin');
    if (session) beginStream(req, res, session, true);
    return;
  }
  if (pathname === '/api/admin/users' && req.method === 'GET') {
    const session = sessionRequired(req, res, 'admin');
    if (session) sendJson(res, 200, { users: listUsers() });
    return;
  }
  if (pathname === '/api/admin/audit' && req.method === 'GET') {
    const session = sessionRequired(req, res, 'admin');
    if (session) sendJson(res, 200, { events: auditRows() });
    return;
  }
  if (pathname === '/api/admin/users' && req.method === 'POST') {
    const session = sessionRequired(req, res, 'admin');
    if (!session) return;
    const body = await readJson(req);
    const email = validateEmail(body.email);
    const password = validatePassword(body.password);
    const paidAt = parsePaidAt(body.paidAt);
    const credentials = await makePassword(password);
    try {
      const user = createCustomer(session, email, credentials, paidAt);
      broadcastAccessChange(user.id, 'customer_created');
      sendJson(res, 201, { user });
    } catch (error) {
      if (String(error.message).includes('UNIQUE constraint failed')) { sendError(res, 409, 'An account with that email already exists.'); return; }
      throw error;
    }
    return;
  }
  const action = pathname.match(/^\/api\/admin\/users\/([a-f0-9]+)\/(grant|revoke)$/);
  if (action && req.method === 'POST') {
    const session = sessionRequired(req, res, 'admin');
    if (!session) return;
    const user = accountById(action[1]);
    if (action[2] === 'revoke') {
      sendJson(res, 200, { user: revokeAccess(session, user) });
      return;
    }
    const body = await readJson(req);
    sendJson(res, 200, { user: grantAccess(session, user, parsePaidAt(body.paidAt)) });
    return;
  }
  sendError(res, 404, 'API endpoint not found.');
}
function sendLoginPage(res, reason) {
  const body = reason ? loginPage.toString('utf8').replace('</head>', `<script>window.loginReason=${JSON.stringify(reason)}</script></head>`) : loginPage;
  sendHtml(res, 200, body);
}
async function handle(req, res) {
  secureHeaders(res);
  const url = new URL(req.url, publicOrigin);
  if (url.pathname.startsWith('/api/')) {
    await handleApi(req, res, url);
    return;
  }
  if ((url.pathname === '/' || url.pathname === '/login.html') && req.method === 'GET') {
    const session = getSession(req);
    if (session) redirect(res, session.role === 'admin' ? '/adnan-admin.html' : '/adnan.html');
    else sendLoginPage(res, url.searchParams.get('reason'));
    return;
  }
  if (url.pathname === '/adnan-admin.html' && req.method === 'GET') {
    if (adminCount() === 0) { sendHtml(res, 200, adminPage); return; }
    const session = getSession(req);
    if (!session || session.role !== 'admin') { redirect(res, '/'); return; }
    sendHtml(res, 200, adminPage);
    return;
  }
  if (url.pathname === '/adnan.html' && req.method === 'GET') {
    const session = getSession(req);
    if (!session) { redirect(res, '/?reason=signin'); return; }
    sendHtml(res, 200, appPage);
    return;
  }
  if (url.pathname === '/health' && req.method === 'GET') {
    sendJson(res, 200, { ok: true, time: nowIso() });
    return;
  }
  sendError(res, 404, 'Not found.');
}

const server = createServer((req, res) => {
  handle(req, res).catch(error => {
    console.error('Request failed:', error);
    if (res.headersSent) { res.end(); return; }
    sendError(res, error.status || 500, error.status ? error.message : 'The request could not be completed.');
  });
});
server.listen(port, host, () => {
  console.log(`MATTER CORE backend listening at ${publicOrigin}`);
  console.log(`SQLite database: ${databasePath}`);
  console.log('Business timezone: UTC; access expires at 23:59:59.999 UTC on business day 7.');
});
