// ============================================================
// Project X Twitter – 0 závislostí (jen Node.js built-in)
// Realtime přes SSE, data v data.json, hesla přes scrypt
// ============================================================
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');
const UPLOADS = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS)) fs.mkdirSync(UPLOADS);

// ---------------- DB ----------------
const emptyDB = () => ({
  users: [], posts: [], likes: [], comments: [], follows: [],
  bookmarks: [], notifications: [], messages: [], reports: [],
  sessions: {},
  counters: { user: 1, post: 1, comment: 1, notification: 1, message: 1, report: 1 }
});
let db;
try { db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
catch { db = emptyDB(); saveDB(); }
function saveDB() {
  try { fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2)); }
  catch (e) { console.error('saveDB error', e); }
}
function nextId(kind) { return db.counters[kind]++; }

// ---------------- HESLA ----------------
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return salt + ':' + hash;
}
function verifyPassword(pw, stored) {
  try {
    const [salt, hash] = stored.split(':');
    const test = crypto.scryptSync(pw, salt, 64).toString('hex');
    return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(test, 'hex'));
  } catch { return false; }
}

// ---------------- SESSIONS / COOKIES ----------------
function parseCookies(req) {
  const out = {};
  const c = req.headers.cookie || '';
  c.split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function getUserId(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  const uid = db.sessions[token];
  if (!uid) return null;
  const u = db.users.find(x => x.id === uid);
  if (!u || u.isBlocked) return null;
  return uid;
}
function createSession(userId) {
  const token = crypto.randomBytes(24).toString('hex');
  db.sessions[token] = userId;
  saveDB();
  return token;
}
function sessionCookie(token) {
  return `sid=${token}; HttpOnly; Path=/; Max-Age=${60 * 60 * 24 * 7}; SameSite=Lax`;
}

// ---------------- SSE ----------------
const sseClients = new Map(); // userId -> Set(res)
function sseSend(userId, event, data) {
  const set = sseClients.get(userId);
  if (!set) return;
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of set) { try { res.write(payload); } catch {} }
}
function sseBroadcast(event, data) {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const set of sseClients.values())
    for (const res of set) { try { res.write(payload); } catch {} }
}

// ---------------- HELPERS ----------------
function publicUser(id) {
  const u = db.users.find(x => x.id === id);
  if (!u) return null;
  return { id: u.id, username: u.username, display_name: u.displayName, avatar: u.avatar };
}
function enrichPost(p, viewerId) {
  if (!p) return null;
  const author = publicUser(p.userId);
  const likes = db.likes.filter(l => l.postId === p.id).length;
  const comments = db.comments.filter(c => c.postId === p.id).length;
  const reposts = db.posts.filter(x => x.parentId === p.id && x.type === 'repost').length;
  const out = {
    id: p.id, content: p.content, media: p.media || [],
    type: p.type, parent_id: p.parentId, created_at: p.createdAt,
    user_id: p.userId, username: author?.username, display_name: author?.display_name,
    avatar: author?.avatar, likes_count: likes, comments_count: comments, reposts_count: reposts,
    liked: viewerId ? db.likes.some(l => l.userId === viewerId && l.postId === p.id) : false,
    bookmarked: viewerId ? db.bookmarks.some(b => b.userId === viewerId && b.postId === p.id) : false,
    reposted: viewerId ? db.posts.some(x => x.userId === viewerId && x.parentId === p.id && x.type === 'repost') : false
  };
  if (p.type === 'repost' && p.parentId) {
    const orig = db.posts.find(x => x.id === p.parentId);
    if (orig) out.original = enrichPost(orig, viewerId);
  }
  return out;
}
function notify(userId, actorId, type, postId = null) {
  if (userId === actorId) return;
  const id = nextId('notification');
  const n = { id, userId, actorId, type, postId, read: false, createdAt: new Date().toISOString() };
  db.notifications.push(n);
  saveDB();
  const actor = publicUser(actorId);
  sseSend(userId, 'notification', {
    ...n, actor_username: actor?.username, actor_display_name: actor?.display_name, actor_avatar: actor?.avatar
  });
}
function saveDataUrl(dataUrl) {
  const m = String(dataUrl || '').match(/^data:([^;]+);base64,(.+)$/);
  if (!m) return null;
  const mime = m[1];
  const buf = Buffer.from(m[2], 'base64');
  const ext = mime.includes('png') ? 'png'
    : mime.includes('jpeg') ? 'jpg'
    : mime.includes('gif') ? 'gif'
    : mime.includes('webp') ? 'webp'
    : mime.includes('mp4') ? 'mp4'
    : mime.includes('webm') ? 'webm'
    : 'bin';
  const name = crypto.randomBytes(16).toString('hex') + '.' + ext;
  fs.writeFileSync(path.join(UPLOADS, name), buf);
  return '/uploads/' + name;
}

// ---------------- HTTP HELPERS ----------------
function send(res, status, data, headers = {}) {
  const body = typeof data === 'string' ? data : JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => data += c);
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}
function getPath(url) { return new URL(url, 'http://x').pathname; }
function getQuery(url) { return new URL(url, 'http://x').searchParams; }

// ---------------- ROUTER ----------------
const routes = [];
function route(method, pattern, handler) {
  routes.push({ method, parts: pattern.split('/').filter(Boolean), handler });
}
function match(req, pathname) {
  const parts = pathname.split('/').filter(Boolean);
  for (const r of routes) {
    if (r.method !== req.method) continue;
    if (r.parts.length !== parts.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < parts.length; i++) {
      if (r.parts[i].startsWith(':')) params[r.parts[i].slice(1)] = parts[i];
      else if (r.parts[i] !== parts[i]) { ok = false; break; }
    }
    if (ok) return { handler: r.handler, params };
  }
  return null;
}

// ============================================================
// AUTH
// ============================================================
route('POST', '/api/register', async (req, res) => {
  const b = JSON.parse(await readBody(req) || '{}');
  const { username, email, password } = b;
  if (!username || !email || !password) return send(res, 400, { error: 'Vyplň všechna pole' });
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return send(res, 400, { error: 'Uživatelské jméno: 3–20 znaků (písmena, čísla, _)' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return send(res, 400, { error: 'Neplatný e-mail' });
  if (password.length < 6) return send(res, 400, { error: 'Heslo musí mít alespoň 6 znaků' });
  if (db.users.some(u => u.username === username || u.email === email.toLowerCase()))
    return send(res, 400, { error: 'Uživatelské jméno nebo e-mail je obsazený' });

  const id = nextId('user');
  const isFirst = db.users.length === 0;
  db.users.push({
    id, username, email: email.toLowerCase(),
    password: hashPassword(password), displayName: username,
    bio: '', avatar: null, isAdmin: isFirst, isBlocked: false,
    createdAt: new Date().toISOString()
  });
  saveDB();
  const token = createSession(id);
  send(res, 200, { id, username }, { 'Set-Cookie': sessionCookie(token) });
});

route('POST', '/api/login', async (req, res) => {
  const b = JSON.parse(await readBody(req) || '{}');
  const { email, password } = b;
  if (!email || !password) return send(res, 400, { error: 'Vyplň e-mail a heslo' });
  const u = db.users.find(x => x.email === email.toLowerCase());
  if (!u || !verifyPassword(password, u.password)) return send(res, 400, { error: 'Nesprávné přihlašovací údaje' });
  if (u.isBlocked) return send(res, 403, { error: 'Účet je blokován' });
  const token = createSession(u.id);
  send(res, 200, { id: u.id, username: u.username }, { 'Set-Cookie': sessionCookie(token) });
});

route('POST', '/api/logout', (req, res) => {
  const token = parseCookies(req).sid;
  if (token && db.sessions[token]) { delete db.sessions[token]; saveDB(); }
  send(res, 200, { ok: true }, { 'Set-Cookie': 'sid=; Path=/; Max-Age=0' });
});

route('GET', '/api/me', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 200, { user: null });
  const u = db.users.find(x => x.id === uid);
  send(res, 200, {
    user: { id: u.id, username: u.username, display_name: u.displayName, bio: u.bio,
            avatar: u.avatar, is_admin: u.isAdmin, email: u.email }
  });
});

route('POST', '/api/forgot-password', async (req, res) => {
  const b = JSON.parse(await readBody(req) || '{}');
  const u = db.users.find(x => x.email === (b.email || '').toLowerCase());
  if (!u) return send(res, 200, { message: 'Pokud e-mail existuje, poslali jsme odkaz.' });
  const token = crypto.randomBytes(32).toString('hex');
  u.resetToken = token;
  u.resetExpires = Date.now() + 1000 * 60 * 30;
  saveDB();
  send(res, 200, { token, message: 'Demo: token v odpovědi (v produkci e-mailem)' });
});

route('POST', '/api/reset-password', async (req, res) => {
  const b = JSON.parse(await readBody(req) || '{}');
  const { token, password } = b;
  if (!token || !password || password.length < 6) return send(res, 400, { error: 'Neplatné údaje' });
  const u = db.users.find(x => x.resetToken === token && x.resetExpires > Date.now());
  if (!u) return send(res, 400, { error: 'Neplatný nebo expirovaný token' });
  u.password = hashPassword(password);
  u.resetToken = null; u.resetExpires = null;
  saveDB();
  send(res, 200, { ok: true });
});

// ============================================================
// POSTS
// ============================================================
route('GET', '/api/posts', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const q = getQuery(req.url);
  const username = q.get('username');
  let list = db.posts.filter(p => p.type !== 'reply');
  if (username) {
    const u = db.users.find(x => x.username === username);
    if (!u) return send(res, 404, { error: 'Uživatel neexistuje' });
    list = list.filter(p => p.userId === u.id);
  }
  list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  list = list.slice(0, 100);
  send(res, 200, { posts: list.map(p => enrichPost(p, uid)) });
});

route('GET', '/api/posts/:id', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const p = db.posts.find(x => x.id === parseInt(params.id));
  if (!p) return send(res, 404, { error: 'Nenalezeno' });
  send(res, 200, { post: enrichPost(p, uid) });
});

route('POST', '/api/posts', async (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const b = JSON.parse(await readBody(req) || '{}');
  const content = String(b.content || '').trim();
  const mediaArr = Array.isArray(b.media) ? b.media : [];
  if (!content && mediaArr.length === 0) return send(res, 400, { error: 'Prázdný příspěvek' });
  if (content.length > 280) return send(res, 400, { error: 'Max 280 znaků' });

  const savedUrls = [];
  for (const m of mediaArr) {
    const url = saveDataUrl(m);
    if (url) savedUrls.push(url);
  }
  const id = nextId('post');
  const p = {
    id, userId: uid, content, media: savedUrls,
    parentId: b.parent_id || null,
    type: b.type === 'repost' ? 'repost' : (b.parent_id ? 'reply' : 'post'),
    createdAt: new Date().toISOString()
  };
  db.posts.push(p); saveDB();

  if (p.type === 'reply' && p.parentId) {
    const orig = db.posts.find(x => x.id === p.parentId);
    if (orig) notify(orig.userId, uid, 'reply', p.id);
  } else if (p.type === 'repost' && p.parentId) {
    const orig = db.posts.find(x => x.id === p.parentId);
    if (orig) notify(orig.userId, uid, 'repost', p.parentId);
  }
  const enriched = enrichPost(p, uid);
  sseBroadcast('post', enriched);
  send(res, 200, { post: enriched });
});

route('DELETE', '/api/posts/:id', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const id = parseInt(params.id);
  const p = db.posts.find(x => x.id === id);
  if (!p) return send(res, 404, { error: 'Nenalezeno' });
  const me = db.users.find(x => x.id === uid);
  if (p.userId !== uid && !me.isAdmin) return send(res, 403, { error: 'Nemáš oprávnění' });
  if (p.media) p.media.forEach(url => {
    const fp = path.join(__dirname, url);
    if (fs.existsSync(fp)) fs.unlinkSync(fp);
  });
  db.posts = db.posts.filter(x => x.id !== id && x.parentId !== id);
  db.likes = db.likes.filter(l => l.postId !== id);
  db.comments = db.comments.filter(c => c.postId !== id);
  db.bookmarks = db.bookmarks.filter(b => b.postId !== id);
  saveDB();
  sseBroadcast('post_deleted', { id });
  send(res, 200, { ok: true });
});

route('POST', '/api/posts/:id/like', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const postId = parseInt(params.id);
  const p = db.posts.find(x => x.id === postId);
  if (!p) return send(res, 404, { error: 'Nenalezeno' });
  const ex = db.likes.find(l => l.userId === uid && l.postId === postId);
  if (ex) db.likes = db.likes.filter(l => !(l.userId === uid && l.postId === postId));
  else {
    db.likes.push({ userId: uid, postId });
    notify(p.userId, uid, 'like', postId);
  }
  saveDB();
  const likes_count = db.likes.filter(l => l.postId === postId).length;
  sseBroadcast('post_like', { id: postId, likes_count, liked_by: uid, liked: !ex });
  send(res, 200, { liked: !ex, likes_count });
});

route('POST', '/api/posts/:id/bookmark', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const postId = parseInt(params.id);
  const ex = db.bookmarks.find(b => b.userId === uid && b.postId === postId);
  if (ex) db.bookmarks = db.bookmarks.filter(b => !(b.userId === uid && b.postId === postId));
  else db.bookmarks.push({ userId: uid, postId });
  saveDB();
  send(res, 200, { bookmarked: !ex });
});

route('POST', '/api/posts/:id/repost', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const postId = parseInt(params.id);
  const orig = db.posts.find(x => x.id === postId);
  if (!orig) return send(res, 404, { error: 'Nenalezeno' });
  const ex = db.posts.find(x => x.userId === uid && x.parentId === postId && x.type === 'repost');
  if (ex) {
    db.posts = db.posts.filter(x => x.id !== ex.id);
    saveDB();
    sseBroadcast('post_deleted', { id: ex.id });
    return send(res, 200, { reposted: false });
  }
  const id = nextId('post');
  const p = { id, userId: uid, content: '', media: [], parentId: postId, type: 'repost', createdAt: new Date().toISOString() };
  db.posts.push(p); saveDB();
  notify(orig.userId, uid, 'repost', postId);
  const enriched = enrichPost(p, uid);
  sseBroadcast('post', enriched);
  send(res, 200, { reposted: true, post: enriched });
});

route('GET', '/api/posts/:id/comments', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const list = db.comments.filter(c => c.postId === parseInt(params.id))
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
    .map(c => {
      const u = publicUser(c.userId);
      return { ...c, username: u?.username, display_name: u?.display_name, avatar: u?.avatar };
    });
  send(res, 200, { comments: list });
});

route('POST', '/api/posts/:id/comments', async (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const b = JSON.parse(await readBody(req) || '{}');
  const content = String(b.content || '').trim();
  if (!content) return send(res, 400, { error: 'Prázdný komentář' });
  const postId = parseInt(params.id);
  const p = db.posts.find(x => x.id === postId);
  if (!p) return send(res, 404, { error: 'Nenalezeno' });
  const c = { id: nextId('comment'), userId: uid, postId, content, createdAt: new Date().toISOString() };
  db.comments.push(c); saveDB();
  notify(p.userId, uid, 'comment', postId);
  const u = publicUser(uid);
  const enriched = { ...c, username: u?.username, display_name: u?.display_name, avatar: u?.avatar };
  sseBroadcast('comment', { postId, comment: enriched });
  send(res, 200, { comment: enriched });
});

route('POST', '/api/posts/:id/report', async (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const b = JSON.parse(await readBody(req) || '{}');
  db.reports.push({
    id: nextId('report'), reporterId: uid, postId: parseInt(params.id),
    reason: b.reason || '', status: 'pending', createdAt: new Date().toISOString()
  });
  saveDB();
  send(res, 200, { ok: true });
});

// ============================================================
// USERS
// ============================================================
route('GET', '/api/users/suggestions', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const following = new Set(db.follows.filter(f => f.followerId === uid).map(f => f.followingId));
  const users = db.users
    .filter(u => u.id !== uid && !u.isBlocked && !following.has(u.id))
    .sort(() => Math.random() - 0.5)
    .slice(0, 5)
    .map(u => publicUser(u.id));
  send(res, 200, { users });
});

route('GET', '/api/users/:username', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const u = db.users.find(x => x.username === params.username);
  if (!u) return send(res, 404, { error: 'Uživatel neexistuje' });
  send(res, 200, {
    user: {
      id: u.id, username: u.username, display_name: u.displayName,
      bio: u.bio, avatar: u.avatar, is_admin: u.isAdmin, created_at: u.createdAt,
      followers: db.follows.filter(f => f.followingId === u.id).length,
      following: db.follows.filter(f => f.followerId === u.id).length,
      posts_count: db.posts.filter(p => p.userId === u.id).length,
      is_following: db.follows.some(f => f.followerId === uid && f.followingId === u.id),
      is_me: u.id === uid
    }
  });
});

route('POST', '/api/users/:id/follow', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const target = parseInt(params.id);
  if (target === uid) return send(res, 400, { error: 'Nemůžeš sledovat sám sebe' });
  if (!db.users.find(x => x.id === target)) return send(res, 404, { error: 'Nenalezeno' });
  const ex = db.follows.find(f => f.followerId === uid && f.followingId === target);
  if (ex) {
    db.follows = db.follows.filter(f => !(f.followerId === uid && f.followingId === target));
    saveDB();
    return send(res, 200, { following: false });
  }
  db.follows.push({ followerId: uid, followingId: target });
  saveDB();
  notify(target, uid, 'follow');
  send(res, 200, { following: true });
});

route('PATCH', '/api/users/me', async (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const b = JSON.parse(await readBody(req) || '{}');
  const u = db.users.find(x => x.id === uid);
  if (b.display_name != null) u.displayName = String(b.display_name).trim() || u.username;
  if (b.bio != null) u.bio = String(b.bio).slice(0, 160);
  if (b.avatar != null) u.avatar = b.avatar || null;
  saveDB();
  sseBroadcast('user_updated', { id: u.id, username: u.username, display_name: u.displayName, avatar: u.avatar });
  send(res, 200, {
    user: { id: u.id, username: u.username, display_name: u.displayName, bio: u.bio,
            avatar: u.avatar, is_admin: u.isAdmin, email: u.email }
  });
});

route('POST', '/api/users/me/password', async (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const b = JSON.parse(await readBody(req) || '{}');
  const u = db.users.find(x => x.id === uid);
  if (!verifyPassword(b.old_password || '', u.password)) return send(res, 400, { error: 'Staré heslo nesouhlasí' });
  if (!b.new_password || b.new_password.length < 6) return send(res, 400, { error: 'Nové heslo musí mít alespoň 6 znaků' });
  u.password = hashPassword(b.new_password);
  saveDB();
  send(res, 200, { ok: true });
});

// ============================================================
// SEARCH / TRENDS
// ============================================================
route('GET', '/api/search', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const q = getQuery(req.url).get('q') || '';
  if (!q.trim()) return send(res, 200, { users: [], posts: [] });
  const lq = q.toLowerCase();
  const users = db.users.filter(u => u.username.toLowerCase().includes(lq) || (u.displayName || '').toLowerCase().includes(lq))
    .slice(0, 20).map(u => publicUser(u.id));
  const posts = db.posts.filter(p => p.type !== 'reply' && (p.content || '').toLowerCase().includes(lq))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .slice(0, 30).map(p => enrichPost(p, uid));
  send(res, 200, { users, posts });
});

route('GET', '/api/trends', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const since = Date.now() - 1000 * 60 * 60 * 24 * 7;
  const counts = {};
  for (const p of db.posts) {
    if (new Date(p.createdAt).getTime() < since) continue;
    const tags = (p.content || '').match(/#[\p{L}\p{N}_]+/gu) || [];
    for (const t of tags) { const k = t.toLowerCase(); counts[k] = (counts[k] || 0) + 1; }
  }
  const trends = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 10)
    .map(([tag, count]) => ({ tag, count }));
  send(res, 200, { trends });
});

// ============================================================
// NOTIFICATIONS
// ============================================================
route('GET', '/api/notifications', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const list = db.notifications.filter(n => n.userId === uid)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 100)
    .map(n => {
      const a = publicUser(n.actorId);
      return { ...n, actor_username: a?.username, actor_display_name: a?.display_name, actor_avatar: a?.avatar };
    });
  send(res, 200, { notifications: list });
});
route('POST', '/api/notifications/read', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  db.notifications.forEach(n => { if (n.userId === uid) n.read = true; });
  saveDB();
  send(res, 200, { ok: true });
});

// ============================================================
// MESSAGES
// ============================================================
route('GET', '/api/conversations', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const others = new Set();
  for (const m of db.messages) {
    if (m.senderId === uid) others.add(m.receiverId);
    else if (m.receiverId === uid) others.add(m.senderId);
  }
  const list = [...others].map(otherId => {
    const u = publicUser(otherId);
    if (!u) return null;
    const msgs = db.messages.filter(m => (m.senderId === uid && m.receiverId === otherId) || (m.senderId === otherId && m.receiverId === uid))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
    const last = msgs[msgs.length - 1];
    const unread = msgs.filter(m => m.receiverId === uid && !m.read).length;
    return { user: u, last, unread };
  }).filter(Boolean);
  list.sort((a, b) => (b.last?.createdAt || '').localeCompare(a.last?.createdAt || ''));
  send(res, 200, { conversations: list });
});

route('GET', '/api/messages/:userId', (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const other = parseInt(params.userId);
  const list = db.messages.filter(m => (m.senderId === uid && m.receiverId === other) || (m.senderId === other && m.receiverId === uid))
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  list.forEach(m => { if (m.receiverId === uid) m.read = true; });
  saveDB();
  send(res, 200, { messages: list });
});

route('POST', '/api/messages/:userId', async (req, res, params) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const other = parseInt(params.userId);
  if (other === uid) return send(res, 400, { error: 'Nemůžeš psát sobě' });
  if (!db.users.find(x => x.id === other)) return send(res, 404, { error: 'Uživatel neexistuje' });
  const b = JSON.parse(await readBody(req) || '{}');
  const content = String(b.content || '').trim();
  if (!content) return send(res, 400, { error: 'Prázdná zpráva' });
  const msg = { id: nextId('message'), senderId: uid, receiverId: other, content, read: false, createdAt: new Date().toISOString() };
  db.messages.push(msg); saveDB();
  sseSend(other, 'message', { ...msg, from_me: false });
  sseSend(uid, 'message', { ...msg, from_me: true });
  send(res, 200, { message: msg });
});

// ============================================================
// BOOKMARKS
// ============================================================
route('GET', '/api/bookmarks', (req, res) => {
  const uid = getUserId(req);
  if (!uid) return send(res, 401, { error: 'Nepřihlášen' });
  const list = db.bookmarks.filter(b => b.userId === uid)
    .map(b => db.posts.find(p => p.id === b.postId)).filter(Boolean)
    .map(p => enrichPost(p, uid));
  send(res, 200, { posts: list });
});

// ============================================================
// ADMIN
// ============================================================
function requireAdmin(req, res) {
  const uid = getUserId(req);
  if (!uid) { send(res, 401, { error: 'Nepřihlášen' }); return null; }
  const u = db.users.find(x => x.id === uid);
  if (!u?.isAdmin) { send(res, 403, { error: 'Přístup odepřen' }); return null; }
  return uid;
}
route('GET', '/api/admin/stats', (req, res) => {
  if (!requireAdmin(req, res)) return;
  send(res, 200, {
    users: db.users.length, posts: db.posts.length,
    comments: db.comments.length, messages: db.messages.length,
    reports_pending: db.reports.filter(r => r.status === 'pending').length,
    blocked_users: db.users.filter(u => u.isBlocked).length
  });
});
route('GET', '/api/admin/users', (req, res) => {
  if (!requireAdmin(req, res)) return;
  send(res, 200, { users: db.users.map(u => ({
    id: u.id, username: u.username, email: u.email, display_name: u.displayName,
    is_admin: u.isAdmin, is_blocked: u.isBlocked, created_at: u.createdAt
  })) });
});
route('POST', '/api/admin/users/:id/block', (req, res, params) => {
  if (!requireAdmin(req, res)) return;
  const u = db.users.find(x => x.id === parseInt(params.id));
  if (!u) return send(res, 404, { error: 'Nenalezeno' });
  u.isBlocked = !u.isBlocked; saveDB();
  send(res, 200, { ok: true });
});
route('POST', '/api/admin/users/:id/admin', (req, res, params) => {
  if (!requireAdmin(req, res)) return;
  const u = db.users.find(x => x.id === parseInt(params.id));
  if (!u) return send(res, 404, { error: 'Nenalezeno' });
  u.isAdmin = !u.isAdmin; saveDB();
  send(res, 200, { ok: true });
});
route('DELETE', '/api/admin/users/:id', (req, res, params) => {
  const uid = requireAdmin(req, res); if (!uid) return;
  const id = parseInt(params.id);
  if (id === uid) return send(res, 400, { error: 'Nemůžeš smazat sebe' });
  db.users = db.users.filter(u => u.id !== id); saveDB();
  send(res, 200, { ok: true });
});
route('GET', '/api/admin/posts', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [...db.posts].sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 200)
    .map(p => ({ id: p.id, content: p.content, created_at: p.createdAt, username: publicUser(p.userId)?.username }));
  send(res, 200, { posts: list });
});
route('DELETE', '/api/admin/posts/:id', (req, res, params) => {
  if (!requireAdmin(req, res)) return;
  const id = parseInt(params.id);
  db.posts = db.posts.filter(p => p.id !== id); saveDB();
  sseBroadcast('post_deleted', { id });
  send(res, 200, { ok: true });
});
route('GET', '/api/admin/reports', (req, res) => {
  if (!requireAdmin(req, res)) return;
  const list = [...db.reports].sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map(r => ({
    ...r, reporter: publicUser(r.reporterId)?.username,
    post_content: db.posts.find(p => p.id === r.postId)?.content || '[smazáno]'
  }));
  send(res, 200, { reports: list });
});
route('POST', '/api/admin/reports/:id/resolve', (req, res, params) => {
  if (!requireAdmin(req, res)) return;
  const r = db.reports.find(x => x.id === parseInt(params.id));
  if (r) { r.status = 'resolved'; saveDB(); }
  send(res, 200, { ok: true });
});

// ============================================================
// SSE + STATIC + MAIN
// ============================================================
function serveStatic(req, res, pathname) {
  if (pathname === '/') {
    const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }
  if (pathname.startsWith('/uploads/')) {
    const fp = path.join(__dirname, pathname);
    if (!fp.startsWith(UPLOADS) || !fs.existsSync(fp)) { res.writeHead(404); return res.end(); }
    const ext = path.extname(fp).toLowerCase();
    const mime = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
      '.gif': 'image/gif', '.webp': 'image/webp', '.mp4': 'video/mp4', '.webm': 'video/webm' }[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': mime });
    return res.end(fs.readFileSync(fp));
  }
  res.writeHead(404); res.end();
}

const server = http.createServer(async (req, res) => {
  try {
    const pathname = getPath(req.url);

    // SSE
    if (pathname === '/api/events' && req.method === 'GET') {
      const uid = getUserId(req);
      if (!uid) { res.writeHead(401); return res.end(); }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no'
      });
      res.write(': connected\n\n');
      if (!sseClients.has(uid)) sseClients.set(uid, new Set());
      sseClients.get(uid).add(res);
      const ping = setInterval(() => { try { res.write(': ping\n\n'); } catch {} }, 25000);
      req.on('close', () => {
        clearInterval(ping);
        sseClients.get(uid)?.delete(res);
        if (sseClients.get(uid)?.size === 0) sseClients.delete(uid);
      });
      return;
    }

    // API
    if (pathname.startsWith('/api/')) {
      const m = match(req, pathname);
      if (!m) return send(res, 404, { error: 'Neznámý endpoint' });
      return await m.handler(req, res, m.params);
    }

    // static
    serveStatic(req, res, pathname);
  } catch (e) {
    console.error(e);
    try { send(res, 500, { error: 'Chyba serveru' }); } catch {}
  }
});

server.listen(PORT, () => {
  console.log(`\n✅ Project X Twitter → http://localhost:${PORT}\n`);
});