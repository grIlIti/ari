const express = require('express'), http = require('http'), path = require('path'), crypto = require('crypto');
const { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
const APP_NAME = process.env.APP_NAME || 'Ари Мессенджер';
const SECRET = process.env.JWT_SECRET || 'dev-only-secret-change-me';
if (process.env.NODE_ENV === 'production' && !process.env.JWT_SECRET) throw new Error('Не задан JWT_SECRET');

const url = process.env.DATABASE_URL;
const pool = new Pool({
  connectionString: url,
  ssl: url && !/localhost|127\.0\.0\.1/.test(url) && process.env.PGSSL !== 'off' ? { rejectUnauthorized: false } : false,
});

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, pass_hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS pending(email TEXT PRIMARY KEY, name TEXT NOT NULL, pass_hash TEXT NOT NULL, code_hash TEXT NOT NULL, expires TIMESTAMPTZ NOT NULL, attempts INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS chats(id SERIAL PRIMARY KEY, title TEXT, is_group BOOLEAN NOT NULL DEFAULT false, created_by INT REFERENCES users(id), created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS members(chat_id INT REFERENCES chats(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, last_read BIGINT DEFAULT 0, PRIMARY KEY(chat_id, user_id));
CREATE TABLE IF NOT EXISTS messages(id BIGSERIAL PRIMARY KEY, chat_id INT REFERENCES chats(id) ON DELETE CASCADE, user_id INT REFERENCES users(id), text TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX IF NOT EXISTS msg_chat ON messages(chat_id, id DESC);
CREATE INDEX IF NOT EXISTS members_user ON members(user_id);
ALTER TABLE users ADD COLUMN IF NOT EXISTS status TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS birthday DATE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS city TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS relationship TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS languages TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS about TEXT DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar BYTEA;
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_v BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ DEFAULT now();
ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS users_username ON users(lower(username));
CREATE TABLE IF NOT EXISTS friends(user_id INT REFERENCES users(id) ON DELETE CASCADE, friend_id INT REFERENCES users(id) ON DELETE CASCADE, created_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(user_id, friend_id));
CREATE TABLE IF NOT EXISTS friend_requests(from_id INT REFERENCES users(id) ON DELETE CASCADE, to_id INT REFERENCES users(id) ON DELETE CASCADE, state TEXT NOT NULL DEFAULT 'pending', created_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(from_id, to_id));
CREATE INDEX IF NOT EXISTS fr_to ON friend_requests(to_id);
CREATE TABLE IF NOT EXISTS files(id BIGSERIAL PRIMARY KEY, chat_id INT REFERENCES chats(id) ON DELETE CASCADE, user_id INT REFERENCES users(id), kind TEXT NOT NULL, name TEXT NOT NULL, mime TEXT NOT NULL, size INT NOT NULL, duration INT, data BYTEA NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
ALTER TABLE messages ADD COLUMN IF NOT EXISTS file_id BIGINT REFERENCES files(id) ON DELETE SET NULL;
ALTER TABLE files ALTER COLUMN data DROP NOT NULL;
CREATE TABLE IF NOT EXISTS communities(id SERIAL PRIMARY KEY, owner_id INT REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, username TEXT, description TEXT DEFAULT '', avatar BYTEA, avatar_v BIGINT, created_at TIMESTAMPTZ DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS communities_username ON communities(lower(username));
CREATE TABLE IF NOT EXISTS subscriptions(user_id INT REFERENCES users(id) ON DELETE CASCADE, community_id INT REFERENCES communities(id) ON DELETE CASCADE, created_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(user_id, community_id));
CREATE INDEX IF NOT EXISTS subs_comm ON subscriptions(community_id);
CREATE TABLE IF NOT EXISTS posts(id BIGSERIAL PRIMARY KEY, community_id INT REFERENCES communities(id) ON DELETE CASCADE, user_id INT REFERENCES users(id), text TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX IF NOT EXISTS posts_comm ON posts(community_id, id DESC);
ALTER TABLE users ADD COLUMN IF NOT EXISTS community_id INT REFERENCES communities(id) ON DELETE SET NULL;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS edited_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS post_reactions(post_id BIGINT REFERENCES posts(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, value SMALLINT NOT NULL, PRIMARY KEY(post_id, user_id));
CREATE TABLE IF NOT EXISTS comments(id BIGSERIAL PRIMARY KEY, post_id BIGINT REFERENCES posts(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, text TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX IF NOT EXISTS comments_post ON comments(post_id, id);
`;

// ---------- вспомогательное ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const sign = u => jwt.sign({ uid: u.id }, SECRET, { expiresIn: '30d' });
const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });
const ah = f => (req, res, next) => f(req, res, next).catch(next);

const hits = new Map();
const limit = (n, ms) => (req, res, next) => {
  const k = req.ip + req.path, now = Date.now();
  const a = (hits.get(k) || []).filter(t => now - t < ms);
  if (a.length >= n) return bad(res, 'Слишком много попыток, подождите немного', 429);
  a.push(now); hits.set(k, a); next();
};
setInterval(() => hits.clear(), 3600 * 1000);

async function sendMail(to, subject, html) {
  if (!process.env.BREVO_API_KEY) { // режим разработки: код печатается в логи
    console.log(`[DEV MAIL] ${to} :: ${subject}`);
    return;
  }
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': process.env.BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ sender: { name: APP_NAME, email: process.env.MAIL_FROM }, to: [{ email: to }], subject, htmlContent: html }),
  });
  if (!r.ok) throw new Error('mail ' + r.status + ' ' + (await r.text()));
}

function auth(req, res, next) {
  try { req.uid = jwt.verify((req.headers.authorization || '').slice(7), SECRET).uid; next(); }
  catch { bad(res, 'Войдите заново', 401); }
}
const isMember = async (chat, uid) => (await pool.query('SELECT 1 FROM members WHERE chat_id=$1 AND user_id=$2', [chat, uid])).rowCount > 0;
const memberIds = async chat => (await pool.query('SELECT user_id FROM members WHERE chat_id=$1', [chat])).rows.map(r => r.user_id);
// сообщение вместе с данными о вложении (сам файл не отдаём, его скачивают отдельно)
const MSG_SEL = `SELECT m.id,m.user_id,u.name,u.avatar_v AS av,m.text,m.created_at,m.edited_at,
  CASE WHEN f.id IS NULL THEN NULL ELSE json_build_object('id',f.id,'name',f.name,'mime',f.mime,'size',f.size,'kind',f.kind,'duration',f.duration,'gone',(f.data IS NULL)) END AS file
  FROM messages m JOIN users u ON u.id=m.user_id LEFT JOIN files f ON f.id=m.file_id`;
const emailOk = e => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) && e.length <= 200;

// ---------- приложение ----------
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));
app.get('/health', (_, res) => res.send('ok'));
app.get('/api/config', (_, res) => res.json({ invite: !!process.env.INVITE_CODE, code: !!process.env.BREVO_API_KEY }));

// Регистрация: шаг 1 — отправляем код на почту
app.post('/api/register', limit(5, 600000), ah(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const name = String(req.body.name || '').trim().slice(0, 40);
  const pw = String(req.body.password || '');
  if (!emailOk(email)) return bad(res, 'Проверьте адрес почты');
  if (name.length < 2) return bad(res, 'Введите имя (минимум 2 символа)');
  if (pw.length < 8 || pw.length > 100) return bad(res, 'Пароль: от 8 до 100 символов');
  if (process.env.INVITE_CODE && String(req.body.invite || '').trim() !== process.env.INVITE_CODE) return bad(res, 'Неверное пригласительное слово', 403);
  if ((await pool.query('SELECT 1 FROM users WHERE email=$1', [email])).rowCount) return bad(res, 'Этот адрес уже зарегистрирован', 409);
  if (!process.env.BREVO_API_KEY) { // почта не подключена: аккаунт создаётся сразу, без кода
    const u = (await pool.query('INSERT INTO users(email,name,pass_hash) VALUES($1,$2,$3) ON CONFLICT(email) DO NOTHING RETURNING id,email,name', [email, name, await bcrypt.hash(pw, 10)])).rows[0];
    if (!u) return bad(res, 'Этот адрес уже зарегистрирован', 409);
    return res.json({ token: sign(u), user: u });
  }
  const code = String(crypto.randomInt(100000, 1000000));
  await pool.query(
    `INSERT INTO pending(email,name,pass_hash,code_hash,expires,attempts) VALUES($1,$2,$3,$4,now()+interval '10 minutes',0)
     ON CONFLICT(email) DO UPDATE SET name=$2,pass_hash=$3,code_hash=$4,expires=now()+interval '10 minutes',attempts=0`,
    [email, name, await bcrypt.hash(pw, 10), sha(code)]);
  try {
    await sendMail(email, 'Код подтверждения: ' + code,
      `<p>Ваш код для регистрации в «${APP_NAME}»:</p><h2 style="letter-spacing:4px">${code}</h2><p>Код действует 10 минут. Если это были не вы, просто проигнорируйте письмо.</p>`);
  } catch (e) { console.error(e); return bad(res, 'Не удалось отправить письмо. Попробуйте позже.', 502); }
  res.json({ ok: true });
}));

// Регистрация: шаг 2 — проверяем код, создаём аккаунт
app.post('/api/verify', limit(15, 600000), ah(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const code = String(req.body.code || '').trim();
  const p = (await pool.query('SELECT * FROM pending WHERE email=$1', [email])).rows[0];
  if (!p || new Date(p.expires) < new Date()) return bad(res, 'Код устарел. Зарегистрируйтесь заново.');
  if (p.attempts >= 5) return bad(res, 'Слишком много неверных попыток. Зарегистрируйтесь заново.', 429);
  if (sha(code) !== p.code_hash) {
    await pool.query('UPDATE pending SET attempts=attempts+1 WHERE email=$1', [email]);
    return bad(res, 'Неверный код');
  }
  const u = (await pool.query('INSERT INTO users(email,name,pass_hash) VALUES($1,$2,$3) ON CONFLICT(email) DO NOTHING RETURNING id,email,name', [email, p.name, p.pass_hash])).rows[0];
  await pool.query('DELETE FROM pending WHERE email=$1', [email]);
  if (!u) return bad(res, 'Этот адрес уже зарегистрирован', 409);
  res.json({ token: sign(u), user: u });
}));

app.post('/api/login', limit(10, 600000), ah(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const u = (await pool.query('SELECT * FROM users WHERE email=$1', [email])).rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.pass_hash))) return bad(res, 'Неверная почта или пароль', 401);
  res.json({ token: sign(u), user: { id: u.id, email: u.email, name: u.name } });
}));

// Поиск людей: по имени или по точному адресу почты
app.get('/api/users', auth, ah(async (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  if (q.length < 2) return res.json([]);
  const like = '%' + q.replace(/[\\%_]/g, '\\$&') + '%';
  const r = await pool.query('SELECT id,name,username,avatar_v AS av FROM users WHERE id<>$1 AND (lower(name) LIKE $2 OR email=$3 OR lower(username)=$3) ORDER BY name LIMIT 10', [req.uid, like, q]);
  res.json(r.rows);
}));

// Список диалогов и бесед
app.get('/api/chats', auth, ah(async (req, res) => {
  const r = await pool.query(`
    SELECT c.id, c.title, c.is_group,
      (SELECT json_agg(json_build_object('id',u.id,'name',u.name,'av',u.avatar_v) ORDER BY u.id) FROM members m2 JOIN users u ON u.id=m2.user_id WHERE m2.chat_id=c.id) AS members,
      (SELECT json_build_object('id',m.id,'text',COALESCE(NULLIF(m.text,''),CASE f.kind WHEN 'image' THEN '📷 Фото' WHEN 'voice' THEN '🎤 Голосовое сообщение' WHEN 'file' THEN '📎 '||f.name ELSE '' END),'user_id',m.user_id,'created_at',m.created_at) FROM messages m LEFT JOIN files f ON f.id=m.file_id WHERE m.chat_id=c.id ORDER BY m.id DESC LIMIT 1) AS last,
      (SELECT count(*) FROM messages m WHERE m.chat_id=c.id AND m.id>me.last_read AND m.user_id<>$1)::int AS unread
    FROM chats c JOIN members me ON me.chat_id=c.id AND me.user_id=$1
    ORDER BY COALESCE((SELECT max(id) FROM messages WHERE chat_id=c.id),0) DESC, c.id DESC`, [req.uid]);
  res.json(r.rows);
}));

// Создать диалог (1 человек) или беседу (2+ человека или с названием)
app.post('/api/chats', auth, ah(async (req, res) => {
  const ids = [...new Set((req.body.userIds || []).map(Number).filter(n => Number.isInteger(n) && n !== req.uid))];
  const title = String(req.body.title || '').trim().slice(0, 60);
  if (!ids.length) return bad(res, 'Выберите хотя бы одного человека');
  if (ids.length > 50) return bad(res, 'В беседе не больше 50 человек');
  const found = (await pool.query('SELECT id FROM users WHERE id=ANY($1::int[])', [ids])).rowCount;
  if (found !== ids.length) return bad(res, 'Пользователь не найден', 404);
  const isGroup = ids.length > 1 || !!title;
  if (!isGroup) {
    const ex = await pool.query(`SELECT c.id FROM chats c WHERE NOT c.is_group
      AND EXISTS(SELECT 1 FROM members WHERE chat_id=c.id AND user_id=$1)
      AND EXISTS(SELECT 1 FROM members WHERE chat_id=c.id AND user_id=$2) LIMIT 1`, [req.uid, ids[0]]);
    if (ex.rowCount) return res.json({ id: ex.rows[0].id });
  }
  const client = await pool.connect();
  let id;
  try {
    await client.query('BEGIN');
    id = (await client.query('INSERT INTO chats(title,is_group,created_by) VALUES($1,$2,$3) RETURNING id', [isGroup ? (title || 'Беседа') : null, isGroup, req.uid])).rows[0].id;
    for (const u of [req.uid, ...ids]) await client.query('INSERT INTO members(chat_id,user_id) VALUES($1,$2)', [id, u]);
    await client.query('COMMIT');
  } catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
  push(ids, { type: 'chat', chat_id: id });
  res.json({ id });
}));

app.get('/api/chats/:id/messages', auth, ah(async (req, res) => {
  const cid = parseInt(req.params.id);
  if (!Number.isInteger(cid) || !(await isMember(cid, req.uid))) return bad(res, 'Нет доступа', 403);
  const before = req.query.before ? parseInt(req.query.before) : null;
  const r = await pool.query(MSG_SEL + ` WHERE m.chat_id=$1 AND ($2::bigint IS NULL OR m.id<$2) ORDER BY m.id DESC LIMIT 50`, [cid, before]);
  res.json(r.rows.reverse());
}));

app.post('/api/chats/:id/messages', auth, limit(60, 60000), ah(async (req, res) => {
  const cid = parseInt(req.params.id), text = String(req.body.text || '').trim();
  if (!Number.isInteger(cid) || !(await isMember(cid, req.uid))) return bad(res, 'Нет доступа', 403);
  if (!text || text.length > 4000) return bad(res, 'Сообщение пустое или слишком длинное');
  const mid = (await pool.query('INSERT INTO messages(chat_id,user_id,text) VALUES($1,$2,$3) RETURNING id', [cid, req.uid, text])).rows[0].id;
  const m = (await pool.query(MSG_SEL + ' WHERE m.id=$1', [mid])).rows[0];
  push(await memberIds(cid), { type: 'message', chat_id: cid, message: m });
  res.json(m);
}));

app.post('/api/chats/:id/read', auth, ah(async (req, res) => {
  const cid = parseInt(req.params.id);
  await pool.query('UPDATE members SET last_read=(SELECT COALESCE(max(id),0) FROM messages WHERE chat_id=$1) WHERE chat_id=$1 AND user_id=$2', [cid, req.uid]);
  res.json({ ok: true });
}));

// ---------- страницы людей ----------
const RESERVED = ['me', 'admin', 'support', 'root', 'system', 'settings', 'telegram'];
const REL = ['', 'Не в отношениях', 'Есть друг/подруга', 'Помолвлен(а)', 'Женат/Замужем', 'Всё сложно', 'В активном поиске'];

async function relation(me, other) {
  if ((await pool.query('SELECT 1 FROM friends WHERE user_id=$1 AND friend_id=$2', [me, other])).rowCount) return 'friends';
  const r = (await pool.query('SELECT from_id,state FROM friend_requests WHERE (from_id=$1 AND to_id=$2) OR (from_id=$2 AND to_id=$1)', [me, other])).rows;
  if (r.some(x => x.from_id === me)) return 'out';
  if (r.some(x => x.from_id === other && x.state === 'pending')) return 'in';
  return 'none';
}

app.get('/api/profile/:ref', auth, ah(async (req, res) => {
  const ref = String(req.params.ref);
  const byId = /^\d+$/.test(ref);
  if (byId && ref.length > 9) return bad(res, 'Страница не найдена', 404);
  const p = (await pool.query(`SELECT id,name,username,status,city,relationship,languages,about,avatar_v,community_id,last_seen,created_at,to_char(birthday,'YYYY-MM-DD') AS birthday FROM users WHERE ${byId ? 'id=$1' : 'lower(username)=lower($1)'}`, [byId ? parseInt(ref) : ref])).rows[0];
  if (!p) return bad(res, 'Страница не найдена', 404);
  p.online = online.has(p.id);
  p.self = p.id === req.uid;
  Object.assign(p, (await pool.query('SELECT (SELECT count(*) FROM friends WHERE user_id=$1)::int AS friends, (SELECT count(*) FROM subscriptions WHERE user_id=$1)::int AS subscriptions', [p.id])).rows[0]);
  p.community = p.community_id ? ((await pool.query('SELECT c.id,c.name,c.username,c.avatar_v AS av,(SELECT count(*) FROM subscriptions s WHERE s.community_id=c.id)::int AS subscribers FROM communities c WHERE c.id=$1', [p.community_id])).rows[0] || null) : null;
  delete p.community_id;
  p.relation = p.self ? 'self' : await relation(req.uid, p.id);
  res.json(p);
}));

app.post('/api/profile', auth, ah(async (req, res) => {
  const b = req.body, t = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
  const name = t(b.name, 40);
  if (name.length < 2) return bad(res, 'Имя: минимум 2 символа');
  const rel = t(b.relationship, 40);
  if (!REL.includes(rel)) return bad(res, 'Неверное семейное положение');
  const bd = t(b.birthday, 10) || null;
  if (bd) {
    const d = /^\d{4}-\d{2}-\d{2}$/.test(bd) ? new Date(bd + 'T00:00:00Z') : null;
    if (!d || isNaN(d) || d.toISOString().slice(0, 10) !== bd || bd < '1900-01-01' || bd > new Date().toISOString().slice(0, 10)) return bad(res, 'Проверьте дату рождения');
  }
  const un = t(b.username, 33).replace(/^@/, '');
  if (un && (!/^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(un) || RESERVED.includes(un.toLowerCase()))) return bad(res, 'Юзернейм: 5–32 символа, латиница, цифры и «_», первая буква латинская');
  try {
    await pool.query('UPDATE users SET name=$1,status=$2,city=$3,relationship=$4,languages=$5,about=$6,birthday=$7,username=$9 WHERE id=$8',
      [name, t(b.status, 140), t(b.city, 60), rel, t(b.languages, 100), t(b.about, 1000), bd, req.uid, un || null]);
  } catch (e) { if (e.code === '23505') return bad(res, 'Этот юзернейм уже занят', 409); throw e; }
  res.json({ ok: true, name, username: un || null });
}));

// Фото хранится в базе (маленькое, 256x256, готовит браузер)
app.post('/api/avatar', auth, limit(10, 600000), express.raw({ type: 'image/jpeg', limit: '200kb' }), ah(async (req, res) => {
  const b = req.body;
  if (!Buffer.isBuffer(b) || b.length < 100 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return bad(res, 'Нужна картинка JPEG');
  const v = Date.now();
  await pool.query('UPDATE users SET avatar=$1, avatar_v=$2 WHERE id=$3', [b, v, req.uid]);
  res.json({ av: v });
}));
app.post('/api/avatar/delete', auth, ah(async (req, res) => {
  await pool.query('UPDATE users SET avatar=NULL, avatar_v=NULL WHERE id=$1', [req.uid]);
  res.json({ ok: true });
}));
app.get('/api/avatar/:id', ah(async (req, res) => {
  const id = parseInt(req.params.id);
  const r = Number.isInteger(id) ? (await pool.query('SELECT avatar FROM users WHERE id=$1', [id])).rows[0] : null;
  if (!r || !r.avatar) return res.status(404).end();
  res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' }).send(r.avatar);
}));

app.get('/api/people', auth, ah(async (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const like = '%' + q.replace(/[\\%_]/g, '\\$&') + '%';
  const r = await pool.query('SELECT id,name,username,status,avatar_v AS av FROM users WHERE lower(name) LIKE $1 OR lower(username) LIKE $1 ORDER BY lower(name) LIMIT 100', [like]);
  res.json(r.rows);
}));

// ---------- сообщества (как каналы в Telegram) ----------
const CBASE = `c.id,c.name,c.username,c.description,c.avatar_v AS av,c.owner_id,
  (SELECT count(*) FROM subscriptions s WHERE s.community_id=c.id)::int AS subscribers,
  EXISTS(SELECT 1 FROM subscriptions s WHERE s.community_id=c.id AND s.user_id=$1) AS subscribed`;
const postSel = me => `SELECT p.id,p.community_id,p.text,p.created_at,c.name AS cname,c.avatar_v AS cav,
  (SELECT count(*) FROM post_reactions r WHERE r.post_id=p.id AND r.value=1)::int AS likes,
  (SELECT count(*) FROM post_reactions r WHERE r.post_id=p.id AND r.value=-1)::int AS dislikes,
  (SELECT r.value FROM post_reactions r WHERE r.post_id=p.id AND r.user_id=${me}) AS my,
  (SELECT count(*) FROM comments k WHERE k.post_id=p.id)::int AS ccount
  FROM posts p JOIN communities c ON c.id=p.community_id`;
const POSTS_PAGE = 30;

function cInput(b) {
  const t = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
  const name = t(b.name, 60);
  if (name.length < 2) return { error: 'Название: минимум 2 символа' };
  const un = t(b.username, 33).replace(/^@/, '');
  if (un && (!/^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(un) || RESERVED.includes(un.toLowerCase()))) return { error: 'Юзернейм: 5–32 символа, латиница, цифры и «_», первая буква латинская' };
  return { name, username: un || null, description: t(b.description, 500) };
}
async function findCommunity(ref, me) {
  const byId = /^\d+$/.test(ref);
  if (byId && ref.length > 9) return null;
  const r = await pool.query(`SELECT ${CBASE}, u.name AS owner_name, (u.community_id=c.id) AS pinned, c.created_at FROM communities c JOIN users u ON u.id=c.owner_id WHERE ${byId ? 'c.id=$2' : 'lower(c.username)=lower($2)'}`, [me, byId ? parseInt(ref) : ref]);
  return r.rows[0] || null;
}
async function ownCommunity(req, res) {
  const id = parseInt(req.params.id);
  const c = Number.isInteger(id) ? (await pool.query('SELECT id,owner_id FROM communities WHERE id=$1', [id])).rows[0] : null;
  if (!c) { bad(res, 'Сообщество не найдено', 404); return null; }
  if (c.owner_id !== req.uid) { bad(res, 'Это может сделать только владелец', 403); return null; }
  return c;
}
const commId = async (req, res) => {
  const id = parseInt(req.params.id);
  if (!Number.isInteger(id) || !(await pool.query('SELECT 1 FROM communities WHERE id=$1', [id])).rowCount) { bad(res, 'Сообщество не найдено', 404); return null; }
  return id;
};

app.get('/api/communities', auth, ah(async (req, res) => {
  const scope = String(req.query.scope || 'all'), q = String(req.query.q || '').trim().toLowerCase();
  let where = 'TRUE'; const args = [req.uid];
  if (scope === 'subs') where = 'EXISTS(SELECT 1 FROM subscriptions s2 WHERE s2.community_id=c.id AND s2.user_id=$1)';
  else if (scope === 'owned') where = 'c.owner_id=$1';
  else if (q) { where = '(lower(c.name) LIKE $2 OR lower(c.username) LIKE $2)'; args.push('%' + q.replace(/[\\%_]/g, '\\$&') + '%'); }
  res.json((await pool.query(`SELECT ${CBASE} FROM communities c WHERE ${where} ORDER BY lower(c.name) LIMIT 100`, args)).rows);
}));
app.get('/api/subscriptions', auth, ah(async (req, res) => {
  const of = parseInt(req.query.of);
  if (!Number.isInteger(of)) return bad(res, 'Неверный запрос');
  res.json((await pool.query(`SELECT ${CBASE} FROM subscriptions s JOIN communities c ON c.id=s.community_id WHERE s.user_id=$2 ORDER BY lower(c.name)`, [req.uid, of])).rows);
}));
app.get('/api/community/:ref', auth, ah(async (req, res) => {
  const c = await findCommunity(String(req.params.ref), req.uid);
  if (!c) return bad(res, 'Сообщество не найдено', 404);
  c.is_owner = c.owner_id === req.uid;
  res.json(c);
}));
app.post('/api/communities', auth, limit(10, 600000), ah(async (req, res) => {
  const v = cInput(req.body || {});
  if (v.error) return bad(res, v.error);
  if ((await pool.query('SELECT count(*)::int AS n FROM communities WHERE owner_id=$1', [req.uid])).rows[0].n >= 20) return bad(res, 'Можно создать не больше 20 сообществ');
  let c;
  try { c = (await pool.query('INSERT INTO communities(owner_id,name,username,description) VALUES($1,$2,$3,$4) RETURNING id', [req.uid, v.name, v.username, v.description])).rows[0]; }
  catch (e) { if (e.code === '23505') return bad(res, 'Этот юзернейм уже занят', 409); throw e; }
  await pool.query('INSERT INTO subscriptions(user_id,community_id) VALUES($1,$2)', [req.uid, c.id]);
  res.json({ id: c.id });
}));
app.post('/api/community/:id/edit', auth, ah(async (req, res) => {
  const c = await ownCommunity(req, res); if (!c) return;
  const v = cInput(req.body || {});
  if (v.error) return bad(res, v.error);
  try { await pool.query('UPDATE communities SET name=$1,username=$2,description=$3 WHERE id=$4', [v.name, v.username, v.description, c.id]); }
  catch (e) { if (e.code === '23505') return bad(res, 'Этот юзернейм уже занят', 409); throw e; }
  res.json({ ok: true, id: c.id, username: v.username });
}));
app.post('/api/community/:id/delete', auth, ah(async (req, res) => {
  const c = await ownCommunity(req, res); if (!c) return;
  await pool.query('DELETE FROM communities WHERE id=$1', [c.id]);
  res.json({ ok: true });
}));
app.post('/api/community/:id/avatar', auth, limit(20, 600000), express.raw({ type: 'image/jpeg', limit: '200kb' }), ah(async (req, res) => {
  const c = await ownCommunity(req, res); if (!c) return;
  const b = req.body;
  if (!Buffer.isBuffer(b) || b.length < 100 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return bad(res, 'Нужна картинка JPEG');
  const v = Date.now();
  await pool.query('UPDATE communities SET avatar=$1, avatar_v=$2 WHERE id=$3', [b, v, c.id]);
  res.json({ av: v });
}));
app.post('/api/community/:id/avatar/delete', auth, ah(async (req, res) => {
  const c = await ownCommunity(req, res); if (!c) return;
  await pool.query('UPDATE communities SET avatar=NULL, avatar_v=NULL WHERE id=$1', [c.id]);
  res.json({ ok: true });
}));
app.get('/api/community-avatar/:id', ah(async (req, res) => {
  const id = parseInt(req.params.id);
  const r = Number.isInteger(id) ? (await pool.query('SELECT avatar FROM communities WHERE id=$1', [id])).rows[0] : null;
  if (!r || !r.avatar) return res.status(404).end();
  res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' }).send(r.avatar);
}));
app.post('/api/community/:id/subscribe', auth, ah(async (req, res) => {
  const id = await commId(req, res); if (!id) return;
  await pool.query('INSERT INTO subscriptions(user_id,community_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [req.uid, id]);
  res.json({ ok: true });
}));
app.post('/api/community/:id/unsubscribe', auth, ah(async (req, res) => {
  const id = await commId(req, res); if (!id) return;
  if ((await pool.query('SELECT 1 FROM communities WHERE id=$1 AND owner_id=$2', [id, req.uid])).rowCount) return bad(res, 'Владелец не может отписаться от своего сообщества');
  await pool.query('DELETE FROM subscriptions WHERE user_id=$1 AND community_id=$2', [req.uid, id]);
  res.json({ ok: true });
}));
// к странице можно прикрепить только одно сообщество (и только своё)
app.post('/api/community/:id/pin', auth, ah(async (req, res) => {
  const c = await ownCommunity(req, res); if (!c) return;
  if (req.body.pin) await pool.query('UPDATE users SET community_id=$1 WHERE id=$2', [c.id, req.uid]);
  else await pool.query('UPDATE users SET community_id=NULL WHERE id=$1 AND community_id=$2', [req.uid, c.id]);
  res.json({ ok: true });
}));
app.get('/api/community/:id/posts', auth, ah(async (req, res) => {
  const id = await commId(req, res); if (!id) return;
  const before = req.query.before ? parseInt(req.query.before) : null;
  res.json((await pool.query(postSel('$3') + ` WHERE p.community_id=$1 AND ($2::bigint IS NULL OR p.id<$2) ORDER BY p.id DESC LIMIT ${POSTS_PAGE}`, [id, Number.isInteger(before) ? before : null, req.uid])).rows);
}));
app.post('/api/community/:id/posts', auth, limit(30, 600000), ah(async (req, res) => {
  const c = await ownCommunity(req, res); if (!c) return;
  const text = String(req.body.text || '').trim();
  if (!text || text.length > 4000) return bad(res, 'Запись пустая или длиннее 4000 символов');
  const pid = (await pool.query('INSERT INTO posts(community_id,user_id,text) VALUES($1,$2,$3) RETURNING id', [c.id, req.uid, text])).rows[0].id;
  res.json((await pool.query(postSel('$2') + ' WHERE p.id=$1', [pid, req.uid])).rows[0]);
}));
app.post('/api/community/:id/posts/:pid/delete', auth, ah(async (req, res) => {
  const c = await ownCommunity(req, res); if (!c) return;
  await pool.query('DELETE FROM posts WHERE id=$1 AND community_id=$2', [parseInt(req.params.pid) || 0, c.id]);
  res.json({ ok: true });
}));
// лента: «все сообщества» или только «любимые» (те, на которые вы подписаны)
app.get('/api/feed', auth, ah(async (req, res) => {
  const before = req.query.before ? parseInt(req.query.before) : null;
  const fav = req.query.scope === 'fav';
  res.json((await pool.query(postSel('$1') + (fav ? ' JOIN subscriptions s ON s.community_id=p.community_id AND s.user_id=$1' : '') + ' WHERE ($2::bigint IS NULL OR p.id<$2) ORDER BY p.id DESC LIMIT 50', [req.uid, Number.isInteger(before) ? before : null])).rows);
}));
app.post('/api/posts/:id/react', auth, limit(120, 600000), ah(async (req, res) => {
  const id = parseInt(req.params.id), v = parseInt(req.body.value);
  if (!Number.isInteger(id) || ![-1, 0, 1].includes(v)) return bad(res, 'Неверный запрос');
  if (!(await pool.query('SELECT 1 FROM posts WHERE id=$1', [id])).rowCount) return bad(res, 'Запись не найдена', 404);
  if (v === 0) await pool.query('DELETE FROM post_reactions WHERE post_id=$1 AND user_id=$2', [id, req.uid]);
  else await pool.query('INSERT INTO post_reactions(post_id,user_id,value) VALUES($1,$2,$3) ON CONFLICT(post_id,user_id) DO UPDATE SET value=$3', [id, req.uid, v]);
  res.json((await pool.query('SELECT (SELECT count(*) FROM post_reactions WHERE post_id=$1 AND value=1)::int AS likes, (SELECT count(*) FROM post_reactions WHERE post_id=$1 AND value=-1)::int AS dislikes, (SELECT value FROM post_reactions WHERE post_id=$1 AND user_id=$2) AS my', [id, req.uid])).rows[0]);
}));
const CM_SEL = 'SELECT k.id,k.post_id,k.user_id,u.name,u.avatar_v AS av,k.text,k.created_at FROM comments k JOIN users u ON u.id=k.user_id';
app.get('/api/posts/:id/comments', auth, ah(async (req, res) => {
  const id = parseInt(req.params.id);
  if (!Number.isInteger(id)) return bad(res, 'Запись не найдена', 404);
  res.json((await pool.query(CM_SEL + ' WHERE k.post_id=$1 ORDER BY k.id LIMIT 200', [id])).rows);
}));
app.post('/api/posts/:id/comments', auth, limit(60, 600000), ah(async (req, res) => {
  const id = parseInt(req.params.id), text = String(req.body.text || '').trim();
  if (!Number.isInteger(id) || !(await pool.query('SELECT 1 FROM posts WHERE id=$1', [id])).rowCount) return bad(res, 'Запись не найдена', 404);
  if (!text || text.length > 1000) return bad(res, 'Комментарий пустой или длиннее 1000 символов');
  const kid = (await pool.query('INSERT INTO comments(post_id,user_id,text) VALUES($1,$2,$3) RETURNING id', [id, req.uid, text])).rows[0].id;
  res.json((await pool.query(CM_SEL + ' WHERE k.id=$1', [kid])).rows[0]);
}));
// удалить комментарий может автор или владелец сообщества
app.post('/api/comments/:id/delete', auth, ah(async (req, res) => {
  const id = parseInt(req.params.id);
  const r = Number.isInteger(id) ? await pool.query('DELETE FROM comments k USING posts p, communities c WHERE k.id=$1 AND p.id=k.post_id AND c.id=p.community_id AND (k.user_id=$2 OR c.owner_id=$2)', [id, req.uid]) : { rowCount: 0 };
  if (!r.rowCount) return bad(res, 'Нельзя удалить этот комментарий', 403);
  res.json({ ok: true });
}));

// ---------- правка и удаление своих сообщений ----------
app.post('/api/messages/:id/edit', auth, limit(60, 600000), ah(async (req, res) => {
  const id = parseInt(req.params.id), text = String(req.body.text || '').trim();
  const m = Number.isInteger(id) ? (await pool.query('SELECT chat_id,user_id,file_id FROM messages WHERE id=$1', [id])).rows[0] : null;
  if (!m || m.user_id !== req.uid) return bad(res, 'Это сообщение нельзя изменить', 403);
  if (text.length > 4000 || (!text && !m.file_id)) return bad(res, 'Сообщение пустое или слишком длинное');
  await pool.query('UPDATE messages SET text=$1, edited_at=now() WHERE id=$2', [text, id]);
  const msg = (await pool.query(MSG_SEL + ' WHERE m.id=$1', [id])).rows[0];
  push(await memberIds(m.chat_id), { type: 'edit', chat_id: m.chat_id, message: msg });
  res.json(msg);
}));
app.post('/api/messages/:id/delete', auth, ah(async (req, res) => {
  const id = parseInt(req.params.id);
  const m = Number.isInteger(id) ? (await pool.query('SELECT chat_id,user_id,file_id FROM messages WHERE id=$1', [id])).rows[0] : null;
  if (!m || m.user_id !== req.uid) return bad(res, 'Это сообщение нельзя удалить', 403);
  await pool.query('DELETE FROM messages WHERE id=$1', [id]);
  if (m.file_id) await pool.query('DELETE FROM files WHERE id=$1', [m.file_id]);
  push(await memberIds(m.chat_id), { type: 'delete', chat_id: m.chat_id, id: String(id) });
  res.json({ ok: true });
}));

// кто сейчас онлайн (для зелёной точки у аватарки)
app.get('/api/online', auth, (req, res) => res.json([...online.keys()]));

// ---------- друзья ----------
async function makeFriends(a, b) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query('DELETE FROM friend_requests WHERE (from_id=$1 AND to_id=$2) OR (from_id=$2 AND to_id=$1)', [a, b]);
    await c.query('INSERT INTO friends(user_id,friend_id) VALUES($1,$2),($2,$1) ON CONFLICT DO NOTHING', [a, b]);
    await c.query('COMMIT');
  } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
}
async function target(req, res) {
  const id = parseInt(req.body.id);
  if (!Number.isInteger(id) || id === req.uid) { bad(res, 'Неверный пользователь'); return null; }
  if (!(await pool.query('SELECT 1 FROM users WHERE id=$1', [id])).rowCount) { bad(res, 'Пользователь не найден', 404); return null; }
  return id;
}
const PERSON = 'u.id,u.name,u.username,u.status,u.avatar_v AS av';

app.get('/api/friends', auth, ah(async (req, res) => {
  const of = parseInt(req.query.of);
  if (!Number.isInteger(of)) return bad(res, 'Неверный запрос');
  res.json((await pool.query(`SELECT ${PERSON} FROM friends f JOIN users u ON u.id=f.friend_id WHERE f.user_id=$1 ORDER BY lower(u.name) LIMIT 500`, [of])).rows);
}));
app.get('/api/friends/requests', auth, ah(async (req, res) => {
  const incoming = (await pool.query(`SELECT ${PERSON} FROM friend_requests r JOIN users u ON u.id=r.from_id WHERE r.to_id=$1 AND r.state='pending' ORDER BY r.created_at DESC`, [req.uid])).rows;
  const outgoing = (await pool.query(`SELECT ${PERSON} FROM friend_requests r JOIN users u ON u.id=r.to_id WHERE r.from_id=$1 ORDER BY r.created_at DESC`, [req.uid])).rows;
  res.json({ incoming, outgoing });
}));
app.post('/api/friends/add', auth, limit(60, 600000), ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  const rel = await relation(req.uid, id);
  if (rel === 'friends') return res.json({ relation: rel });
  // если этот человек уже отправлял заявку мне, мы сразу становимся друзьями
  if ((await pool.query('SELECT 1 FROM friend_requests WHERE from_id=$1 AND to_id=$2', [id, req.uid])).rowCount) {
    await makeFriends(req.uid, id); push([id], { type: 'friends' }); return res.json({ relation: 'friends' });
  }
  await pool.query('INSERT INTO friend_requests(from_id,to_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [req.uid, id]);
  push([id], { type: 'friends' });
  res.json({ relation: 'out' });
}));
app.post('/api/friends/accept', auth, ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  if (!(await pool.query('SELECT 1 FROM friend_requests WHERE from_id=$1 AND to_id=$2', [id, req.uid])).rowCount) return bad(res, 'Заявки нет', 404);
  await makeFriends(req.uid, id); push([id], { type: 'friends' });
  res.json({ relation: 'friends' });
}));
app.post('/api/friends/decline', auth, ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  await pool.query("UPDATE friend_requests SET state='declined' WHERE from_id=$1 AND to_id=$2", [id, req.uid]);
  res.json({ relation: 'none' });
}));
app.post('/api/friends/cancel', auth, ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  await pool.query('DELETE FROM friend_requests WHERE from_id=$1 AND to_id=$2', [req.uid, id]);
  push([id], { type: 'friends' });
  res.json({ relation: 'none' });
}));
app.post('/api/friends/remove', auth, ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  await pool.query('DELETE FROM friends WHERE (user_id=$1 AND friend_id=$2) OR (user_id=$2 AND friend_id=$1)', [req.uid, id]);
  push([id], { type: 'friends' });
  res.json({ relation: 'none' });
}));

// ---------- вложения: фото, файлы, голосовые ----------
const FILE_MAX = 5 * 1024 * 1024; // 5 МБ на файл (всё хранится в базе, поэтому лимит небольшой)
function sniffImage(b) {
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b.length > 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (b.subarray(0, 4).toString('latin1') === 'GIF8') return 'image/gif';
  if (b.length > 12 && b.subarray(0, 4).toString('latin1') === 'RIFF' && b.subarray(8, 12).toString('latin1') === 'WEBP') return 'image/webp';
  return null;
}
app.post('/api/chats/:id/upload', auth, limit(40, 60000), express.raw({ type: () => true, limit: '6mb' }), ah(async (req, res) => {
  const cid = parseInt(req.params.id);
  if (!Number.isInteger(cid) || !(await isMember(cid, req.uid))) return bad(res, 'Нет доступа', 403);
  const b = req.body;
  if (!Buffer.isBuffer(b) || !b.length) return bad(res, 'Пустой файл');
  if (b.length > FILE_MAX) return bad(res, 'Файл больше 5 МБ', 413);
  const dec = v => { try { return decodeURIComponent(String(v || '')); } catch { return ''; } };
  let kind = req.headers['x-kind'];
  let mime = String(req.headers['x-mime'] || '').split(';')[0].trim().toLowerCase().slice(0, 100);
  const name = dec(req.headers['x-filename']).replace(/[\\/\r\n]/g, '_').slice(0, 120) || 'файл';
  const caption = dec(req.headers['x-text']).trim().slice(0, 1000);
  let duration = null;
  if (kind === 'image') { const m = sniffImage(b); if (m) mime = m; else kind = 'file'; }
  else if (kind === 'voice') {
    if (!/^audio\/(webm|mp4|ogg|mpeg|aac|x-m4a|wav|x-wav)$/.test(mime)) return bad(res, 'Неподдерживаемый формат записи');
    duration = Math.max(0, Math.min(600, parseInt(req.headers['x-duration']) || 0));
  } else kind = 'file';
  if (kind === 'file') mime = mime || 'application/octet-stream';
  const f = (await pool.query('INSERT INTO files(chat_id,user_id,kind,name,mime,size,duration,data) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id', [cid, req.uid, kind, name, mime, b.length, duration, b])).rows[0];
  const mid = (await pool.query('INSERT INTO messages(chat_id,user_id,text,file_id) VALUES($1,$2,$3,$4) RETURNING id', [cid, req.uid, caption, f.id])).rows[0].id;
  const m = (await pool.query(MSG_SEL + ' WHERE m.id=$1', [mid])).rows[0];
  push(await memberIds(cid), { type: 'message', chat_id: cid, message: m });
  res.json(m);
}));
app.get('/api/files/:id', auth, ah(async (req, res) => {
  const id = parseInt(req.params.id);
  const f = Number.isInteger(id) ? (await pool.query('SELECT * FROM files WHERE id=$1', [id])).rows[0] : null;
  if (!f || !(await isMember(f.chat_id, req.uid))) return bad(res, 'Файл не найден', 404);
  if (!f.data) return bad(res, 'Файл уже удалён', 410);
  const h = { 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, max-age=31536000, immutable' };
  if (f.kind === 'file') {
    h['Content-Type'] = 'application/octet-stream';
    h['Content-Disposition'] = "attachment; filename*=UTF-8''" + encodeURIComponent(f.name).replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16));
  } else h['Content-Type'] = f.mime;
  res.set(h).send(f.data);
}));

// ---------- установка как приложение ----------
app.get('/manifest.webmanifest', (req, res) => {
  res.type('application/manifest+json').json({
    name: APP, short_name: APP.slice(0, 12), start_url: '/#/im', scope: '/', display: 'standalone',
    background_color: '#edeef0', theme_color: '#5181b8',
    icons: [
      { src: '/icon-192.png', sizes: '192x192', type: 'image/png' },
      { src: '/icon-512.png', sizes: '512x512', type: 'image/png' },
      { src: '/icon-maskable-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
    ],
  });
});

// смена пароля
app.post('/api/me/password', auth, limit(10, 600000), ah(async (req, res) => {
  const oldPw = String(req.body.old || ''), pw = String(req.body.password || '');
  if (pw.length < 8 || pw.length > 100) return bad(res, 'Новый пароль: от 8 до 100 символов');
  const u = (await pool.query('SELECT pass_hash FROM users WHERE id=$1', [req.uid])).rows[0];
  if (!u || !(await bcrypt.compare(oldPw, u.pass_hash))) return bad(res, 'Текущий пароль неверный', 403);
  await pool.query('UPDATE users SET pass_hash=$1 WHERE id=$2', [await bcrypt.hash(pw, 10), req.uid]);
  res.json({ ok: true });
}));

app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => {
  if (err.status && err.status < 500) return bad(res, err.status === 413 ? 'Слишком большой запрос' : 'Неверный запрос', err.status);
  console.error(err); bad(res, 'Ошибка сервера', 500);
});

// ---------- WebSocket: мгновенная доставка ----------
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
const online = new Map(); // userId -> Set<ws>

function broadcast(obj) {
  const s = JSON.stringify(obj);
  for (const set of online.values()) set.forEach(w => w.readyState === 1 && w.send(s));
}
function push(uids, obj) {
  const s = JSON.stringify(obj);
  for (const u of uids) (online.get(u) || []).forEach(w => w.readyState === 1 && w.send(s));
}
wss.on('connection', (ws, req) => {
  let uid;
  try { uid = jwt.verify(new URL(req.url, 'http://x').searchParams.get('token'), SECRET).uid; } catch { return ws.close(4001); }
  const first = !online.has(uid);
  if (first) online.set(uid, new Set());
  online.get(uid).add(ws);
  if (first) broadcast({ type: 'presence', id: uid, on: true });
  pool.query('UPDATE users SET last_seen=now() WHERE id=$1', [uid]).catch(() => {});
  ws.alive = true;
  ws.on('pong', () => { ws.alive = true; });
  ws.on('message', async raw => {
    try {
      if (raw.length > 200) return;
      const d = JSON.parse(raw), now = Date.now();
      if (d.type !== 'typing' || !Number.isInteger(d.chat) || now - (ws.lt || 0) < 1500) return;
      ws.lt = now;
      if (!(await isMember(d.chat, uid))) return;
      push((await memberIds(d.chat)).filter(x => x !== uid), { type: 'typing', chat_id: d.chat, id: uid });
    } catch (e) { /* игнорируем мусор */ }
  });
  ws.on('close', () => {
    const s = online.get(uid); if (s) { s.delete(ws); if (!s.size) { online.delete(uid); broadcast({ type: 'presence', id: uid, on: false }); } }
    pool.query('UPDATE users SET last_seen=now() WHERE id=$1', [uid]).catch(() => {});
  });
});
setInterval(() => wss.clients.forEach(w => { if (!w.alive) return w.terminate(); w.alive = false; w.ping(); }), 30000);

// Все вложения живут сутки, потом их содержимое удаляется из базы (в чате остаётся пометка)
async function cleanup() {
  try {
    const r = await pool.query("UPDATE files SET data=NULL WHERE data IS NOT NULL AND created_at < now() - interval '1 day'");
    if (r.rowCount) console.log('Удалено вложений: ' + r.rowCount);
  } catch (e) { console.error('cleanup:', e.message); }
}
pool.query(SCHEMA).then(() => {
  cleanup(); setInterval(cleanup, 10 * 60 * 1000);
  server.listen(PORT, () => console.log(APP_NAME + ' запущен на порту ' + PORT));
}).catch(e => { console.error('Не удалось подключиться к базе:', e.message); process.exit(1); });
