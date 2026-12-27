const fs = require('fs');
const express = require('express'), http = require('http'), path = require('path'), crypto = require('crypto');
const { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
// «версия» сайта: меняется только после настоящего обновления файлов, а не при каждом пробуждении сервера
const mt = f => { try { return fs.statSync(path.join(__dirname, f)).mtimeMs; } catch (e) { return 0; } };
const BUILD = (process.env.RENDER_GIT_COMMIT || '') + ':' + mt('public/index.html') + ':' + mt('server.js');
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
ALTER TABLE users ADD COLUMN IF NOT EXISTS show_online TEXT NOT NULL DEFAULT 'all';
ALTER TABLE users ADD COLUMN IF NOT EXISTS who_writes TEXT NOT NULL DEFAULT 'all';
ALTER TABLE users ADD COLUMN IF NOT EXISTS show_lists TEXT NOT NULL DEFAULT 'all';
ALTER TABLE users ADD COLUMN IF NOT EXISTS token_v INT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS blocks(user_id INT REFERENCES users(id) ON DELETE CASCADE, blocked_id INT REFERENCES users(id) ON DELETE CASCADE, created_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(user_id, blocked_id));
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS push_subs(id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, endpoint TEXT UNIQUE NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now());
ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_to BIGINT REFERENCES messages(id) ON DELETE SET NULL;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS service BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE chats ADD COLUMN IF NOT EXISTS avatar BYTEA;
ALTER TABLE chats ADD COLUMN IF NOT EXISTS avatar_v BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS delete_at TIMESTAMPTZ;
ALTER TABLE posts ADD COLUMN IF NOT EXISTS removed TEXT;
ALTER TABLE comments ADD COLUMN IF NOT EXISTS removed TEXT;
CREATE TABLE IF NOT EXISTS penalties(id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', evidence TEXT, by_admin INT, auto BOOLEAN NOT NULL DEFAULT false, pending BOOLEAN NOT NULL DEFAULT false, evasion BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ DEFAULT now(), ends_at TIMESTAMPTZ, lifted_at TIMESTAMPTZ, lifted_by INT, expired_notified BOOLEAN NOT NULL DEFAULT false);
CREATE INDEX IF NOT EXISTS penalties_user ON penalties(user_id, id DESC);
CREATE TABLE IF NOT EXISTS user_fp(user_id INT REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, value TEXT NOT NULL, last_seen TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(user_id, kind, value));
CREATE TABLE IF NOT EXISTS net_bans(id SERIAL PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, user_id INT, created_at TIMESTAMPTZ DEFAULT now(), UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS appeals(id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, penalty_id INT REFERENCES penalties(id) ON DELETE CASCADE, text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new', created_at TIMESTAMPTZ DEFAULT now(), decided_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS reports(id SERIAL PRIMARY KEY, reporter_id INT REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, target_id BIGINT NOT NULL, user_id INT, reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new', created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS bad_words(word TEXT PRIMARY KEY, weight INT NOT NULL);
ALTER TABLE users ADD COLUMN IF NOT EXISTS emoji TEXT;
CREATE TABLE IF NOT EXISTS user_badges(user_id INT REFERENCES users(id) ON DELETE CASCADE, badge TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(user_id, badge));
CREATE TABLE IF NOT EXISTS gifts(id SERIAL PRIMARY KEY, from_id INT REFERENCES users(id) ON DELETE CASCADE, to_id INT REFERENCES users(id) ON DELETE CASCADE, gift TEXT NOT NULL, message TEXT NOT NULL DEFAULT '', anon BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX IF NOT EXISTS gifts_to ON gifts(to_id, id DESC);
CREATE TABLE IF NOT EXISTS msg_reactions(message_id BIGINT REFERENCES messages(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, emoji TEXT NOT NULL, PRIMARY KEY(message_id, user_id));
ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
ALTER TABLE members ADD COLUMN IF NOT EXISTS muted BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE members ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS coins INT NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS bonus_day DATE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS bonus_streak INT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS coin_tx(id BIGSERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, delta INT NOT NULL, reason TEXT NOT NULL, ref_user INT, created_at TIMESTAMPTZ DEFAULT now());
CREATE INDEX IF NOT EXISTS coin_tx_user ON coin_tx(user_id, id DESC);
`;

// ---------- вспомогательное ----------
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const sign = u => jwt.sign({ uid: u.id, v: u.token_v || 0 }, SECRET, { expiresIn: '30d' });
const ADMIN_ID = parseInt(process.env.ADMIN_USER_ID) || 1; // можно задать другой аккаунт переменной ADMIN_USER_ID
const ACTIVE = "p.lifted_at IS NULL AND (p.pending OR p.kind='ban' OR p.ends_at > now())";
const vcache = new Map(); // uid -> { v, t, fz }: версия токенов и действующее наказание
async function activePenalty(uid) {
  return (await pool.query(`SELECT p.* FROM penalties p WHERE p.user_id=$1 AND ${ACTIVE} ORDER BY (p.kind='ban') DESC, p.id DESC LIMIT 1`, [uid])).rows[0] || null;
}
async function getState(uid) {
  const c = vcache.get(uid);
  if (c && Date.now() - c.t < 60000 && !(c.fz && c.fz.ends_at && !c.fz.pending && new Date(c.fz.ends_at) <= new Date())) return c;
  const r = await pool.query('SELECT token_v FROM users WHERE id=$1', [uid]);
  if (!r.rowCount) throw new Error('no user');
  const e = { v: r.rows[0].token_v, t: Date.now(), fz: await activePenalty(uid) };
  vcache.set(uid, e);
  return e;
}
async function verifyToken(t) {
  const p = jwt.verify(String(t || ''), SECRET);
  const st = await getState(p.uid);
  if ((p.v || 0) !== st.v) throw new Error('revoked');
  if (st.fz) throw new Error('frozen');
  return p.uid;
}
// IP и признаки устройства: нужны, чтобы нельзя было обойти блокировку новым аккаунтом
const hdr = (req, n) => { const v = String(req.headers[n] || '').trim(); return /^[A-Za-z0-9_-]{8,64}$/.test(v) ? v : null; };
const clientIp = req => String(req.headers['cf-connecting-ip'] || String(req.headers['x-forwarded-for'] || '').split(',')[0] || req.ip || '').trim().slice(0, 64);
const fpSeen = new Map();
function observe(req, uid) {
  const items = [['ip', clientIp(req)], ['device', hdr(req, 'x-device')], ['hw', hdr(req, 'x-hw')], ['ua', String(req.headers['user-agent'] || '').slice(0, 200)]].filter(x => x[1]);
  for (const [k, v] of items) {
    const key = uid + '|' + k + '|' + v;
    if (Date.now() - (fpSeen.get(key) || 0) < 600000) continue;
    fpSeen.set(key, Date.now());
    pool.query('INSERT INTO user_fp(user_id,kind,value) VALUES($1,$2,$3) ON CONFLICT(user_id,kind,value) DO UPDATE SET last_seen=now()', [uid, k, v]).catch(() => {});
  }
}
setInterval(() => fpSeen.clear(), 3600 * 1000);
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

async function auth(req, res, next) {
  try { req.uid = await verifyToken((req.headers.authorization || '').slice(7)); observe(req, req.uid); next(); }
  catch (e) { res.status(401).json({ error: e.message === 'frozen' ? 'Аккаунт заморожен' : 'Войдите заново', frozen: e.message === 'frozen' }); }
}
const adminOnly = (req, res, next) => req.uid === ADMIN_ID ? next() : bad(res, 'Нет доступа', 403);
const isMember = async (chat, uid) => (await pool.query('SELECT 1 FROM members WHERE chat_id=$1 AND user_id=$2', [chat, uid])).rowCount > 0;
const memberIds = async chat => (await pool.query('SELECT user_id FROM members WHERE chat_id=$1', [chat])).rows.map(r => r.user_id);
// сообщение вместе с данными о вложении (сам файл не отдаём, его скачивают отдельно)
const MSG_SEL = `SELECT m.id,m.user_id,u.name,u.avatar_v AS av,m.text,m.created_at,m.edited_at,m.service,
  (SELECT json_build_object('id',r.id,'name',ru.name,'text',left(r.text,120),'kind',rf.kind,'fname',rf.name) FROM messages r JOIN users ru ON ru.id=r.user_id LEFT JOIN files rf ON rf.id=r.file_id WHERE r.id=m.reply_to) AS reply,
  (SELECT COALESCE(json_object_agg(emoji,uids),'{}'::json) FROM (SELECT emoji,json_agg(user_id) AS uids FROM msg_reactions WHERE message_id=m.id GROUP BY emoji) t) AS reactions,
  CASE WHEN f.id IS NULL THEN NULL ELSE json_build_object('id',f.id,'name',f.name,'mime',f.mime,'size',f.size,'kind',f.kind,'duration',f.duration,'gone',(f.data IS NULL)) END AS file
  FROM messages m JOIN users u ON u.id=m.user_id LEFT JOIN files f ON f.id=m.file_id`;
const emailOk = e => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e) && e.length <= 200;

// ---------- приложение ----------
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));
app.get('/health', (_, res) => res.send('ok'));
app.get('/api/version', (_, res) => res.set('Cache-Control', 'no-store').json({ v: BUILD }));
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
    const ev = await evasionCheck(req, u);
    if (ev) return res.status(403).json({ error: 'Аккаунт заморожен', freeze: penaltyInfo(ev) });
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
  const ev = await evasionCheck(req, u);
  if (ev) return res.status(403).json({ error: 'Аккаунт заморожен', freeze: penaltyInfo(ev) });
  res.json({ token: sign(u), user: u });
}));

app.post('/api/login', limit(10, 600000), ah(async (req, res) => {
  const login = String(req.body.login || req.body.email || '').trim().toLowerCase().replace(/^@/, '');
  const u = (await pool.query('SELECT * FROM users WHERE email=$1 OR lower(username)=$1', [login])).rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.pass_hash))) return bad(res, 'Неверный логин или пароль', 401);
  const fz = await activePenalty(u.id);
  if (fz) return res.status(403).json({ error: 'Аккаунт заморожен', freeze: penaltyInfo(fz) });
  observe(req, u.id);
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
    SELECT c.id, c.title, c.is_group, c.avatar_v AS gav,
      (SELECT json_agg(json_build_object('id',u.id,'name',u.name,'av',u.avatar_v) ORDER BY u.id) FROM members m2 JOIN users u ON u.id=m2.user_id WHERE m2.chat_id=c.id) AS members,
      (SELECT json_build_object('id',m.id,'text',COALESCE(NULLIF(m.text,''),CASE f.kind WHEN 'image' THEN '📷 Фото' WHEN 'voice' THEN '🎤 Голосовое сообщение' WHEN 'file' THEN '📎 '||f.name ELSE '' END),'user_id',m.user_id,'created_at',m.created_at) FROM messages m LEFT JOIN files f ON f.id=m.file_id WHERE m.chat_id=c.id ORDER BY m.id DESC LIMIT 1) AS last,
      (SELECT count(*) FROM messages m WHERE m.chat_id=c.id AND m.id>me.last_read AND m.user_id<>$1)::int AS unread,
      me.muted, me.pinned,
      (SELECT m3.last_read FROM members m3 WHERE m3.chat_id=c.id AND m3.user_id<>$1 LIMIT 1)::text AS other_read
    FROM chats c JOIN members me ON me.chat_id=c.id AND me.user_id=$1
    ORDER BY me.pinned DESC, COALESCE((SELECT max(id) FROM messages WHERE chat_id=c.id),0) DESC, c.id DESC`, [req.uid]);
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
    const ge = await dmGuard(req.uid, ids[0], true); if (ge) return bad(res, ge, 403);
  } else {
    const gg = await groupGuard(req.uid, ids); if (gg) return bad(res, gg, 403);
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
  const ge = await chatGuard(cid, req.uid); if (ge) return bad(res, ge, 403);
  let rt = parseInt(req.body.reply_to);
  if (Number.isInteger(rt) && !(await pool.query('SELECT 1 FROM messages WHERE id=$1 AND chat_id=$2', [rt, cid])).rowCount) rt = null;
  const mid = (await pool.query('INSERT INTO messages(chat_id,user_id,text,reply_to) VALUES($1,$2,$3,$4) RETURNING id', [cid, req.uid, text, Number.isInteger(rt) ? rt : null])).rows[0].id;
  const m = (await pool.query(MSG_SEL + ' WHERE m.id=$1', [mid])).rows[0];
  push(await memberIds(cid), { type: 'message', chat_id: cid, message: m });
  pushMessage(cid, m).catch(() => {});
  res.json(m);
}));

app.post('/api/chats/:id/read', auth, ah(async (req, res) => {
  const cid = parseInt(req.params.id);
  const r = await pool.query('UPDATE members SET last_read=(SELECT COALESCE(max(id),0) FROM messages WHERE chat_id=$1) WHERE chat_id=$1 AND user_id=$2 RETURNING last_read', [cid, req.uid]);
  if (r.rowCount) push(await memberIds(cid), { type: 'read', chat_id: cid, user_id: req.uid, last: String(r.rows[0].last_read) }); // собеседник увидит «прочитано»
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
  const pr = (await pool.query('SELECT show_online,show_lists FROM users WHERE id=$1', [p.id])).rows[0], fr = p.relation === 'friends';
  if (!(p.self || pr.show_online === 'all' || (pr.show_online === 'friends' && fr))) { p.online = false; p.last_seen = null; }
  p.can_lists = p.self || pr.show_lists === 'all' || (pr.show_lists === 'friends' && fr);
  p.blocked = null;
  if (!p.self) {
    const b = (await pool.query('SELECT EXISTS(SELECT 1 FROM blocks WHERE user_id=$1 AND blocked_id=$2) AS me, EXISTS(SELECT 1 FROM blocks WHERE user_id=$2 AND blocked_id=$1) AS them', [req.uid, p.id])).rows[0];
    p.blocked = b.me ? 'me' : b.them ? 'them' : null;
  }
  p.freeze = penaltyInfo(await activePenalty(p.id));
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
const postSel = me => `SELECT p.id,p.community_id,p.text,p.removed,p.created_at,c.name AS cname,c.avatar_v AS cav,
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
  if (moderate(name + ' ' + String(b.description || ''))) return { error: 'Название или описание нарушает правила сайта' };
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
  if (!(await canLists(req.uid, of))) return bad(res, 'Пользователь скрыл этот список', 403);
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
  const mod = await autoPunish(req.uid, text, 'запись в сообществе №' + c.id);
  const pid = (await pool.query('INSERT INTO posts(community_id,user_id,text,removed) VALUES($1,$2,$3,$4) RETURNING id', [c.id, req.uid, mod ? '' : text, mod ? 'auto' : null])).rows[0].id;
  const row = (await pool.query(postSel('$2') + ' WHERE p.id=$1', [pid, req.uid])).rows[0];
  if (mod) row.freeze = penaltyInfo(mod.p);
  res.json(row);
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
const CM_SEL = 'SELECT k.id,k.post_id,k.user_id,u.name,u.avatar_v AS av,k.text,k.removed,k.created_at FROM comments k JOIN users u ON u.id=k.user_id';
app.get('/api/posts/:id/comments', auth, ah(async (req, res) => {
  const id = parseInt(req.params.id);
  if (!Number.isInteger(id)) return bad(res, 'Запись не найдена', 404);
  res.json((await pool.query(CM_SEL + ' WHERE k.post_id=$1 ORDER BY k.id LIMIT 200', [id])).rows);
}));
app.post('/api/posts/:id/comments', auth, limit(60, 600000), ah(async (req, res) => {
  const id = parseInt(req.params.id), text = String(req.body.text || '').trim();
  if (!Number.isInteger(id) || !(await pool.query('SELECT 1 FROM posts WHERE id=$1', [id])).rowCount) return bad(res, 'Запись не найдена', 404);
  if (!text || text.length > 1000) return bad(res, 'Комментарий пустой или длиннее 1000 символов');
  const mod = await autoPunish(req.uid, text, 'комментарий к записи №' + id);
  const kid = (await pool.query('INSERT INTO comments(post_id,user_id,text,removed) VALUES($1,$2,$3,$4) RETURNING id', [id, req.uid, mod ? '' : text, mod ? 'auto' : null])).rows[0].id;
  const row = (await pool.query(CM_SEL + ' WHERE k.id=$1', [kid])).rows[0];
  if (mod) row.freeze = penaltyInfo(mod.p);
  res.json(row);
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
app.get('/api/online', auth, ah(async (req, res) => {
  const ids = [...online.keys()];
  if (!ids.length) return res.json([]);
  res.json((await pool.query(`SELECT u.id FROM users u WHERE u.id=ANY($1::int[]) AND (u.id=$2 OR u.show_online='all' OR (u.show_online='friends' AND EXISTS(SELECT 1 FROM friends f WHERE f.user_id=u.id AND f.friend_id=$2)))`, [ids, req.uid])).rows.map(r => r.id));
}));

// ---------- модерация: наказания, автоматика, жалобы ----------
function penaltyInfo(p) {
  return p ? { id: p.id, kind: p.kind, pending: !!p.pending, auto: !!p.auto, by: p.auto ? 'auto' : 'admin', reason: p.reason, created_at: p.created_at, ends_at: p.ends_at, lifted_at: p.lifted_at || null, evasion: !!p.evasion } : null;
}
async function applyPenalty({ uid, kind, minutes, reason, evidence, byAdmin, auto, pending, evasion }) {
  if (uid === ADMIN_ID) return null;
  const ends = kind === 'freeze' && !pending ? new Date(Date.now() + minutes * 60000) : null;
  const p = (await pool.query('INSERT INTO penalties(user_id,kind,reason,evidence,by_admin,auto,pending,evasion,ends_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *',
    [uid, kind, reason, evidence || null, byAdmin || null, !!auto, !!pending, !!evasion, ends])).rows[0];
  const v = (await pool.query('UPDATE users SET token_v=token_v+1 WHERE id=$1 RETURNING token_v', [uid])).rows[0].token_v; // все сессии сбрасываются
  vcache.set(uid, { v, t: Date.now(), fz: p });
  closeSockets(uid);
  broadcast({ type: 'freeze', id: uid, on: true });
  return p;
}
async function liftPenalties(uid, by) {
  await pool.query('UPDATE penalties SET lifted_at=now(), lifted_by=$2 WHERE user_id=$1 AND lifted_at IS NULL', [uid, by || null]);
  vcache.delete(uid);
  broadcast({ type: 'freeze', id: uid, on: false });
}
async function evasionCheck(req, u) {
  observe(req, u.id);
  const vals = [['ip', clientIp(req)], ['device', hdr(req, 'x-device')], ['hw', hdr(req, 'x-hw')]].filter(x => x[1]);
  if (!vals.length) return null;
  const hit = (await pool.query(`SELECT kind FROM net_bans WHERE (kind,value) IN (${vals.map((_, i) => `($${i * 2 + 1},$${i * 2 + 2})`).join(',')})`, vals.flat())).rows.map(r => r.kind);
  if (!hit.length) return null;
  const names = { ip: 'IP-адреса', device: 'браузера', hw: 'устройства' };
  const p = await applyPenalty({ uid: u.id, kind: 'ban', auto: true, evasion: true, reason: 'Обход блокировки: регистрация с заблокированного ' + hit.map(k => names[k]).join(', ') + '. Аккаунт будет удалён через час.' });
  await pool.query("UPDATE users SET delete_at=now()+interval '1 hour' WHERE id=$1", [u.id]);
  return p;
}

// Автомодерация: мат в записях и комментариях сообществ
const LAT = { a: 'а', b: 'в', c: 'с', e: 'е', h: 'н', k: 'к', m: 'м', o: 'о', p: 'р', t: 'т', x: 'х', y: 'у', '0': 'о', '3': 'з', '@': 'а' };
const L = '[а-я]*';
const PAT = [
  [3, new RegExp('^(на|по|ни|о|за|до|вы|от|раз|рас|при|пре|под)?ху(й|и|е|я|ю)' + L + '$')],
  [3, new RegExp('^' + L + 'пизд' + L + '$')],
  [3, new RegExp('^(за|вы|по|на|от|раз|объ|под|при|до|пере|недо|у|про)?еб(а|у|и|е|ы|ну|ят|ал|ан|ли|ло|ть|ут|ис|нь|ля)' + L + '$')],
  [3, new RegExp('^(за|вы|по|рас|от)?бля(д|т)' + L + '$')],
  [3, /^(бля|блять|блеат[а-я]*)$/],
  [3, new RegExp('^(за|вы|по|рас|на|от)?(пидор|пидар|пидр|педик)' + L + '$')],
  [3, new RegExp('^(гондон|залуп|мудак|мудил|мудозвон|шлюх|шалав|дроч|долбоеб|еблан)' + L + '$')],
  [2, new RegExp('^(сука|суки|суку|суке|сукой|сучк' + L + '|сучар' + L + ')$')],
  [1, new RegExp('^(говн|дерьм|жоп|сран|срат|дебил|идиот|сволоч|придур|ублюд)' + L + '$')],
  [1, /^(лох|лохи|чмо|тварь|твари|падла|падлюка|урод|уроды)$/],
];
const HEAVY_RE = /^(нигг?ер[а-я]*|чурк[а-я]*|черномаз[а-я]*|узкоглаз[а-я]*|жид(ы|а|у|ов|ам|ами|е)?|хач(и|ей|ам|а|у)?)$/;
const THREAT_RE = /(^| )(убью (тебя|вас|его|ее|их|всех)|убей себя|убейся|сдохни|сдохните|повесься|вскройся|выпей яд|найду и убью|зарежу (тебя|вас)|удавись)( |$)/;
let CUSTOM = new Map(); // слова, добавленные администратором
const norm = t => String(t).toLowerCase().replace(/ё/g, 'е').replace(/[a-z0-9@]/g, c => LAT[c] || c);
async function loadWords() {
  try { CUSTOM = new Map((await pool.query('SELECT word,weight FROM bad_words')).rows.map(r => [r.word, r.weight])); } catch (e) { console.error('words:', e.message); }
}
function moderate(text) {
  const n = norm(text).replace(/(.)\1+/g, '$1'); // «хуууй» -> «хуй»
  let score = 0, heavy = false; const hits = [];
  for (const t of n.split(/[^а-яa-z]+/).filter(Boolean)) {
    if (CUSTOM.has(t)) { const w = CUSTOM.get(t); if (w >= 10) heavy = true; else score += w; hits.push(t); continue; }
    if (HEAVY_RE.test(t)) { heavy = true; hits.push(t); continue; }
    for (const [w, re] of PAT) if (re.test(t)) { score += w; hits.push(t); break; }
  }
  if (THREAT_RE.test(' ' + n.replace(/[^а-я]+/g, ' ').trim() + ' ')) { heavy = true; hits.push('угроза'); }
  return score || heavy ? { score, heavy, hits } : null;
}
const minutesFor = s => s <= 1 ? 20 : s === 2 ? 30 : s === 3 ? 45 : s <= 5 ? 60 : s <= 8 ? 75 : 90;
async function autoPunish(uid, text, where) {
  if (uid === ADMIN_ID) return null;
  const r = moderate(text);
  if (!r) return null;
  const evidence = `[${where}] ${text}`.slice(0, 300);
  if (r.heavy) return { p: await applyPenalty({ uid, kind: 'freeze', pending: true, auto: true, evidence, reason: 'Тяжёлое нарушение правил (автоматически): заморозка до решения администратора' }), pending: true };
  const minutes = minutesFor(r.score);
  return { p: await applyPenalty({ uid, kind: 'freeze', minutes, auto: true, evidence, reason: 'Нецензурная лексика в сообществе (автоматически)' }), minutes };
}
async function modJob() {
  try {
    const r = await pool.query("UPDATE penalties SET expired_notified=true WHERE kind='freeze' AND NOT pending AND lifted_at IS NULL AND ends_at<=now() AND NOT expired_notified RETURNING user_id");
    for (const x of r.rows) { vcache.delete(x.user_id); broadcast({ type: 'freeze', id: x.user_id, on: false }); }
    await pool.query('DELETE FROM users WHERE delete_at IS NOT NULL AND delete_at<now()'); // вторые аккаунты, обходящие блокировку
  } catch (e) { console.error('modJob:', e.message); }
}

// ---------- приватность, блокировки ----------
async function dmGuard(uid, otherId, start) {
  const r = (await pool.query(`SELECT u.who_writes,
    EXISTS(SELECT 1 FROM blocks WHERE user_id=$2 AND blocked_id=$1) AS blocked_me,
    EXISTS(SELECT 1 FROM blocks WHERE user_id=$1 AND blocked_id=$2) AS blocked_by_me,
    EXISTS(SELECT 1 FROM friends WHERE user_id=$2 AND friend_id=$1) AS friends
    FROM users u WHERE u.id=$2`, [uid, otherId])).rows[0];
  if (!r) return 'Пользователь не найден';
  if (r.blocked_by_me) return 'Вы заблокировали этого пользователя';
  if (r.blocked_me) return 'Пользователь ограничил вам доступ';
  if (start && r.who_writes === 'friends' && !r.friends) return 'Этот человек принимает новые диалоги только от друзей';
  return null;
}
async function chatGuard(cid, uid) {
  const r = (await pool.query('SELECT c.is_group, (SELECT user_id FROM members WHERE chat_id=c.id AND user_id<>$2 LIMIT 1) AS other FROM chats c WHERE c.id=$1', [cid, uid])).rows[0];
  return !r || r.is_group || !r.other ? null : dmGuard(uid, r.other, false);
}
async function groupGuard(uid, ids) {
  const r = await pool.query(`SELECT u.name FROM users u WHERE u.id=ANY($1::int[]) AND (
    EXISTS(SELECT 1 FROM blocks b WHERE (b.user_id=u.id AND b.blocked_id=$2) OR (b.user_id=$2 AND b.blocked_id=u.id))
    OR (u.who_writes='friends' AND NOT EXISTS(SELECT 1 FROM friends f WHERE f.user_id=u.id AND f.friend_id=$2)))`, [ids, uid]);
  return r.rowCount ? 'Нельзя добавить в беседу: ' + r.rows.map(x => x.name).join(', ') : null;
}
async function canLists(viewer, owner) {
  if (viewer === owner) return true;
  const r = (await pool.query('SELECT u.show_lists, EXISTS(SELECT 1 FROM friends f WHERE f.user_id=u.id AND f.friend_id=$2) AS fr FROM users u WHERE u.id=$1', [owner, viewer])).rows[0];
  return !!r && (r.show_lists === 'all' || (r.show_lists === 'friends' && r.fr));
}
async function presence(uid, on) {
  const r = (await pool.query('SELECT show_online FROM users WHERE id=$1', [uid])).rows[0];
  if (!r) return;
  let to = [];
  if (r.show_online === 'all') to = [...online.keys()];
  else if (r.show_online === 'friends') to = (await pool.query('SELECT friend_id FROM friends WHERE user_id=$1', [uid])).rows.map(x => x.friend_id).filter(x => online.has(x));
  push(to, { type: 'presence', id: uid, on });
}
function closeSockets(uid) { (online.get(uid) || []).forEach(w => w.close(4001)); }

// ---------- push-уведомления (работают, когда сайт закрыт) ----------
let webpush = null; try { webpush = require('web-push'); } catch (e) { console.log('web-push не установлен: push-уведомления отключены'); }
let pushOn = false, VAPID_PUB = '';
function genVapid() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pub = publicKey.export({ format: 'jwk' }), prv = privateKey.export({ format: 'jwk' });
  const b = x => Buffer.from(x, 'base64url');
  return { publicKey: Buffer.concat([Buffer.from([4]), b(pub.x), b(pub.y)]).toString('base64url'), privateKey: prv.d };
}
async function initPush() {
  if (!webpush) return;
  try {
    let pub = process.env.VAPID_PUBLIC_KEY, prv = process.env.VAPID_PRIVATE_KEY;
    if (!pub || !prv) { // ключи создаются сами при первом запуске и хранятся в базе
      const m = Object.fromEntries((await pool.query("SELECT key,value FROM kv WHERE key IN ('vapid_pub','vapid_prv')")).rows.map(x => [x.key, x.value]));
      if (m.vapid_pub && m.vapid_prv) { pub = m.vapid_pub; prv = m.vapid_prv; }
      else {
        const k = genVapid(); pub = k.publicKey; prv = k.privateKey;
        await pool.query("INSERT INTO kv(key,value) VALUES('vapid_pub',$1),('vapid_prv',$2) ON CONFLICT(key) DO NOTHING", [pub, prv]);
      }
    }
    webpush.setVapidDetails(process.env.PUSH_CONTACT || process.env.RENDER_EXTERNAL_URL || 'mailto:admin@example.com', pub, prv);
    VAPID_PUB = pub; pushOn = true;
  } catch (e) { console.error('push init:', e.message); }
}
async function sendPush(uids, payload) {
  if (!pushOn || !uids.length) return;
  const subs = (await pool.query('SELECT id,endpoint,p256dh,auth FROM push_subs WHERE user_id=ANY($1::int[])', [uids])).rows;
  const body = JSON.stringify(payload);
  await Promise.all(subs.map(async s => {
    try { await webpush.sendNotification({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } }, body, { TTL: 3600 }); }
    catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) await pool.query('DELETE FROM push_subs WHERE id=$1', [s.id]).catch(() => {});
      else console.error('push:', e.statusCode || e.message);
    }
  }));
}
// push получают только те, кто сейчас не на сайте (у онлайн-пользователей работает обычное уведомление)
async function pushMessage(cid, m) {
  if (!pushOn) return;
  const muted = new Set((await pool.query('SELECT user_id FROM members WHERE chat_id=$1 AND muted', [cid])).rows.map(r => r.user_id));
  const ids = (await memberIds(cid)).filter(x => x !== m.user_id && !online.has(x) && !muted.has(x));
  if (!ids.length) return;
  const c = (await pool.query('SELECT is_group,title FROM chats WHERE id=$1', [cid])).rows[0];
  const what = m.text || (m.file ? ({ image: '📷 Фото', voice: '🎤 Голосовое сообщение' })[m.file.kind] || '📎 ' + m.file.name : '');
  await sendPush(ids, { title: c.is_group ? (c.title || 'Беседа') : m.name, body: (c.is_group ? m.name + ': ' : '') + what.slice(0, 120), tag: 'chat' + cid, url: '/#/chat/' + cid });
}
async function pushFrom(toId, fromId, title, suffix, url) {
  if (!pushOn || online.has(toId)) return;
  const n = (await pool.query('SELECT name FROM users WHERE id=$1', [fromId])).rows[0];
  if (n) await sendPush([toId], { title, body: n.name + suffix, tag: 'fr', url });
}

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
  if (!(await canLists(req.uid, of))) return bad(res, 'Пользователь скрыл этот список', 403);
  res.json((await pool.query(`SELECT ${PERSON} FROM friends f JOIN users u ON u.id=f.friend_id WHERE f.user_id=$1 ORDER BY lower(u.name) LIMIT 500`, [of])).rows);
}));
app.get('/api/friends/requests', auth, ah(async (req, res) => {
  const incoming = (await pool.query(`SELECT ${PERSON} FROM friend_requests r JOIN users u ON u.id=r.from_id WHERE r.to_id=$1 AND r.state='pending' ORDER BY r.created_at DESC`, [req.uid])).rows;
  const outgoing = (await pool.query(`SELECT ${PERSON} FROM friend_requests r JOIN users u ON u.id=r.to_id WHERE r.from_id=$1 ORDER BY r.created_at DESC`, [req.uid])).rows;
  res.json({ incoming, outgoing });
}));
app.post('/api/friends/add', auth, limit(60, 600000), ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  if ((await pool.query('SELECT 1 FROM blocks WHERE (user_id=$1 AND blocked_id=$2) OR (user_id=$2 AND blocked_id=$1)', [req.uid, id])).rowCount) return bad(res, 'Нельзя отправить заявку этому пользователю', 403);
  const rel = await relation(req.uid, id);
  if (rel === 'friends') return res.json({ relation: rel });
  // если этот человек уже отправлял заявку мне, мы сразу становимся друзьями
  if ((await pool.query('SELECT 1 FROM friend_requests WHERE from_id=$1 AND to_id=$2', [id, req.uid])).rowCount) {
    await makeFriends(req.uid, id); push([id], { type: 'friends' }); return res.json({ relation: 'friends' });
  }
  await pool.query('INSERT INTO friend_requests(from_id,to_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [req.uid, id]);
  push([id], { type: 'friends' });
  pushFrom(id, req.uid, 'Заявка в друзья', ' хочет добавить вас в друзья', '/#/friends').catch(() => {});
  res.json({ relation: 'out' });
}));
app.post('/api/friends/accept', auth, ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  if (!(await pool.query('SELECT 1 FROM friend_requests WHERE from_id=$1 AND to_id=$2', [id, req.uid])).rowCount) return bad(res, 'Заявки нет', 404);
  await makeFriends(req.uid, id); push([id], { type: 'friends' });
  pushFrom(id, req.uid, 'Заявка принята', ' теперь у вас в друзьях', '/#/friends').catch(() => {});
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
  const ge = await chatGuard(cid, req.uid); if (ge) return bad(res, ge, 403);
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
  pushMessage(cid, m).catch(() => {});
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
  const v = (await pool.query('UPDATE users SET pass_hash=$1, token_v=token_v+1 WHERE id=$2 RETURNING token_v', [await bcrypt.hash(pw, 10), req.uid])).rows[0].token_v;
  vcache.set(req.uid, { v, t: Date.now() });
  closeSockets(req.uid);
  res.json({ ok: true, token: sign({ id: req.uid, token_v: v }) });
}));

// ---------- настройки ----------
const SETTING_VALUES = { show_online: ['all', 'friends', 'none'], who_writes: ['all', 'friends'], show_lists: ['all', 'friends', 'me'] };
app.get('/api/me/settings', auth, ah(async (req, res) => {
  res.json((await pool.query('SELECT show_online,who_writes,show_lists FROM users WHERE id=$1', [req.uid])).rows[0]);
}));
app.post('/api/me/settings', auth, ah(async (req, res) => {
  const sets = [], vals = [];
  for (const k of Object.keys(SETTING_VALUES)) {
    if (req.body[k] === undefined) continue;
    if (!SETTING_VALUES[k].includes(req.body[k])) return bad(res, 'Неверное значение');
    vals.push(req.body[k]); sets.push(`${k}=$${vals.length}`);
  }
  if (!sets.length) return bad(res, 'Нечего менять');
  vals.push(req.uid);
  await pool.query(`UPDATE users SET ${sets.join(',')} WHERE id=$${vals.length}`, vals);
  if (req.body.show_online !== undefined) {
    push([...online.keys()], { type: 'presence', id: req.uid, on: false });
    if (online.has(req.uid)) presence(req.uid, true).catch(() => {});
  }
  res.json({ ok: true });
}));
app.post('/api/me/logout-all', auth, ah(async (req, res) => {
  const v = (await pool.query('UPDATE users SET token_v=token_v+1 WHERE id=$1 RETURNING token_v', [req.uid])).rows[0].token_v;
  vcache.set(req.uid, { v, t: Date.now() });
  closeSockets(req.uid);
  res.json({ ok: true, token: sign({ id: req.uid, token_v: v }) });
}));

// чёрный список
app.get('/api/blocks', auth, ah(async (req, res) => {
  res.json((await pool.query('SELECT u.id,u.name,u.username,u.status,u.avatar_v AS av FROM blocks b JOIN users u ON u.id=b.blocked_id WHERE b.user_id=$1 ORDER BY lower(u.name)', [req.uid])).rows);
}));
app.post('/api/blocks/add', auth, ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  await pool.query('INSERT INTO blocks(user_id,blocked_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [req.uid, id]);
  await pool.query('DELETE FROM friends WHERE (user_id=$1 AND friend_id=$2) OR (user_id=$2 AND friend_id=$1)', [req.uid, id]);
  await pool.query('DELETE FROM friend_requests WHERE (from_id=$1 AND to_id=$2) OR (from_id=$2 AND to_id=$1)', [req.uid, id]);
  push([id], { type: 'friends' });
  res.json({ ok: true });
}));
app.post('/api/blocks/remove', auth, ah(async (req, res) => {
  const id = await target(req, res); if (!id) return;
  await pool.query('DELETE FROM blocks WHERE user_id=$1 AND blocked_id=$2', [req.uid, id]);
  res.json({ ok: true });
}));

// push: подписка устройства
app.get('/api/push/key', auth, (req, res) => pushOn ? res.json({ key: VAPID_PUB }) : bad(res, 'Push-уведомления на сервере не включены', 503));
app.post('/api/push/subscribe', auth, ah(async (req, res) => {
  const s = req.body.subscription || {};
  if (!s.endpoint || !s.keys || !s.keys.p256dh || !s.keys.auth || String(s.endpoint).length > 600) return bad(res, 'Неверная подписка');
  await pool.query('INSERT INTO push_subs(user_id,endpoint,p256dh,auth) VALUES($1,$2,$3,$4) ON CONFLICT(endpoint) DO UPDATE SET user_id=$1,p256dh=$3,auth=$4', [req.uid, s.endpoint, s.keys.p256dh, s.keys.auth]);
  res.json({ ok: true });
}));
app.post('/api/push/unsubscribe', auth, ah(async (req, res) => {
  await pool.query('DELETE FROM push_subs WHERE endpoint=$1 AND user_id=$2', [String(req.body.endpoint || ''), req.uid]);
  res.json({ ok: true });
}));

// ---------- беседы: название и фото могут менять все участники ----------
async function serviceMsg(cid, uid, text) {
  const mid = (await pool.query('INSERT INTO messages(chat_id,user_id,text,service) VALUES($1,$2,$3,true) RETURNING id', [cid, uid, text])).rows[0].id;
  push(await memberIds(cid), { type: 'message', chat_id: cid, message: (await pool.query(MSG_SEL + ' WHERE m.id=$1', [mid])).rows[0] });
}
async function groupMember(req, res) {
  const cid = parseInt(req.params.id);
  const c = Number.isInteger(cid) ? (await pool.query('SELECT id,is_group FROM chats WHERE id=$1', [cid])).rows[0] : null;
  if (!c || !c.is_group || !(await isMember(cid, req.uid))) { bad(res, 'Нет доступа', 403); return null; }
  return cid;
}
app.post('/api/chats/:id/title', auth, limit(20, 600000), ah(async (req, res) => {
  const cid = await groupMember(req, res); if (!cid) return;
  const title = String(req.body.title || '').trim().slice(0, 60);
  if (!title) return bad(res, 'Введите название');
  if (moderate(title)) return bad(res, 'Название нарушает правила сайта');
  await pool.query('UPDATE chats SET title=$1 WHERE id=$2', [title, cid]);
  await serviceMsg(cid, req.uid, 'изменил(а) название беседы на «' + title + '»');
  push(await memberIds(cid), { type: 'chat', chat_id: cid });
  res.json({ ok: true });
}));
app.post('/api/chats/:id/avatar', auth, limit(20, 600000), express.raw({ type: 'image/jpeg', limit: '200kb' }), ah(async (req, res) => {
  const cid = await groupMember(req, res); if (!cid) return;
  const b = req.body;
  if (!Buffer.isBuffer(b) || b.length < 100 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return bad(res, 'Нужна картинка JPEG');
  await pool.query('UPDATE chats SET avatar=$1, avatar_v=$2 WHERE id=$3', [b, Date.now(), cid]);
  await serviceMsg(cid, req.uid, 'изменил(а) фото беседы');
  push(await memberIds(cid), { type: 'chat', chat_id: cid });
  res.json({ ok: true });
}));
app.post('/api/chats/:id/avatar/delete', auth, ah(async (req, res) => {
  const cid = await groupMember(req, res); if (!cid) return;
  await pool.query('UPDATE chats SET avatar=NULL, avatar_v=NULL WHERE id=$1', [cid]);
  await serviceMsg(cid, req.uid, 'удалил(а) фото беседы');
  push(await memberIds(cid), { type: 'chat', chat_id: cid });
  res.json({ ok: true });
}));
app.get('/api/chat-avatar/:id', ah(async (req, res) => {
  const id = parseInt(req.params.id);
  const r = Number.isInteger(id) ? (await pool.query('SELECT avatar FROM chats WHERE id=$1', [id])).rows[0] : null;
  if (!r || !r.avatar) return res.status(404).end();
  res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' }).send(r.avatar);
}));

// ---------- заморозки: публичная часть ----------
app.get('/api/frozen', auth, ah(async (req, res) => {
  res.json((await pool.query(`SELECT DISTINCT ON (p.user_id) p.user_id AS id,p.kind,p.pending,p.auto,p.ends_at FROM penalties p WHERE ${ACTIVE} ORDER BY p.user_id,(p.kind='ban') DESC,p.id DESC`)).rows);
}));
app.get('/api/freeze/:uid', auth, ah(async (req, res) => {
  const id = parseInt(req.params.uid);
  res.json(Number.isInteger(id) ? penaltyInfo(await activePenalty(id)) : null);
}));
app.get('/api/penalties/:uid', auth, ah(async (req, res) => {
  const id = parseInt(req.params.uid);
  if (!Number.isInteger(id)) return bad(res, 'Неверный запрос');
  const rows = (await pool.query('SELECT * FROM penalties WHERE user_id=$1 ORDER BY id DESC LIMIT 100', [id])).rows;
  res.json(rows.map(r => Object.assign(penaltyInfo(r), req.uid === ADMIN_ID ? { evidence: r.evidence } : {})));
}));
// апелляция: подаётся со страницы входа по почте и паролю
app.post('/api/appeal', limit(5, 3600000), ah(async (req, res) => {
  const login = String(req.body.login || '').trim().toLowerCase().replace(/^@/, '');
  const u = (await pool.query('SELECT * FROM users WHERE email=$1 OR lower(username)=$1', [login])).rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.pass_hash))) return bad(res, 'Неверный логин или пароль', 401);
  const fz = await activePenalty(u.id);
  if (!fz) return bad(res, 'Аккаунт не заморожен');
  if (fz.evasion) return bad(res, 'Для этого нарушения апелляция недоступна');
  const text = String(req.body.text || '').trim().slice(0, 1000);
  if (text.length < 10) return bad(res, 'Опишите ситуацию подробнее (минимум 10 символов)');
  if ((await pool.query("SELECT 1 FROM appeals WHERE penalty_id=$1 AND status='new'", [fz.id])).rowCount) return bad(res, 'Апелляция уже подана и ждёт рассмотрения');
  await pool.query('INSERT INTO appeals(user_id,penalty_id,text) VALUES($1,$2,$3)', [u.id, fz.id, text]);
  res.json({ ok: true });
}));
app.post('/api/reports', auth, limit(20, 600000), ah(async (req, res) => {
  const kind = String(req.body.kind), id = parseInt(req.body.id), reason = String(req.body.reason || '').trim().slice(0, 300);
  if (!['user', 'post', 'comment'].includes(kind) || !Number.isInteger(id)) return bad(res, 'Неверный запрос');
  const q = { user: 'SELECT id AS o FROM users WHERE id=$1', post: 'SELECT user_id AS o FROM posts WHERE id=$1', comment: 'SELECT user_id AS o FROM comments WHERE id=$1' }[kind];
  const owner = ((await pool.query(q, [id])).rows[0] || {}).o;
  if (!owner) return bad(res, 'Не найдено', 404);
  if (owner === req.uid) return bad(res, 'Нельзя пожаловаться на себя');
  if (!(await pool.query("SELECT 1 FROM reports WHERE reporter_id=$1 AND kind=$2 AND target_id=$3 AND status='new'", [req.uid, kind, id])).rowCount)
    await pool.query('INSERT INTO reports(reporter_id,kind,target_id,user_id,reason) VALUES($1,$2,$3,$4,$5)', [req.uid, kind, id, owner, reason]);
  res.json({ ok: true });
}));

// ---------- модерация: только администратор (аккаунт с id 1) ----------
const adm = [auth, adminOnly];
app.get('/api/admin/summary', adm, ah(async (req, res) => {
  res.json((await pool.query("SELECT (SELECT count(*) FROM penalties p WHERE p.pending AND p.lifted_at IS NULL)::int AS pending, (SELECT count(*) FROM appeals WHERE status='new')::int AS appeals, (SELECT count(*) FROM reports WHERE status='new')::int AS reports")).rows[0]);
}));
app.get('/api/admin/find', adm, ah(async (req, res) => {
  const q = String(req.query.q || '').trim();
  if (!q) return res.json([]);
  const sel = `SELECT u.id,u.name,u.username,u.status,u.avatar_v AS av, EXISTS(SELECT 1 FROM penalties p WHERE p.user_id=u.id AND ${ACTIVE}) AS frozen FROM users u`;
  if (/^\d{1,9}$/.test(q)) return res.json((await pool.query(sel + ' WHERE u.id=$1', [parseInt(q)])).rows);
  res.json((await pool.query(sel + ' WHERE lower(u.name) LIKE $1 OR lower(u.username) LIKE $1 ORDER BY lower(u.name) LIMIT 20', ['%' + q.toLowerCase().replace(/[\\%_]/g, '\\$&') + '%'])).rows);
}));
app.get('/api/admin/user/:id', adm, ah(async (req, res) => {
  const id = parseInt(req.params.id);
  const user = Number.isInteger(id) ? (await pool.query('SELECT id,name,username,email,created_at,last_seen,coins FROM users WHERE id=$1', [id])).rows[0] : null;
  if (!user) return bad(res, 'Пользователь не найден', 404);
  const fp = (await pool.query('SELECT f.kind,f.value,f.last_seen,(SELECT count(DISTINCT o.user_id) FROM user_fp o WHERE o.kind=f.kind AND o.value=f.value AND o.user_id<>f.user_id)::int AS shared FROM user_fp f WHERE f.user_id=$1 ORDER BY f.last_seen DESC LIMIT 60', [id])).rows;
  const penalties = (await pool.query('SELECT * FROM penalties WHERE user_id=$1 ORDER BY id DESC LIMIT 100', [id])).rows;
  res.json({ user, fp, penalties: penalties.map(p => Object.assign(penaltyInfo(p), { evidence: p.evidence })), active: penaltyInfo(await activePenalty(id)), badges: (await pool.query('SELECT badge FROM user_badges WHERE user_id=$1', [id])).rows.map(r => r.badge) });
}));
app.post('/api/admin/punish', adm, ah(async (req, res) => {
  const id = parseInt(req.body.id);
  if (!Number.isInteger(id) || id === ADMIN_ID) return bad(res, 'Нельзя наказать этого пользователя');
  if (!(await pool.query('SELECT 1 FROM users WHERE id=$1', [id])).rowCount) return bad(res, 'Пользователь не найден', 404);
  const net = req.body.net || {}, kinds = ['ip', 'device', 'hw'].filter(k => net[k]);
  const reason = String(req.body.reason || '').trim().slice(0, 300) || 'Нарушение правил сайта';
  const type = req.body.type === 'ban' || kinds.length ? 'ban' : 'freeze';
  let minutes = 0;
  if (type === 'freeze') {
    const val = parseFloat(req.body.value), mult = ({ minutes: 1, hours: 60, days: 1440 })[req.body.unit];
    if (!(val > 0) || !mult) return bad(res, 'Укажите срок заморозки');
    minutes = Math.round(val * mult);
    if (minutes < 1 || minutes > 1440 * 3650) return bad(res, 'Срок: от 1 минуты до 10 лет');
  }
  const found = [];
  for (const k of kinds) {
    const r = (await pool.query('SELECT value FROM user_fp WHERE user_id=$1 AND kind=$2 ORDER BY last_seen DESC LIMIT 1', [id, k])).rows[0];
    if (!r) return bad(res, 'Нет данных у этого пользователя: ' + ({ ip: 'IP-адрес', device: 'браузер', hw: 'устройство' })[k] + '. Он должен зайти на сайт хотя бы раз.');
    found.push([k, r.value]);
  }
  for (const [k, v] of found) await pool.query('INSERT INTO net_bans(kind,value,user_id) VALUES($1,$2,$3) ON CONFLICT(kind,value) DO NOTHING', [k, v, id]);
  const p = await applyPenalty({ uid: id, kind: type, minutes, reason, byAdmin: ADMIN_ID });
  res.json({ ok: true, penalty: penaltyInfo(p) });
}));
app.post('/api/admin/lift', adm, ah(async (req, res) => {
  const id = parseInt(req.body.id);
  if (!Number.isInteger(id)) return bad(res, 'Неверный запрос');
  await liftPenalties(id, ADMIN_ID);
  if (req.body.net) await pool.query('DELETE FROM net_bans WHERE user_id=$1', [id]);
  res.json({ ok: true });
}));
app.post('/api/admin/clear', adm, ah(async (req, res) => {
  const id = parseInt(req.body.id);
  if (!Number.isInteger(id)) return bad(res, 'Неверный запрос');
  await liftPenalties(id, ADMIN_ID);
  await pool.query('DELETE FROM penalties WHERE user_id=$1', [id]);
  await pool.query('DELETE FROM net_bans WHERE user_id=$1', [id]);
  res.json({ ok: true });
}));
app.get('/api/admin/pending', adm, ah(async (req, res) => {
  res.json((await pool.query('SELECT p.id,p.user_id,p.reason,p.evidence,p.created_at,u.name FROM penalties p JOIN users u ON u.id=p.user_id WHERE p.pending AND p.lifted_at IS NULL ORDER BY p.id DESC')).rows);
}));
app.post('/api/admin/pending/confirm', adm, ah(async (req, res) => {
  const r = await pool.query("UPDATE penalties SET kind='ban', pending=false, reason=reason||' (подтверждено администратором)' WHERE id=$1 AND pending AND lifted_at IS NULL RETURNING user_id", [parseInt(req.body.id) || 0]);
  if (!r.rowCount) return bad(res, 'Не найдено', 404);
  vcache.delete(r.rows[0].user_id); broadcast({ type: 'freeze', id: r.rows[0].user_id, on: true });
  res.json({ ok: true });
}));
app.post('/api/admin/pending/cancel', adm, ah(async (req, res) => {
  const r = await pool.query('UPDATE penalties SET lifted_at=now(), lifted_by=$2 WHERE id=$1 AND pending AND lifted_at IS NULL RETURNING user_id', [parseInt(req.body.id) || 0, ADMIN_ID]);
  if (!r.rowCount) return bad(res, 'Не найдено', 404);
  vcache.delete(r.rows[0].user_id); broadcast({ type: 'freeze', id: r.rows[0].user_id, on: false });
  res.json({ ok: true });
}));
app.get('/api/admin/appeals', adm, ah(async (req, res) => {
  res.json((await pool.query("SELECT a.id,a.user_id,a.text,a.created_at,u.name,p.kind,p.pending,p.auto,p.reason,p.ends_at FROM appeals a JOIN users u ON u.id=a.user_id JOIN penalties p ON p.id=a.penalty_id WHERE a.status='new' ORDER BY a.id")).rows);
}));
app.post('/api/admin/appeals/decide', adm, ah(async (req, res) => {
  const a = (await pool.query("SELECT user_id FROM appeals WHERE id=$1 AND status='new'", [parseInt(req.body.id) || 0])).rows[0];
  if (!a) return bad(res, 'Не найдено', 404);
  if (req.body.accept) await liftPenalties(a.user_id, ADMIN_ID);
  await pool.query('UPDATE appeals SET status=$2, decided_at=now() WHERE id=$1', [parseInt(req.body.id), req.body.accept ? 'accepted' : 'rejected']);
  res.json({ ok: true });
}));
app.get('/api/admin/reports', adm, ah(async (req, res) => {
  const rows = (await pool.query("SELECT r.id,r.kind,r.target_id,r.user_id,r.reason,r.created_at,ru.name AS reporter,u.name AS target FROM reports r JOIN users ru ON ru.id=r.reporter_id LEFT JOIN users u ON u.id=r.user_id WHERE r.status='new' ORDER BY r.id DESC LIMIT 100")).rows;
  for (const r of rows) {
    if (r.kind === 'post') r.excerpt = ((await pool.query('SELECT left(text,200) AS t FROM posts WHERE id=$1', [r.target_id])).rows[0] || {}).t;
    if (r.kind === 'comment') r.excerpt = ((await pool.query('SELECT left(text,200) AS t FROM comments WHERE id=$1', [r.target_id])).rows[0] || {}).t;
  }
  res.json(rows);
}));
app.post('/api/admin/reports/close', adm, ah(async (req, res) => {
  await pool.query("UPDATE reports SET status='closed' WHERE id=$1", [parseInt(req.body.id) || 0]);
  res.json({ ok: true });
}));
app.get('/api/admin/active', adm, ah(async (req, res) => {
  const pens = (await pool.query(`SELECT p.id,p.user_id,u.name,p.kind,p.pending,p.auto,p.reason,p.created_at,p.ends_at FROM penalties p JOIN users u ON u.id=p.user_id WHERE ${ACTIVE} ORDER BY p.id DESC LIMIT 200`)).rows;
  const nets = (await pool.query('SELECT n.id,n.kind,n.value,n.user_id,n.created_at,u.name FROM net_bans n LEFT JOIN users u ON u.id=n.user_id ORDER BY n.id DESC LIMIT 200')).rows;
  res.json({ pens, nets });
}));
app.post('/api/admin/netban/remove', adm, ah(async (req, res) => {
  await pool.query('DELETE FROM net_bans WHERE id=$1', [parseInt(req.body.id) || 0]);
  res.json({ ok: true });
}));
app.get('/api/admin/words', adm, ah(async (req, res) => {
  res.json((await pool.query('SELECT word,weight FROM bad_words ORDER BY word')).rows);
}));
app.post('/api/admin/words/add', adm, ah(async (req, res) => {
  const w = norm(String(req.body.word || '').trim()).replace(/(.)\1+/g, '$1').replace(/[^а-яa-z]/g, '').slice(0, 40), weight = parseInt(req.body.weight);
  if (w.length < 2 || ![1, 3, 10].includes(weight)) return bad(res, 'Неверное слово или тяжесть');
  await pool.query('INSERT INTO bad_words(word,weight) VALUES($1,$2) ON CONFLICT(word) DO UPDATE SET weight=$2', [w, weight]);
  await loadWords();
  res.json({ ok: true });
}));
app.post('/api/admin/words/remove', adm, ah(async (req, res) => {
  await pool.query('DELETE FROM bad_words WHERE word=$1', [String(req.body.word || '')]);
  await loadWords();
  res.json({ ok: true });
}));

// ---------- «как в ВК»: значки, эмодзи-статус, подарки, реакции ----------
const BADGE_INFO = {
  check: { icon: 'check', name: 'Проверенный аккаунт', desc: 'Администратор подтвердил, что этот аккаунт настоящий.' },
  mod: { icon: '🛡️', name: 'Модератор', desc: 'Помогает следить за порядком на сайте.' },
  vip: { icon: '💎', name: 'VIP', desc: 'Особый гость сайта.' },
  dev: { icon: '🛠️', name: 'Разработчик', desc: 'Участвовал в создании сайта.' },
  early: { icon: '🌱', name: 'Ранний пользователь', desc: 'Один из первых, кто пришёл на сайт.' },
  founder: { icon: '👑', name: 'Основатель сайта', desc: 'Создал этот сайт.' },
};
const BADGES = ['check', 'mod', 'vip', 'dev', 'early']; // их выдаёт администратор («Основатель» у id 1 ставится сам)
const STATUS_EMOJI = '😎 😊 😍 🥰 😇 🤩 🥳 😴 🤔 🤓 😏 🙃 🤗 😈 👻 💀 🤖 👽 🐱 🐶 🦊 🐼 🦄 🐸 🌸 🌈 ⭐ 🔥 ✨ 💎 👑 🎧 🎮 🎨 📚 ⚽ 🏀 🎸 ☕ 🍕 🍓 🚀 🌍 💻 ❤️ 💙 💜 🖤 ☀️ 🌙'.split(' ');
const GIFT_LIST = [
  { id: 'rose', icon: '🌹', name: 'Роза' }, { id: 'cake', icon: '🎂', name: 'Торт' }, { id: 'bear', icon: '🧸', name: 'Мишка' }, { id: 'gift', icon: '🎁', name: 'Подарок' },
  { id: 'diamond', icon: '💎', name: 'Бриллиант' }, { id: 'trophy', icon: '🏆', name: 'Кубок' }, { id: 'balloon', icon: '🎈', name: 'Шарик' }, { id: 'coffee', icon: '☕', name: 'Кофе' },
  { id: 'clover', icon: '🍀', name: 'Клевер' }, { id: 'fire', icon: '🔥', name: 'Огонь' }, { id: 'unicorn', icon: '🦄', name: 'Единорог' }, { id: 'heart', icon: '💖', name: 'Сердечко' },
  { id: 'star', icon: '🌟', name: 'Звезда' }, { id: 'pizza', icon: '🍕', name: 'Пицца' }, { id: 'crown', icon: '👑', name: 'Корона' }, { id: 'rocket', icon: '🚀', name: 'Ракета' },
];
// Монеты появляются только из ежедневного бонуса и тратятся на подарки (получатель монет не получает, поэтому «накрутить» их вторыми аккаунтами нельзя)
const GIFT_PRICE = { rose: 10, cake: 20, bear: 30, gift: 15, diamond: 50, trophy: 40, balloon: 8, coffee: 12, clover: 10, fire: 15, unicorn: 35, heart: 20, star: 25, pizza: 15, crown: 60, rocket: 45 };
GIFT_LIST.forEach(g => { g.price = GIFT_PRICE[g.id]; });
const ANON_FEE = 5;                       // анонимная отправка дороже
const BONUS_BASE = 10, BONUS_STEP = 2, BONUS_MAXSTEP = 7; // бонус растёт с серией дней: 10, 12, ... до 24
const BONUS_TZ = process.env.BONUS_TZ || 'Europe/Moscow'; // «день» для бонуса считается по этому часовому поясу
const bonusFor = n => BONUS_BASE + Math.min(Math.max(n - 1, 0), BONUS_MAXSTEP) * BONUS_STEP;
const REACTIONS = ['❤️', '👍', '😂', '😮', '😢', '🔥'];

app.get('/api/meta', auth, (req, res) => res.json({ badges: BADGE_INFO, assignable: BADGES, emoji: STATUS_EMOJI, gifts: GIFT_LIST, reactions: REACTIONS, anon_fee: ANON_FEE, admin: req.uid === ADMIN_ID }));
app.get('/api/decor', auth, ah(async (req, res) => {
  const rows = (await pool.query('SELECT u.id,u.emoji,(SELECT array_agg(b.badge ORDER BY b.created_at) FROM user_badges b WHERE b.user_id=u.id) AS badges FROM users u WHERE u.emoji IS NOT NULL OR u.id=${ADMIN_ID} OR EXISTS(SELECT 1 FROM user_badges b WHERE b.user_id=u.id)')).rows;
  res.json(rows.map(r => ({ id: r.id, emoji: r.emoji, badges: (r.id === ADMIN_ID ? ['founder'] : []).concat(r.badges || []) })));
}));
app.post('/api/me/emoji', auth, ah(async (req, res) => {
  const e = String(req.body.emoji || '');
  if (e && !STATUS_EMOJI.includes(e)) return bad(res, 'Выберите смайлик из списка');
  await pool.query('UPDATE users SET emoji=$1 WHERE id=$2', [e || null, req.uid]);
  broadcast({ type: 'decor' });
  res.json({ ok: true });
}));
app.post('/api/admin/badges', adm, ah(async (req, res) => {
  const id = parseInt(req.body.id);
  if (!Number.isInteger(id)) return bad(res, 'Неверный запрос');
  const list = (Array.isArray(req.body.badges) ? req.body.badges : []).filter(b => BADGES.includes(b));
  await pool.query('DELETE FROM user_badges WHERE user_id=$1', [id]);
  for (const b of list) await pool.query('INSERT INTO user_badges(user_id,badge) VALUES($1,$2) ON CONFLICT DO NOTHING', [id, b]);
  broadcast({ type: 'decor' });
  res.json({ ok: true });
}));

// подарки
app.get('/api/gifts/:uid', auth, ah(async (req, res) => {
  const id = parseInt(req.params.uid);
  if (!Number.isInteger(id)) return bad(res, 'Неверный запрос');
  const total = (await pool.query('SELECT count(*)::int AS n FROM gifts WHERE to_id=$1', [id])).rows[0].n;
  const items = (await pool.query('SELECT g.id,g.gift,g.message,g.anon,g.created_at, CASE WHEN g.anon THEN NULL ELSE g.from_id END AS from_id, CASE WHEN g.anon THEN NULL ELSE u.name END AS from_name FROM gifts g JOIN users u ON u.id=g.from_id WHERE g.to_id=$1 ORDER BY g.id DESC LIMIT 30', [id])).rows;
  res.json({ total, items });
}));
app.post('/api/gifts/send', auth, limit(10, 3600000), ah(async (req, res) => {
  const to = parseInt(req.body.to), gift = String(req.body.gift || ''), message = String(req.body.message || '').trim().slice(0, 140), anon = !!req.body.anon;
  if (!Number.isInteger(to) || to === req.uid) return bad(res, 'Нельзя подарить подарок этому человеку');
  if (!GIFT_LIST.some(g => g.id === gift)) return bad(res, 'Выберите подарок');
  if (!(await pool.query('SELECT 1 FROM users WHERE id=$1', [to])).rowCount) return bad(res, 'Пользователь не найден', 404);
  if ((await pool.query('SELECT 1 FROM blocks WHERE (user_id=$1 AND blocked_id=$2) OR (user_id=$2 AND blocked_id=$1)', [req.uid, to])).rowCount) return bad(res, 'Нельзя отправить подарок этому пользователю', 403);
  if (message && moderate(message)) return bad(res, 'Сообщение нарушает правила сайта');
  const gf = GIFT_LIST.find(g => g.id === gift), cost = gf.price + (anon ? ANON_FEE : 0);
  const cl = await pool.connect();
  let left;
  try {
    await cl.query('BEGIN');
    const u = await cl.query('UPDATE users SET coins=coins-$1 WHERE id=$2 AND coins>=$1 RETURNING coins', [cost, req.uid]);
    if (!u.rowCount) { await cl.query('ROLLBACK'); return bad(res, 'Недостаточно монет. Ежедневный бонус можно забрать в кошельке.', 402); }
    left = u.rows[0].coins;
    await cl.query('INSERT INTO gifts(from_id,to_id,gift,message,anon) VALUES($1,$2,$3,$4,$5)', [req.uid, to, gift, message, anon]);
    await cl.query('INSERT INTO coin_tx(user_id,delta,reason,ref_user) VALUES($1,$2,$3,$4)', [req.uid, -cost, 'Подарок «' + gf.name + '»' + (anon ? ' (анонимно)' : ''), to]);
    await cl.query('COMMIT');
  } catch (e) { await cl.query('ROLLBACK').catch(() => {}); throw e; } finally { cl.release(); }
  push([to], { type: 'gift', anon, from: anon ? null : req.uid });
  if (pushOn && !online.has(to)) {
    const n = (await pool.query('SELECT name FROM users WHERE id=$1', [req.uid])).rows[0];
    sendPush([to], { title: 'Новый подарок', body: anon || !n ? 'Вам подарили подарок' : n.name + ' подарил(а) вам подарок', tag: 'gift', url: '/#/u/' + to }).catch(() => {});
  }
  res.json({ ok: true, coins: left });
}));

// реакции на сообщения (одна реакция от человека на сообщение)
async function reactionsOf(mid) {
  return (await pool.query("SELECT COALESCE(json_object_agg(emoji,uids),'{}'::json) AS r FROM (SELECT emoji,json_agg(user_id) AS uids FROM msg_reactions WHERE message_id=$1 GROUP BY emoji) t", [mid])).rows[0].r;
}
app.post('/api/messages/:id/react', auth, limit(120, 600000), ah(async (req, res) => {
  const id = parseInt(req.params.id), e = req.body.emoji;
  const m = Number.isInteger(id) ? (await pool.query('SELECT chat_id FROM messages WHERE id=$1', [id])).rows[0] : null;
  if (!m || !(await isMember(m.chat_id, req.uid))) return bad(res, 'Нет доступа', 403);
  const ge = await chatGuard(m.chat_id, req.uid); if (ge) return bad(res, ge, 403);
  if (e === null || e === '' || e === undefined) await pool.query('DELETE FROM msg_reactions WHERE message_id=$1 AND user_id=$2', [id, req.uid]);
  else {
    if (!REACTIONS.includes(e)) return bad(res, 'Неверная реакция');
    await pool.query('INSERT INTO msg_reactions(message_id,user_id,emoji) VALUES($1,$2,$3) ON CONFLICT(message_id,user_id) DO UPDATE SET emoji=$3', [id, req.uid, e]);
  }
  const r = await reactionsOf(id);
  push(await memberIds(m.chat_id), { type: 'react', chat_id: m.chat_id, id: String(id), reactions: r });
  res.json({ reactions: r });
}));

// ---------- закрепить диалог / отключить звук ----------
app.post('/api/chats/:id/prefs', auth, ah(async (req, res) => {
  const cid = parseInt(req.params.id);
  if (!Number.isInteger(cid) || !(await isMember(cid, req.uid))) return bad(res, 'Нет доступа', 403);
  if (typeof req.body.muted === 'boolean') await pool.query('UPDATE members SET muted=$1 WHERE chat_id=$2 AND user_id=$3', [req.body.muted, cid, req.uid]);
  if (typeof req.body.pinned === 'boolean') await pool.query('UPDATE members SET pinned=$1 WHERE chat_id=$2 AND user_id=$3', [req.body.pinned, cid, req.uid]);
  res.json({ ok: true });
}));

// ---------- удаление своего аккаунта (данные стираются, переписка остаётся без имени) ----------
app.post('/api/me/delete', auth, limit(5, 3600000), ah(async (req, res) => {
  const id = req.uid;
  if (id === ADMIN_ID) return bad(res, 'Аккаунт администратора удалить нельзя');
  const u = (await pool.query('SELECT pass_hash FROM users WHERE id=$1', [id])).rows[0];
  if (!u || !(await bcrypt.compare(String(req.body.password || ''), u.pass_hash))) return bad(res, 'Неверный пароль', 403);
  await pool.query('DELETE FROM communities WHERE owner_id=$1', [id]);
  await pool.query('DELETE FROM friends WHERE user_id=$1 OR friend_id=$1', [id]);
  await pool.query('DELETE FROM friend_requests WHERE from_id=$1 OR to_id=$1', [id]);
  await pool.query('DELETE FROM subscriptions WHERE user_id=$1', [id]);
  await pool.query('DELETE FROM blocks WHERE user_id=$1 OR blocked_id=$1', [id]);
  await pool.query('DELETE FROM push_subs WHERE user_id=$1', [id]);
  await pool.query('DELETE FROM user_badges WHERE user_id=$1', [id]);
  await pool.query('DELETE FROM msg_reactions WHERE user_id=$1', [id]);
  await pool.query('UPDATE files SET data=NULL WHERE user_id=$1', [id]);
  const dummy = await bcrypt.hash(crypto.randomBytes(16).toString('hex'), 4);
  await pool.query("UPDATE users SET name='Удалённый аккаунт', username=NULL, email='deleted-'||id||'@deleted.invalid', pass_hash=$2, status='', city='', about='', languages='', relationship=NULL, birthday=NULL, avatar=NULL, avatar_v=NULL, emoji=NULL, community_id=NULL, token_v=token_v+1, deleted_at=now(), coins=0 WHERE id=$1", [id, dummy]);
  vcache.delete(id); closeSockets(id);
  broadcast({ type: 'decor' }); broadcast({ type: 'freeze', id, on: false });
  res.json({ ok: true });
}));

// ---------- статистика для администратора ----------
app.get('/api/admin/stats', adm, ah(async (req, res) => {
  const r = (await pool.query(`SELECT
    (SELECT count(*) FROM users WHERE deleted_at IS NULL)::int AS users,
    (SELECT count(*) FROM users WHERE created_at > now() - interval '1 day')::int AS users_day,
    (SELECT count(*) FROM messages)::int AS messages,
    (SELECT count(*) FROM messages WHERE created_at > now() - interval '1 day')::int AS messages_day,
    (SELECT count(*) FROM chats WHERE is_group)::int AS groups,
    (SELECT count(*) FROM communities)::int AS communities,
    (SELECT count(*) FROM posts)::int AS posts,
    (SELECT count(*) FROM comments)::int AS comments,
    (SELECT count(*) FROM gifts)::int AS gifts,
    (SELECT COALESCE(sum(coins),0) FROM users)::bigint AS coins,
    (SELECT count(*) FROM penalties p WHERE ${ACTIVE})::int AS frozen,
    (SELECT COALESCE(sum(size),0) FROM files WHERE data IS NOT NULL)::bigint AS files_bytes,
    pg_database_size(current_database())::bigint AS db_bytes`)).rows[0];
  r.online = online.size;
  res.json(r);
}));

// ---------- кошелёк: ежедневный бонус и история ----------
async function walletInfo(uid) {
  const r = (await pool.query(`SELECT coins, bonus_streak AS streak,
      COALESCE(bonus_day = (now() AT TIME ZONE $2)::date, false) AS claimed,
      COALESCE(bonus_day = (now() AT TIME ZONE $2)::date - 1, false) AS cont,
      (((now() AT TIME ZONE $2)::date + 1)::timestamp AT TIME ZONE $2) AS next_at
    FROM users WHERE id=$1`, [uid, BONUS_TZ])).rows[0];
  const streak = r.claimed || r.cont ? r.streak : 0;
  const history = (await pool.query('SELECT t.id,t.delta,t.reason,t.created_at,u.name AS ref_name FROM coin_tx t LEFT JOIN users u ON u.id=t.ref_user WHERE t.user_id=$1 ORDER BY t.id DESC LIMIT 20', [uid])).rows;
  return { coins: r.coins, streak, can_claim: !r.claimed, next_amount: bonusFor(streak + 1), next_at: r.next_at, history };
}
app.get('/api/wallet', auth, ah(async (req, res) => res.json(await walletInfo(req.uid))));
app.post('/api/wallet/claim', auth, limit(20, 600000), ah(async (req, res) => {
  const w = await walletInfo(req.uid);
  if (!w.can_claim) return bad(res, 'Сегодняшний бонус уже получен', 409);
  const r = await pool.query(`UPDATE users SET coins=coins+$3, bonus_streak=$4, bonus_day=(now() AT TIME ZONE $2)::date
    WHERE id=$1 AND (bonus_day IS NULL OR bonus_day < (now() AT TIME ZONE $2)::date) RETURNING coins`, [req.uid, BONUS_TZ, w.next_amount, w.streak + 1]);
  if (!r.rowCount) return bad(res, 'Сегодняшний бонус уже получен', 409);
  await pool.query('INSERT INTO coin_tx(user_id,delta,reason) VALUES($1,$2,$3)', [req.uid, w.next_amount, 'Ежедневный бонус (день ' + (w.streak + 1) + ' подряд)']);
  res.json(await walletInfo(req.uid));
}));
app.post('/api/admin/coins', adm, ah(async (req, res) => {
  const id = parseInt(req.body.id), amount = parseInt(req.body.amount);
  if (!Number.isInteger(id) || !Number.isInteger(amount) || amount === 0 || Math.abs(amount) > 100000) return bad(res, 'Укажите количество монет (не 0 и не больше 100000)');
  const r = await pool.query('UPDATE users SET coins=GREATEST(0,coins+$1) WHERE id=$2 RETURNING coins', [amount, id]);
  if (!r.rowCount) return bad(res, 'Пользователь не найден', 404);
  await pool.query('INSERT INTO coin_tx(user_id,delta,reason) VALUES($1,$2,$3)', [id, amount, String(req.body.reason || '').trim().slice(0, 100) || (amount > 0 ? 'Начисление администратором' : 'Списание администратором')]);
  push([id], { type: 'wallet' });
  res.json({ ok: true, coins: r.rows[0].coins });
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
wss.on('connection', async (ws, req) => {
  let uid;
  try { uid = await verifyToken(new URL(req.url, 'http://x').searchParams.get('token')); } catch { return ws.close(4001); }
  if (ws.readyState !== 1) return;
  const first = !online.has(uid);
  if (first) online.set(uid, new Set());
  online.get(uid).add(ws);
  if (first) presence(uid, true).catch(() => {});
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
    const s = online.get(uid); if (s) { s.delete(ws); if (!s.size) { online.delete(uid); presence(uid, false).catch(() => {}); } }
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
pool.query(SCHEMA).then(async () => {
  await initPush();
  await loadWords();
  modJob(); setInterval(modJob, 60 * 1000);
  cleanup(); setInterval(cleanup, 10 * 60 * 1000);
  server.listen(PORT, () => console.log(APP_NAME + ' запущен на порту ' + PORT));
}).catch(e => { console.error('Не удалось подключиться к базе:', e.message); process.exit(1); });
