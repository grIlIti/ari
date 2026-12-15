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
  const r = await pool.query('SELECT id,name,avatar_v AS av FROM users WHERE id<>$1 AND (lower(name) LIKE $2 OR email=$3) ORDER BY name LIMIT 10', [req.uid, like, q]);
  res.json(r.rows);
}));

// Список диалогов и бесед
app.get('/api/chats', auth, ah(async (req, res) => {
  const r = await pool.query(`
    SELECT c.id, c.title, c.is_group,
      (SELECT json_agg(json_build_object('id',u.id,'name',u.name,'av',u.avatar_v) ORDER BY u.id) FROM members m2 JOIN users u ON u.id=m2.user_id WHERE m2.chat_id=c.id) AS members,
      (SELECT json_build_object('id',m.id,'text',m.text,'user_id',m.user_id,'created_at',m.created_at) FROM messages m WHERE m.chat_id=c.id ORDER BY m.id DESC LIMIT 1) AS last,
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
  const r = await pool.query(`SELECT m.id,m.user_id,u.name,u.avatar_v AS av,m.text,m.created_at FROM messages m JOIN users u ON u.id=m.user_id
    WHERE m.chat_id=$1 AND ($2::bigint IS NULL OR m.id<$2) ORDER BY m.id DESC LIMIT 50`, [cid, before]);
  res.json(r.rows.reverse());
}));

app.post('/api/chats/:id/messages', auth, limit(60, 60000), ah(async (req, res) => {
  const cid = parseInt(req.params.id), text = String(req.body.text || '').trim();
  if (!Number.isInteger(cid) || !(await isMember(cid, req.uid))) return bad(res, 'Нет доступа', 403);
  if (!text || text.length > 4000) return bad(res, 'Сообщение пустое или слишком длинное');
  const m = (await pool.query(`WITH ins AS (INSERT INTO messages(chat_id,user_id,text) VALUES($1,$2,$3) RETURNING id,user_id,text,created_at)
    SELECT ins.*, u.name, u.avatar_v AS av FROM ins JOIN users u ON u.id=ins.user_id`, [cid, req.uid, text])).rows[0];
  push(await memberIds(cid), { type: 'message', chat_id: cid, message: m });
  res.json(m);
}));

app.post('/api/chats/:id/read', auth, ah(async (req, res) => {
  const cid = parseInt(req.params.id);
  await pool.query('UPDATE members SET last_read=(SELECT COALESCE(max(id),0) FROM messages WHERE chat_id=$1) WHERE chat_id=$1 AND user_id=$2', [cid, req.uid]);
  res.json({ ok: true });
}));

// ---------- страницы людей ----------
const REL = ['', 'Не в отношениях', 'Есть друг/подруга', 'Помолвлен(а)', 'Женат/Замужем', 'Всё сложно', 'В активном поиске'];

app.get('/api/profile/:id', auth, ah(async (req, res) => {
  const id = parseInt(req.params.id);
  if (!Number.isInteger(id)) return bad(res, 'Страница не найдена', 404);
  const p = (await pool.query(`SELECT id,name,status,city,relationship,languages,about,avatar_v,last_seen,to_char(birthday,'YYYY-MM-DD') AS birthday FROM users WHERE id=$1`, [id])).rows[0];
  if (!p) return bad(res, 'Страница не найдена', 404);
  p.online = online.has(id);
  p.self = id === req.uid;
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
  await pool.query('UPDATE users SET name=$1,status=$2,city=$3,relationship=$4,languages=$5,about=$6,birthday=$7 WHERE id=$8',
    [name, t(b.status, 140), t(b.city, 60), rel, t(b.languages, 100), t(b.about, 1000), bd, req.uid]);
  res.json({ ok: true, name });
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
  const r = await pool.query('SELECT id,name,status,avatar_v AS av FROM users WHERE lower(name) LIKE $1 ORDER BY lower(name) LIMIT 100', [like]);
  res.json(r.rows);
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

function push(uids, obj) {
  const s = JSON.stringify(obj);
  for (const u of uids) (online.get(u) || []).forEach(w => w.readyState === 1 && w.send(s));
}
wss.on('connection', (ws, req) => {
  let uid;
  try { uid = jwt.verify(new URL(req.url, 'http://x').searchParams.get('token'), SECRET).uid; } catch { return ws.close(4001); }
  if (!online.has(uid)) online.set(uid, new Set());
  online.get(uid).add(ws);
  pool.query('UPDATE users SET last_seen=now() WHERE id=$1', [uid]).catch(() => {});
  ws.alive = true;
  ws.on('pong', () => { ws.alive = true; });
  ws.on('close', () => {
    const s = online.get(uid); if (s) { s.delete(ws); if (!s.size) online.delete(uid); }
    pool.query('UPDATE users SET last_seen=now() WHERE id=$1', [uid]).catch(() => {});
  });
});
setInterval(() => wss.clients.forEach(w => { if (!w.alive) return w.terminate(); w.alive = false; w.ping(); }), 30000);

pool.query(SCHEMA).then(() => {
  server.listen(PORT, () => console.log(APP_NAME + ' запущен на порту ' + PORT));
}).catch(e => { console.error('Не удалось подключиться к базе:', e.message); process.exit(1); });
