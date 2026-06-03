const express  = require('express');
const { DatabaseSync } = require('node:sqlite');
const crypto   = require('crypto');
const path     = require('path');
const fs       = require('fs');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

const db = new DatabaseSync(path.join(dataDir, 'game.db'));
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    salt          TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS scores (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    time_ms    INTEGER NOT NULL,
    created_at INTEGER DEFAULT (strftime('%s','now'))
  );
  CREATE INDEX IF NOT EXISTS idx_scores_user ON scores(user_id);
`);

// in-memory sessions: token -> userId
const sessions = new Map();

function hashPw(pw, salt) {
  return crypto.scryptSync(pw, salt, 64).toString('hex');
}
function mkToken() {
  return crypto.randomBytes(32).toString('hex');
}
function authUser(req, res, next) {
  const userId = sessions.get(req.headers['x-token']);
  if (!userId) return res.status(401).json({ error: 'Не авторизован' });
  req.userId = userId;
  next();
}

// ── register ────────────────────────────────────────────────
app.post('/api/register', (req, res) => {
  const { username, password } = req.body || {};
  const name = (username || '').trim();
  if (!name || !password)         return res.status(400).json({ error: 'Заполните все поля' });
  if (name.length < 2 || name.length > 20)
                                  return res.status(400).json({ error: 'Имя: 2–20 символов' });
  if (password.length < 4)        return res.status(400).json({ error: 'Пароль: мин. 4 символа' });

  const salt = crypto.randomBytes(16).toString('hex');
  try {
    const r = db.prepare('INSERT INTO users (username,password_hash,salt) VALUES (?,?,?)')
                .run(name, hashPw(password, salt), salt);
    const token = mkToken();
    sessions.set(token, r.lastInsertRowid);
    res.json({ token, username: name });
  } catch (e) {
    if (e.message.includes('UNIQUE')) return res.status(400).json({ error: 'Имя уже занято' });
    res.status(500).json({ error: 'Ошибка сервера' });
  }
});

// ── login ───────────────────────────────────────────────────
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE username=?').get((username||'').trim());
  if (!user || hashPw(password, user.salt) !== user.password_hash)
    return res.status(401).json({ error: 'Неверное имя или пароль' });
  const token = mkToken();
  sessions.set(token, user.id);
  res.json({ token, username: user.username });
});

// ── submit score ────────────────────────────────────────────
app.post('/api/score', authUser, (req, res) => {
  const { time_ms } = req.body || {};
  if (!Number.isInteger(time_ms) || time_ms < 1000)
    return res.status(400).json({ error: 'Неверное время' });
  db.prepare('INSERT INTO scores (user_id,time_ms) VALUES (?,?)').run(req.userId, time_ms);
  res.json({ ok: true });
});

// ── leaderboard ─────────────────────────────────────────────
app.get('/api/leaderboard', (_req, res) => {
  const rows = db.prepare(`
    SELECT u.username, MIN(s.time_ms) AS best_ms, COUNT(*) AS wins
    FROM scores s JOIN users u ON u.id = s.user_id
    GROUP BY s.user_id
    ORDER BY best_ms ASC
    LIMIT 15
  `).all();
  res.json(rows);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Listening on :${PORT}`));
