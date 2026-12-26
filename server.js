// language: JavaScript, file: server.js, runtime: Node.js 18+, deps: express, sql.js
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const initSqlJs = require('sql.js');

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || 'admin-secret-change-me';
const DB_FILE = path.join(__dirname, 'natid.db');

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let db, SQL;

async function initDb() {
  SQL = await initSqlJs({ locateFile: f => path.join(__dirname, 'node_modules', 'sql.js', 'dist', f) });
  db = fs.existsSync(DB_FILE) ? new SQL.Database(fs.readFileSync(DB_FILE)) : new SQL.Database();
  db.run(`
    CREATE TABLE IF NOT EXISTS access_codes (
      code TEXT PRIMARY KEY,
      active INTEGER DEFAULT 1,
      max_uses INTEGER DEFAULT 1,
      uses INTEGER DEFAULT 0,
      created_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS requests (
      id TEXT PRIMARY KEY,
      code TEXT,
      nid TEXT,
      status TEXT DEFAULT 'pending',
      result TEXT,
      error TEXT,
      created_at INTEGER,
      completed_at INTEGER,
      worker_id TEXT
    );
    CREATE TABLE IF NOT EXISTS registry (
      nid TEXT PRIMARY KEY,
      name TEXT,
      status TEXT,
      updated_at INTEGER
    );
  `);
  save();
}
function save() { fs.writeFileSync(DB_FILE, Buffer.from(db.export())); }
function row(sql, params = []) {
  const st = db.prepare(sql); st.bind(params);
  const r = st.step() ? st.getAsObject() : null; st.free(); return r;
}
function rows(sql, params = []) {
  const st = db.prepare(sql); st.bind(params);
  const out = []; while (st.step()) out.push(st.getAsObject()); st.free(); return out;
}
function run(sql, params = []) { db.run(sql, params); save(); }
function genCode(len = 6) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  return Array.from(crypto.randomBytes(len)).map(b => chars[b % chars.length]).join('');
}

app.post('/api/check', async (req, res) => {
  const { code, nid } = req.body;
  if (!/^\d{11}$/.test(nid || '')) return res.status(400).json({ error: 'الرقم الوطني يجب أن يكون 11 رقماً' });
  const c = row('SELECT * FROM access_codes WHERE code=? AND active=1', [code || '']);
  if (!c) return res.status(401).json({ error: 'كود التفعيل غير صالح' });
  if (c.uses >= c.max_uses) return res.status(403).json({ error: 'الكود استنفد استخداماته' });

  const id = crypto.randomBytes(8).toString('hex');
  run('INSERT INTO requests (id, code, nid, status, created_at) VALUES (?,?,?,?,?)',
    [id, c.code, nid, 'pending', Date.now()]);
  run('UPDATE access_codes SET uses=uses+1 WHERE code=?', [c.code]);

  setTimeout(() => {
    const found = row('SELECT * FROM registry WHERE nid=?', [nid]);
    if (found) {
      run('UPDATE requests SET status=?, result=?, completed_at=? WHERE id=?',
        ['done', JSON.stringify(found), Date.now(), id]);
    } else {
      run('UPDATE requests SET status=?, result=?, completed_at=? WHERE id=?',
        ['done', JSON.stringify({ nid, name: null, status: 'not_found' }), Date.now(), id]);
    }
  }, 2000);

  res.json({ id });
});

app.get('/api/check/:id', (req, res) => {
  const r = row('SELECT * FROM requests WHERE id=?', [req.params.id]);
  if (!r) return res.status(404).json({ error: 'not found' });
  res.json({ id: r.id, status: r.status, result: r.result ? JSON.parse(r.result) : null });
});

function adminAuth(req, res, next) {
  if (req.headers['x-admin-key'] !== ADMIN_KEY) return res.status(401).json({ error: 'unauthorized' });
  next();
}

app.post('/api/admin/codes', adminAuth, (req, res) => {
  const { count = 1, max_uses = 1 } = req.body;
  const created = [];
  for (let i = 0; i < count; i++) {
    const code = genCode(6);
    run('INSERT INTO access_codes (code, active, max_uses, uses, created_at) VALUES (?,1,?,0,?)',
      [code, max_uses, Date.now()]);
    created.push(code);
  }
  res.json({ codes: created });
});

app.get('/api/admin/codes', adminAuth, (req, res) => {
  res.json(rows('SELECT * FROM access_codes ORDER BY created_at DESC'));
});

app.post('/api/admin/codes/toggle', adminAuth, (req, res) => {
  const { code, active } = req.body;
  run('UPDATE access_codes SET active=? WHERE code=?', [active ? 1 : 0, code]);
  res.json({ ok: true });
});

app.get('/api/admin/requests', adminAuth, (req, res) => {
  res.json(rows('SELECT * FROM requests ORDER BY created_at DESC LIMIT 200'));
});

app.post('/api/admin/requests/:id/complete', adminAuth, (req, res) => {
  const { nid, name, status, worker_id } = req.body;
  run('INSERT OR REPLACE INTO registry (nid, name, status, updated_at) VALUES (?,?,?,?)',
    [nid, name, status, Date.now()]);
  run('UPDATE requests SET status=?, result=?, completed_at=?, worker_id=? WHERE id=?',
    ['done', JSON.stringify({ nid, name, status }), Date.now(), worker_id || 'manual', req.params.id]);
  res.json({ ok: true });
});

app.get('/api/admin/stats', adminAuth, (req, res) => {
  const total = row('SELECT COUNT(*) c FROM requests').c;
  const done = row('SELECT COUNT(*) c FROM requests WHERE status=?', ['done']).c;
  const codes = row('SELECT COUNT(*) c FROM access_codes WHERE active=1').c;
  res.json({ total_requests: total, completed: done, active_codes: codes });
});

initDb().then(() => {
  app.listen(PORT, '0.0.0.0', () => console.log(`natid portal on http://localhost:${PORT}`));
});
