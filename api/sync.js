// API กลางสำหรับระบบงานพัสดุ — ใช้ร่วมกันหลายผู้ใช้
// ทำงานบน Vercel Serverless Function + Upstash Redis (เชื่อมผ่านแท็บ Storage ของ Vercel)
const crypto = require('crypto');

const R_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const R_TOK = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const SETUP_KEY = process.env.SETUP_KEY || '';
const P = 'ssk:';
const COLS = ['procs', 'assets', 'stock', 'stockTx'];
const ROLES = ['admin', 'staff', 'viewer'];
const SESSION_TTL = 60 * 60 * 24 * 30; // 30 วัน

async function redis(cmds, multi) {
  const res = await fetch(R_URL + (multi ? '/multi-exec' : '/pipeline'), {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + R_TOK, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmds)
  });
  if (!res.ok) throw new Error('ฐานข้อมูลตอบกลับผิดพลาด (' + res.status + ')');
  const out = await res.json();
  return out.map(x => { if (x.error) throw new Error(x.error); return x.result; });
}
const one = async c => (await redis([c]))[0];
const pairs = arr => { const o = {}; for (let i = 0; i < (arr || []).length; i += 2) o[arr[i]] = arr[i + 1]; return o; };

function hashPw(pw, salt) { return crypto.scryptSync(String(pw), salt, 32).toString('hex'); }
function checkPw(pw, u) {
  const a = Buffer.from(hashPw(pw, u.salt), 'hex'), b = Buffer.from(u.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function makeUser(username, name, role, password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { username, name: name || username, role, salt, hash: hashPw(password, salt), created: new Date().toISOString() };
}
const pub = u => ({ username: u.username, name: u.name, role: u.role });
const validUser = s => /^[a-zA-Z0-9._-]{3,32}$/.test(s || '');

async function newSession(u) {
  const token = crypto.randomBytes(24).toString('hex');
  await one(['SET', P + 'sess:' + token, u.username, 'EX', SESSION_TTL]);
  return token;
}
async function auth(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!/^[a-f0-9]{48}$/.test(token)) return null;
  const username = await one(['GET', P + 'sess:' + token]);
  if (!username) return null;
  const raw = await one(['HGET', P + 'users', username]);
  if (!raw) return null;
  return { ...JSON.parse(raw), token };
}

function send(res, code, obj) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}

async function readBody(req) {
  if (req.body !== undefined) return typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
  const chunks = []; for await (const c of req) chunks.push(c);
  const s = Buffer.concat(chunks).toString('utf8');
  return s ? JSON.parse(s) : {};
}

// เขียนข้อมูลทั้งชุด (ใช้ตอนนำเข้าข้อมูลครั้งแรก)
async function importAll(data) {
  const cmds = [];
  COLS.forEach(c => {
    cmds.push(['DEL', P + 'col:' + c]);
    (data[c] || []).forEach(r => { if (r && r.id) cmds.push(['HSET', P + 'col:' + c, r.id, JSON.stringify(r)]); });
  });
  if (data.settings) cmds.push(['SET', P + 'settings', JSON.stringify(data.settings)]);
  const maxNo = {};
  (data.procs || []).forEach(p => { if (p.fy) maxNo[p.fy] = Math.max(maxNo[p.fy] || 0, +p.no || 0); });
  Object.entries(maxNo).forEach(([fy, n]) => cmds.push(['SET', P + 'seq:' + fy, n]));
  cmds.push(['INCR', P + 'rev']);
  await redis(cmds, true);
}

module.exports = async (req, res) => {
  try {
    if (!R_URL || !R_TOK) return send(res, 503, { error: 'ยังไม่ได้เชื่อมต่อฐานข้อมูล Upstash Redis กับโปรเจกต์ Vercel', nostore: true });
    const url = new URL(req.url, 'http://x');
    const a = url.searchParams.get('a');
    const body = req.method === 'POST' ? await readBody(req) : {};

    if (a === 'status') {
      const n = await one(['HLEN', P + 'users']);
      return send(res, 200, { ok: true, setup: n === 0, setupKey: !!SETUP_KEY });
    }

    if (a === 'setup') {
      if (SETUP_KEY && body.setupKey !== SETUP_KEY) return send(res, 403, { error: 'รหัสติดตั้ง (SETUP_KEY) ไม่ถูกต้อง' });
      if (!validUser(body.username)) return send(res, 400, { error: 'ชื่อผู้ใช้ต้องเป็นภาษาอังกฤษ/ตัวเลข 3–32 ตัวอักษร' });
      if (String(body.password || '').length < 8) return send(res, 400, { error: 'รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร' });
      const u = makeUser(body.username, body.name, 'admin', body.password);
      const ok = await one(['HSETNX', P + 'users', u.username, JSON.stringify(u)]);
      const n = await one(['HLEN', P + 'users']);
      if (!ok || n !== 1) { if (ok) await one(['HDEL', P + 'users', u.username]); return send(res, 403, { error: 'ระบบมีผู้ดูแลแล้ว' }); }
      if (body.data) await importAll(body.data); else await one(['INCR', P + 'rev']);
      return send(res, 200, { token: await newSession(u), user: pub(u) });
    }

    if (a === 'login') {
      const username = String(body.username || '').trim();
      const failKey = P + 'fail:' + username;
      const fails = +(await one(['GET', failKey]) || 0);
      if (fails >= 10) return send(res, 429, { error: 'เข้าสู่ระบบผิดหลายครั้ง กรุณารอ 15 นาที' });
      const raw = validUser(username) ? await one(['HGET', P + 'users', username]) : null;
      const u = raw && JSON.parse(raw);
      if (!u || !checkPw(body.password || '', u)) {
        await redis([['INCR', failKey], ['EXPIRE', failKey, 900]]);
        return send(res, 401, { error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
      }
      await one(['DEL', failKey]);
      return send(res, 200, { token: await newSession(u), user: pub(u) });
    }

    const me = await auth(req);
    if (!me) return send(res, 401, { error: 'กรุณาเข้าสู่ระบบ' });
    const isAdmin = me.role === 'admin';

    switch (a) {
      case 'me': return send(res, 200, { user: pub(me) });

      case 'logout': await one(['DEL', P + 'sess:' + me.token]); return send(res, 200, { ok: true });

      case 'pull': {
        const rev = +(await one(['GET', P + 'rev']) || 0);
        if (+url.searchParams.get('rev') === rev && rev > 0) return send(res, 200, { rev, same: true });
        const out = await redis([...COLS.map(c => ['HGETALL', P + 'col:' + c]), ['GET', P + 'settings'], ['GET', P + 'rev']]);
        const data = {};
        COLS.forEach((c, i) => { data[c] = Object.values(pairs(out[i])).map(s => JSON.parse(s)); });
        data.settings = out[COLS.length] ? JSON.parse(out[COLS.length]) : null;
        return send(res, 200, { rev: +(out[COLS.length + 1] || 0), data });
      }

      case 'push': {
        if (me.role === 'viewer') return send(res, 403, { error: 'บัญชีนี้มีสิทธิ์ดูอย่างเดียว' });
        const changes = Array.isArray(body.changes) ? body.changes.filter(c => COLS.includes(c.col) && c.id) : [];
        if (body.settings && !isAdmin) return send(res, 403, { error: 'เฉพาะผู้ดูแลระบบที่แก้ไขตั้งค่าหน่วยงานได้' });
        // ออกเลขที่รายการใหม่จากเซิร์ฟเวอร์ เพื่อกันเลขซ้ำเมื่อหลายคนสร้างพร้อมกัน
        const newProcs = changes.filter(c => c.col === 'procs' && c.data);
        const assigned = {};
        if (newProcs.length) {
          const ex = await redis(newProcs.map(c => ['HEXISTS', P + 'col:procs', c.id]));
          const fresh = newProcs.filter((c, i) => !ex[i] && c.data.fy);
          if (fresh.length) {
            const nos = await redis(fresh.map(c => ['INCR', P + 'seq:' + c.data.fy]));
            fresh.forEach((c, i) => { c.data.no = nos[i]; assigned[c.id] = nos[i]; });
          }
        }
        const cmds = changes.map(c => c.data ? ['HSET', P + 'col:' + c.col, c.id, JSON.stringify(c.data)] : ['HDEL', P + 'col:' + c.col, c.id]);
        if (body.settings) cmds.push(['SET', P + 'settings', JSON.stringify(body.settings)]);
        cmds.push(['INCR', P + 'rev']);
        const out = await redis(cmds, true);
        return send(res, 200, { rev: out[out.length - 1], assigned });
      }

      case 'passwd': {
        if (String(body.newPassword || '').length < 8) return send(res, 400, { error: 'รหัสผ่านใหม่ต้องยาวอย่างน้อย 8 ตัวอักษร' });
        if (!checkPw(body.oldPassword || '', me)) return send(res, 400, { error: 'รหัสผ่านเดิมไม่ถูกต้อง' });
        const u = { ...makeUser(me.username, me.name, me.role, body.newPassword), created: me.created };
        await one(['HSET', P + 'users', me.username, JSON.stringify(u)]);
        return send(res, 200, { ok: true });
      }

      case 'users': {
        if (!isAdmin) return send(res, 403, { error: 'เฉพาะผู้ดูแลระบบ' });
        const all = pairs(await one(['HGETALL', P + 'users']));
        return send(res, 200, { users: Object.values(all).map(s => pub(JSON.parse(s))) });
      }

      case 'userSave': {
        if (!isAdmin) return send(res, 403, { error: 'เฉพาะผู้ดูแลระบบ' });
        const username = String(body.username || '').trim();
        if (!validUser(username)) return send(res, 400, { error: 'ชื่อผู้ใช้ต้องเป็นภาษาอังกฤษ/ตัวเลข 3–32 ตัวอักษร' });
        if (!ROLES.includes(body.role)) return send(res, 400, { error: 'สิทธิ์ไม่ถูกต้อง' });
        const raw = await one(['HGET', P + 'users', username]);
        let u;
        if (raw) {
          u = JSON.parse(raw);
          if (username === me.username && body.role !== 'admin') return send(res, 400, { error: 'ไม่สามารถลดสิทธิ์ตัวเองได้' });
          u.name = body.name || u.name; u.role = body.role;
          if (body.password) { if (String(body.password).length < 8) return send(res, 400, { error: 'รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร' }); u = { ...makeUser(username, u.name, u.role, body.password), created: u.created }; }
        } else {
          if (String(body.password || '').length < 8) return send(res, 400, { error: 'รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร' });
          u = makeUser(username, body.name, body.role, body.password);
        }
        await one(['HSET', P + 'users', username, JSON.stringify(u)]);
        return send(res, 200, { user: pub(u) });
      }

      case 'userDel': {
        if (!isAdmin) return send(res, 403, { error: 'เฉพาะผู้ดูแลระบบ' });
        if (body.username === me.username) return send(res, 400, { error: 'ไม่สามารถลบบัญชีตัวเองได้' });
        await one(['HDEL', P + 'users', String(body.username || '')]);
        return send(res, 200, { ok: true });
      }
    }
    return send(res, 404, { error: 'ไม่รู้จักคำสั่ง' });
  } catch (e) {
    return send(res, 500, { error: String((e && e.message) || e) });
  }
};
