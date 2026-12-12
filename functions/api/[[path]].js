// VelTrain API — Cloudflare Pages Functions + D1 (바인딩 이름: DB)
//   계정(아이디+비밀번호), 공유 종목, 계정별 선수, 선수×종목 훈련 기록
//   테이블은 첫 요청 때 자동으로 만든다 (대시보드에서 SQL 을 따로 실행할 필요 없음).

const SESSION_DAYS = 90;
const PBKDF2_ITER  = 100000;
const DEFAULT_EXERCISES = ['스쿼트', '벤치프레스', '데드리프트', '오버헤드프레스', '파워클린', '스내치', '점프스쿼트', '풀업'];

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
});
const fail = (status, error) => json({ error }, status);
const now  = () => Math.floor(Date.now() / 1000);

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, salt TEXT NOT NULL, hash TEXT NOT NULL, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS exercises (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, created_by INTEGER, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS athletes (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, name TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(user_id, name))`,
  `CREATE TABLE IF NOT EXISTS records (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, athlete_id INTEGER NOT NULL, exercise_id INTEGER NOT NULL, weight_kg REAL, mode TEXT NOT NULL, reps TEXT NOT NULL, rep_count INTEGER NOT NULL, best REAL NOT NULL, avg REAL NOT NULL, created_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_records_lookup ON records (user_id, athlete_id, exercise_id, created_at)`,
  `CREATE INDEX IF NOT EXISTS idx_athletes_user ON athletes (user_id)`,
  // 외부 연동용 API 키 (계정당 하나, 읽기 전용). 키 자체는 저장하지 않고 해시만 둔다.
  `CREATE TABLE IF NOT EXISTS api_keys (user_id INTEGER PRIMARY KEY, key_hash TEXT NOT NULL UNIQUE, hint TEXT NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER)`,
];
let schemaReady = false;
async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch(SCHEMA.map((s) => db.prepare(s)));
  // 나중에 추가된 열. 이미 있으면 오류가 나므로 무시한다.
  //   side: 장비 2대로 한 선수의 좌우를 잴 때 'L' / 'R', 그 밖에는 NULL
  try { await db.prepare('ALTER TABLE records ADD COLUMN side TEXT').run(); } catch (e) {}
  const n = await db.prepare('SELECT COUNT(*) AS n FROM exercises').first('n');
  if (!n) {
    const t = now();
    await db.batch(DEFAULT_EXERCISES.map((name) =>
      db.prepare('INSERT OR IGNORE INTO exercises (name, created_by, created_at) VALUES (?, NULL, ?)').bind(name, t)));
  }
  schemaReady = true;
}

// ── 비밀번호·토큰 ──
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (s) => new Uint8Array(s.match(/.{2}/g).map((h) => parseInt(h, 16)));
async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: PBKDF2_ITER }, key, 256);
  return hex(bits);
}
const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

async function newSession(db, userId) {
  const token = randomHex(32);
  await db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(await sha256(token), userId, now() + SESSION_DAYS * 86400).run();
  return token;
}
async function currentUser(db, request) {
  const m = (request.headers.get('authorization') || '').match(/^Bearer ([0-9a-f]{64})$/);
  if (!m) return null;
  const row = await db.prepare(
    'SELECT u.id, u.username, s.token_hash FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?')
    .bind(await sha256(m[1]), now()).first();
  return row || null;
}

// ── 외부 연동 (v1, 읽기 전용) ──  Authorization: Bearer vt_… 또는 X-API-Key: vt_…
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, OPTIONS',
               'access-control-allow-headers': 'authorization, x-api-key, content-type', 'access-control-max-age': '86400' };
const withCors = (res) => { for (const k in CORS) res.headers.set(k, CORS[k]); return res; };
async function apiKeyUser(db, request) {
  const h = request.headers.get('x-api-key') || (request.headers.get('authorization') || '').replace(/^Bearer /, '');
  if (!/^vt_[0-9a-f]{40}$/.test(h)) return null;
  const row = await db.prepare('SELECT u.id, u.username, k.last_used_at FROM api_keys k JOIN users u ON u.id = k.user_id WHERE k.key_hash = ?')
    .bind(await sha256(h)).first();
  if (!row) return null;
  if (!row.last_used_at || now() - row.last_used_at > 600)       // 쓰기를 줄이려고 10분에 한 번만 갱신
    await db.prepare('UPDATE api_keys SET last_used_at = ? WHERE user_id = ?').bind(now(), row.id).run();
  return row;
}
// 'YYYY-MM-DD' 또는 유닉스 초 → 유닉스 초. 날짜는 한국 시간(UTC+9) 기준 하루의 시작/끝.
function toTime(v, endOfDay) {
  if (!v) return null;
  if (/^\d{9,11}$/.test(v)) return Number(v);
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  if (!m) return NaN;
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3]) / 1000 - 9 * 3600;
  return endOfDay ? t + 86399 : t;
}
async function v1(db, request, path, method) {
  if (method !== 'GET') return fail(405, '외부 연동 API 는 읽기(GET)만 지원합니다.');
  const user = await apiKeyUser(db, request);
  if (!user) return fail(401, 'API 키가 없거나 올바르지 않습니다.');
  if (path === '/v1/me') return json({ user: { id: user.id, username: user.username } });
  if (path === '/v1/exercises') {
    const r = await db.prepare('SELECT id, name FROM exercises ORDER BY name COLLATE NOCASE').all();
    return json({ exercises: r.results });
  }
  if (path === '/v1/athletes') {
    const r = await db.prepare('SELECT id, name, created_at FROM athletes WHERE user_id = ? ORDER BY name COLLATE NOCASE').bind(user.id).all();
    return json({ athletes: r.results });
  }
  if (path === '/v1/records') {
    const q = new URL(request.url).searchParams;
    const where = ['r.user_id = ?'], args = [user.id];
    for (const [key, col] of [['athlete', 'r.athlete_id'], ['exercise', 'r.exercise_id']]) {
      if (q.get(key) === null) continue;
      const id = toId(q.get(key)); if (!id) return fail(400, key + ' 값이 올바르지 않습니다.');
      where.push(col + ' = ?'); args.push(id);
    }
    const from = toTime(q.get('from'), false), to = toTime(q.get('to'), true);
    if (Number.isNaN(from) || Number.isNaN(to)) return fail(400, 'from / to 는 YYYY-MM-DD 또는 유닉스 초로 적어 주세요.');
    if (from !== null) { where.push('r.created_at >= ?'); args.push(from); }
    if (to !== null)   { where.push('r.created_at <= ?'); args.push(to); }
    const limit = Math.min(1000, toId(q.get('limit')) || 200), offset = Math.max(0, Math.floor(Number(q.get('offset')) || 0));
    const r = await db.prepare(
      `SELECT r.id, r.athlete_id, a.name AS athlete, r.exercise_id, e.name AS exercise, r.weight_kg, r.mode, r.side, r.reps, r.rep_count, r.best, r.avg, r.created_at
       FROM records r JOIN athletes a ON a.id = r.athlete_id JOIN exercises e ON e.id = r.exercise_id
       WHERE ${where.join(' AND ')} ORDER BY r.created_at DESC, r.side, r.id DESC LIMIT ? OFFSET ?`).bind(...args, limit + 1, offset).all();
    const rows = r.results.slice(0, limit).map((x) => ({ ...x, reps: JSON.parse(x.reps), time: new Date(x.created_at * 1000).toISOString() }));
    return json({ records: rows, count: rows.length, has_more: r.results.length > limit, next_offset: r.results.length > limit ? offset + limit : null });
  }
  return fail(404, '없는 주소입니다.');
}

// ── 입력 검사 ──
const cleanName = (v, max) => (typeof v === 'string' ? v.trim().replace(/\s+/g, ' ').slice(0, max) : '');
const validUsername = (s) => /^[\p{L}\p{N}_.-]{2,20}$/u.test(s);
const toId = (v) => { const n = Number(v); return Number.isInteger(n) && n > 0 ? n : 0; };

export async function onRequest({ request, env, params }) {
  if (!env.DB) return fail(503, '데이터베이스가 연결되지 않았습니다. (Pages 설정의 D1 바인딩 DB 를 확인하세요)');
  const db = env.DB;
  const path = '/' + (Array.isArray(params.path) ? params.path.join('/') : (params.path || ''));
  const method = request.method;

  const isV1 = path === '/v1' || path.startsWith('/v1/');
  if (isV1 && method === 'OPTIONS') return withCors(new Response(null, { status: 204 }));

  try {
    await ensureSchema(db);
    if (isV1) return withCors(await v1(db, request, path, method));
    let body = {};
    if (method === 'POST') {
      try { body = await request.json(); } catch { return fail(400, '요청 형식이 올바르지 않습니다.'); }
      if (!body || typeof body !== 'object') return fail(400, '요청 형식이 올바르지 않습니다.');
    }

    // ── 가입 · 로그인 ──
    if (path === '/signup' && method === 'POST') {
      const username = cleanName(body.username, 20);
      const password = typeof body.password === 'string' ? body.password : '';
      if (!validUsername(username)) return fail(400, '아이디는 2~20자의 글자·숫자·_ . - 만 쓸 수 있습니다.');
      if (password.length < 6 || password.length > 100) return fail(400, '비밀번호는 6자 이상이어야 합니다.');
      if (await db.prepare('SELECT 1 FROM users WHERE username = ?').bind(username).first()) return fail(409, '이미 사용 중인 아이디입니다.');
      const salt = randomHex(16);
      const res = await db.prepare('INSERT INTO users (username, salt, hash, created_at) VALUES (?, ?, ?, ?)')
        .bind(username, salt, await hashPassword(password, salt), now()).run();
      const id = res.meta.last_row_id;
      return json({ token: await newSession(db, id), user: { id, username } });
    }
    if (path === '/login' && method === 'POST') {
      const username = cleanName(body.username, 20);
      const password = typeof body.password === 'string' ? body.password : '';
      const u = await db.prepare('SELECT id, username, salt, hash FROM users WHERE username = ?').bind(username).first();
      // 없는 아이디여도 같은 계산을 해서 응답 시간으로 아이디 존재 여부가 드러나지 않게 한다
      const h = await hashPassword(password.slice(0, 100), u ? u.salt : '00000000000000000000000000000000');
      if (!u || !safeEqual(h, u.hash)) return fail(401, '아이디 또는 비밀번호가 맞지 않습니다.');
      return json({ token: await newSession(db, u.id), user: { id: u.id, username: u.username } });
    }

    // ── 이하 로그인 필요 ──
    const user = await currentUser(db, request);
    if (!user) return fail(401, '로그인이 필요합니다.');

    if (path === '/me' && method === 'GET') return json({ user: { id: user.id, username: user.username } });
    if (path === '/logout' && method === 'POST') {
      await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(user.token_hash).run();
      return json({ ok: true });
    }

    // ── 외부 연동 API 키 관리 (앱에서 로그인한 상태로) ──
    if (path === '/apikey' && method === 'GET') {
      const k = await db.prepare('SELECT hint, created_at, last_used_at FROM api_keys WHERE user_id = ?').bind(user.id).first();
      return json({ key: k || null });
    }
    if (path === '/apikey' && method === 'POST') {            // 새로 발급 (기존 키는 즉시 무효)
      const key = 'vt_' + randomHex(20), t = now();
      await db.prepare('INSERT OR REPLACE INTO api_keys (user_id, key_hash, hint, created_at, last_used_at) VALUES (?, ?, ?, ?, NULL)')
        .bind(user.id, await sha256(key), key.slice(0, 7) + '…' + key.slice(-4), t).run();
      return json({ api_key: key, key: { hint: key.slice(0, 7) + '…' + key.slice(-4), created_at: t, last_used_at: null } });
    }
    if (path === '/apikey' && method === 'DELETE') {
      await db.prepare('DELETE FROM api_keys WHERE user_id = ?').bind(user.id).run();
      return json({ ok: true });
    }

    // ── 종목 (모든 사용자가 공유) ──
    if (path === '/exercises' && method === 'GET') {
      const r = await db.prepare('SELECT id, name FROM exercises ORDER BY name COLLATE NOCASE').all();
      return json({ exercises: r.results });
    }
    if (path === '/exercises' && method === 'POST') {
      const name = cleanName(body.name, 30);
      if (name.length < 1) return fail(400, '종목 이름을 입력하세요.');
      const ex = await db.prepare('SELECT id, name FROM exercises WHERE name = ?').bind(name).first();
      if (ex) return json({ exercise: ex, existed: true });
      const res = await db.prepare('INSERT INTO exercises (name, created_by, created_at) VALUES (?, ?, ?)').bind(name, user.id, now()).run();
      return json({ exercise: { id: res.meta.last_row_id, name } });
    }

    // ── 선수 (로그인한 계정에만 보임) ──
    if (path === '/athletes' && method === 'GET') {
      const r = await db.prepare('SELECT id, name FROM athletes WHERE user_id = ? ORDER BY name COLLATE NOCASE').bind(user.id).all();
      return json({ athletes: r.results });
    }
    if (path === '/athletes' && method === 'POST') {
      const name = cleanName(body.name, 30);
      if (name.length < 1) return fail(400, '선수 이름을 입력하세요.');
      if (await db.prepare('SELECT 1 FROM athletes WHERE user_id = ? AND name = ?').bind(user.id, name).first()) return fail(409, '이미 등록된 선수입니다.');
      const res = await db.prepare('INSERT INTO athletes (user_id, name, created_at) VALUES (?, ?, ?)').bind(user.id, name, now()).run();
      return json({ athlete: { id: res.meta.last_row_id, name } });
    }
    let m = path.match(/^\/athletes\/(\d+)$/);
    if (m && method === 'DELETE') {
      const id = toId(m[1]);
      const a = await db.prepare('SELECT id FROM athletes WHERE id = ? AND user_id = ?').bind(id, user.id).first();
      if (!a) return fail(404, '선수를 찾을 수 없습니다.');
      await db.batch([
        db.prepare('DELETE FROM records WHERE athlete_id = ? AND user_id = ?').bind(id, user.id),
        db.prepare('DELETE FROM athletes WHERE id = ? AND user_id = ?').bind(id, user.id),
      ]);
      return json({ ok: true });
    }

    // ── 훈련 기록 (세트 단위) ──
    if (path === '/records' && method === 'GET') {
      const q = new URL(request.url).searchParams;
      const athleteId = toId(q.get('athlete')), exerciseId = toId(q.get('exercise'));
      if (!athleteId || !exerciseId) return fail(400, '선수와 종목을 지정하세요.');
      const r = await db.prepare(
        'SELECT id, weight_kg, mode, side, reps, rep_count, best, avg, created_at FROM records WHERE user_id = ? AND athlete_id = ? AND exercise_id = ? ORDER BY created_at DESC, side, id DESC LIMIT 300')
        .bind(user.id, athleteId, exerciseId).all();
      return json({ records: r.results.map((x) => ({ ...x, reps: JSON.parse(x.reps) })) });
    }
    if (path === '/records' && method === 'POST') {
      const athleteId = toId(body.athlete_id), exerciseId = toId(body.exercise_id);
      const reps = Array.isArray(body.reps) ? body.reps.map(Number).filter((v) => Number.isFinite(v) && v > 0 && v < 30).slice(0, 200) : [];
      if (!athleteId || !exerciseId) return fail(400, '선수와 종목을 지정하세요.');
      if (!reps.length) return fail(400, '저장할 반복이 없습니다.');
      if (!await db.prepare('SELECT 1 FROM athletes WHERE id = ? AND user_id = ?').bind(athleteId, user.id).first()) return fail(404, '선수를 찾을 수 없습니다.');
      if (!await db.prepare('SELECT 1 FROM exercises WHERE id = ?').bind(exerciseId).first()) return fail(404, '종목을 찾을 수 없습니다.');
      const w = Number(body.weight_kg);
      const weight = Number.isFinite(w) && w >= 0 && w <= 1000 ? Math.round(w * 10) / 10 : null;
      const mode = body.mode === 'mean' ? 'mean' : 'peak';
      const side = body.side === 'L' || body.side === 'R' ? body.side : null;
      const round3 = (v) => Math.round(v * 1000) / 1000;
      const rr = reps.map(round3);
      const best = Math.max(...rr), avg = round3(rr.reduce((a, b) => a + b, 0) / rr.length);
      // 같은 세트를 두 번 보내도(재전송) 한 번만 저장되도록 client_ts 를 created_at 으로 쓴다
      const ts = Number.isInteger(body.client_ts) && Math.abs(body.client_ts - now()) < 30 * 86400 ? body.client_ts : now();
      const dup = await db.prepare('SELECT id FROM records WHERE user_id = ? AND athlete_id = ? AND exercise_id = ? AND created_at = ? AND reps = ? AND side IS ?')
        .bind(user.id, athleteId, exerciseId, ts, JSON.stringify(rr), side).first();
      if (dup) return json({ id: dup.id, duplicate: true });
      const res = await db.prepare(
        'INSERT INTO records (user_id, athlete_id, exercise_id, weight_kg, mode, side, reps, rep_count, best, avg, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .bind(user.id, athleteId, exerciseId, weight, mode, side, JSON.stringify(rr), rr.length, best, avg, ts).run();
      return json({ id: res.meta.last_row_id });
    }
    m = path.match(/^\/records\/(\d+)$/);
    if (m && method === 'DELETE') {
      const res = await db.prepare('DELETE FROM records WHERE id = ? AND user_id = ?').bind(toId(m[1]), user.id).run();
      if (!res.meta.changes) return fail(404, '기록을 찾을 수 없습니다.');
      return json({ ok: true });
    }

    return fail(404, '없는 주소입니다.');
  } catch (e) {
    console.error('api error', path, e && e.stack || e);
    const res = fail(500, '서버 오류가 발생했습니다.');
    return isV1 ? withCors(res) : res;
  }
}
