'use strict';
/* 规划 · 服务器
 * 只给一个人用：密码登录（浏览器永久记住）、云端存储、实时同步、提醒（网页推送 + Webhook）、
 * 给 agent 用的 REST API 和 MCP。没有第三方依赖，Node 22+。
 *
 * 环境变量：
 *   PLAN_DATA   数据目录（默认 /var/lib/plan）
 *   PLAN_INDEX  前端 index.html 的路径，用来读出共享核心逻辑（默认 /var/www/plan/index.html）
 *   PLAN_PORT   监听端口（默认 8787，只听 127.0.0.1，由 nginx 反代）
 *   PLAN_LEDGER_URL / PLAN_LEDGER_TOKEN  可选：同一台机器上「记账」服务的 MCP 地址（比如 http://127.0.0.1:3100/mcp）
 *               和它的内部令牌。设了以后，规划的 MCP 会把记账的工具一起列出来（名字前加 ledger_），agent 只要接规划一个连接器
 *   PLAN_ORIGIN 站点地址（默认 https://plan.example.com）
 *
 * 设密码：node server.js passwd   （交互输入，不会回显）
 */
const fs = require('fs');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const vm = require('vm');

const DATA = process.env.PLAN_DATA || '/var/lib/plan';
const INDEX = process.env.PLAN_INDEX || '/var/www/plan/index.html';
const PORT = +process.env.PLAN_PORT || 8787;
const ORIGIN = process.env.PLAN_ORIGIN || 'https://plan.example.com';
const VERSION = '1.2.0';

/* ---------- 共享核心逻辑：直接从前端 index.html 里取，保证两边算法一致 ---------- */
function loadCore() {
  const html = fs.readFileSync(INDEX, 'utf8');
  const m = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].find((x) => x[1].includes('共享核心逻辑'));
  if (!m) throw new Error('index.html 里没找到核心逻辑');
  const mod = { exports: {} };
  vm.runInNewContext(m[1], { module: mod, Intl, Date, Math, Number, String, Array, Object, Set, Map, JSON, RegExp, Error, parseInt, isNaN });
  return mod.exports;
}
const C = loadCore();

/* ---------- 存储：一个 JSON 文件，原子写入，每天留一份备份 ---------- */
fs.mkdirSync(path.join(DATA, 'backups'), { recursive: true, mode: 0o700 });
const DB_FILE = path.join(DATA, 'data.json');
const SEC_FILE = path.join(DATA, 'secrets.json');
const readJson = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { if (e.code === 'ENOENT') return d; throw e; } };
function writeJson(f, v) { const tmp = f + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(v), { mode: 0o600 }); fs.renameSync(tmp, f); }

let db = readJson(DB_FILE, null) || { seq: 0, rev: 1, items: [], settings: { displayTz: C.DEFAULT_TZ } };
// secrets：密码哈希、登录会话、agent 令牌、推送订阅、VAPID 密钥、已发提醒
let sec = readJson(SEC_FILE, null) || {};
sec.sessions = sec.sessions || []; sec.tokens = sec.tokens || []; sec.push = sec.push || []; sec.sent = sec.sent || {};
if (!sec.vapid) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' });
  sec.vapid = { pub: b64u(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')])), priv: privateKey.export({ format: 'jwk' }) };
}
let dirty = false, secDirty = true;
function saveDb() { db.rev++; dirty = true; broadcast(); }
function saveSec() { secDirty = true; }
function flush() {
  if (dirty) { writeJson(DB_FILE, db); dirty = false; backup(); }
  if (secDirty) { writeJson(SEC_FILE, sec); secDirty = false; }
}
setInterval(flush, 400).unref();
function backup() {
  const day = new Date().toISOString().slice(0, 10), f = path.join(DATA, 'backups', 'data-' + day + '.json');
  if (!fs.existsSync(f)) fs.copyFileSync(DB_FILE, f);
  const all = fs.readdirSync(path.join(DATA, 'backups')).filter((x) => /^data-\d{4}-\d{2}-\d{2}\.json$/.test(x)).sort();
  for (const x of all.slice(0, -60)) fs.unlinkSync(path.join(DATA, 'backups', x)); // 留最近 60 天
}
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => { try { flush(); } finally { process.exit(0); } });

function b64u(buf) { return Buffer.from(buf).toString('base64url'); }
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const now = () => Date.now();

/* ---------- 命令行：设密码 ---------- */
if (process.argv[2] === 'passwd') {
  const ask = (q) => new Promise((res) => {
    process.stdout.write(q); let buf = '';
    const onData = (ch) => {
      ch = String(ch);
      for (const c of ch) {
        if (c === '\n' || c === '\r' || c === '\u0004') { process.stdin.removeListener('data', onData); process.stdin.setRawMode && process.stdin.setRawMode(false); process.stdout.write('\n'); return res(buf); }
        if (c === '\u0003') process.exit(1);
        if (c === '\u007f' || c === '\b') buf = buf.slice(0, -1); else buf += c;
      }
    };
    process.stdin.setRawMode && process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.on('data', onData);
  });
  (async () => {
    const a = await ask('新密码：'), b = await ask('再输一次：');
    if (a !== b) { console.log('两次不一样，没改。'); process.exit(1); }
    if (a.length < 8) { console.log('至少 8 位，没改。'); process.exit(1); }
    const salt = crypto.randomBytes(16);
    sec.password = { salt: b64u(salt), hash: b64u(crypto.scryptSync(a, salt, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 << 20 })) };
    sec.sessions = []; // 改密码后所有设备都要重新登录
    writeJson(SEC_FILE, sec);
    console.log('密码已设好。之前登录过的设备都需要用新密码重新登录。');
    process.exit(0);
  })();
  return;
}

/* ---------- 条目 ---------- */
const FIELDS = ['title', 'start', 'end', 'allDay', 'tz', 'done', 'archived', 'level', 'tags', 'people', 'note', 'parentId', 'planDate', 'remind', 'folder'];
const pick = (o) => { const r = {}; for (const k of FIELDS) if (o && k in o) r[k] = o[k]; return r; };
const tzSet = () => db.settings.displayTz || C.DEFAULT_TZ;
function norm(f) {
  const it = C.normalize(f, tzSet());
  it.remind = it.remind == null || it.remind === '' ? null : Math.max(-1, Math.min(10080, Math.round(+it.remind) || 0));
  if (!it.start) it.remind = null;
  if (it.parentId != null && !db.items.some((x) => x.id === it.parentId)) it.parentId = null;
  addFolder(it.folder);
  return it;
}
// 条目用到的文件夹没在列表里就补上（快捷指令、agent 直接写文件夹名时）
function addFolder(f) { if (!f) return; const L = Array.isArray(db.settings.folders) ? db.settings.folders : []; if (!L.includes(f)) db.settings.folders = [...L, f].slice(0, 100); }
function createItem(f) {
  const it = norm(pick(f)); it.id = ++db.seq; if (it.parentId === it.id) it.parentId = null;
  it.createdAt = it.updatedAt = new Date().toISOString();
  db.items.push(it); return it;
}
function updateItem(id, p) {
  const i = db.items.findIndex((x) => x.id === id); if (i < 0) throw httpErr(404, '条目不存在：' + id);
  p = pick(p); const cur = db.items[i]; const merged = Object.assign({}, cur, p);
  // 只改开始时间时，带时间的块保持原来的时长
  if ('start' in p && p.start && C.isYmd(p.start) && !('end' in p)) merged.end = null;
  if ('start' in p && p.start && C.isWall(p.start) && !('end' in p) && cur.start && !cur.allDay) merged.end = C.wallAddMin(p.start, C.wallDiffMin(cur.start, cur.end));
  const it = norm(merged); it.id = id; if (it.parentId === id) it.parentId = null;
  it.createdAt = cur.createdAt; it.updatedAt = new Date().toISOString();
  db.items[i] = it; return it;
}
function removeItem(id) {
  const n = db.items.length; db.items = db.items.filter((x) => x.id !== id);
  if (db.items.length === n) throw httpErr(404, '条目不存在：' + id);
  db.items.forEach((x) => { if (x.parentId === id) x.parentId = null; });
}
const httpErr = (status, msg) => Object.assign(new Error(msg), { status });

function filterItems(q) {
  let L = db.items;
  const arch = q.archived || 'false';
  if (arch === 'false') L = L.filter((x) => !x.archived); else if (arch === 'true') L = L.filter((x) => x.archived);
  if (q.level) L = L.filter((x) => x.level === C.normLevel(q.level));
  if (q.done === 'true' || q.done === 'false') L = L.filter((x) => x.done === (q.done === 'true'));
  if (q.tag) L = L.filter((x) => x.tags.includes(q.tag));
  if (q.q) { const s = String(q.q).toLowerCase(); L = L.filter((x) => (x.title + ' ' + x.note + ' ' + x.tags.join(' ')).toLowerCase().includes(s)); }
  if (q.planDate) L = L.filter((x) => x.planDate === q.planDate);
  if (q.inbox === 'true') L = L.filter(C.isInbox);
  if (q.folder != null) L = L.filter((x) => (x.folder || '') === String(q.folder));
  if (q.from || q.to) {
    const from = q.from || '0000-01-01', to = q.to || '9999-12-31', z = tzSet();
    L = L.filter((x) => { const v = C.view(x, z); return v && v.endDate >= from && v.date <= to; });
  }
  return L;
}
// 某天的完整安排，给 agent 看最方便
function agenda(date) {
  const z = tzSet(), d = date || C.todayIn(z), ws = C.weekStart(d);
  const L = db.items.filter((x) => !x.archived);
  const timed = L.filter((x) => C.segmentOnDay(x, d, z) && x.level === 'daily').sort((a, b) => C.view(a, z).start.localeCompare(C.view(b, z).start));
  return {
    date: d, timezone: z, weekday: C.WD[C.weekday(d)],
    schedule: timed.map((x) => Object.assign(brief(x), { time: C.view(x, z).start.slice(11) + '–' + C.view(x, z).end.slice(11) })),
    allDay: L.filter((x) => x.level !== 'weekly' && C.onDayAllDay(x, d, z)).map(brief),
    dayPlan: L.filter((x) => x.planDate === d).map(brief),
    inbox: L.filter(C.isInbox).map(brief),
    folders: settingsOut().folders,
    weekGoals: C.goalsOfWeek(L, ws, z).map((g) => Object.assign(brief(g), { progress: C.goalProgress(g, L) })),
    plannedHours: Math.round(C.plannedMinutes(L, d, z) / 6) / 10,
  };
}
const brief = (x) => ({ id: x.id, title: x.title, done: x.done, start: x.start, end: x.end, allDay: x.allDay, level: x.level, tags: x.tags, planDate: x.planDate, parentId: x.parentId, folder: x.folder || undefined, note: x.note || undefined });

const SETTINGS = { displayTz: 'tz', newDurMin: 'num', remindOn: 'bool', remindBefore: 'num', remindAllDay: 'hm', remindDigest: 'hm', remindWebhook: 'url', folders: 'list' };
function patchSettings(p) {
  for (const [k, v] of Object.entries(p || {})) {
    const t = SETTINGS[k]; if (!t) continue;
    if (t === 'tz') { if (!C.validTz(v)) throw httpErr(400, '时区不对：' + v); }
    else if (t === 'num') { if (!Number.isFinite(+v) || +v < 0 || +v > 1440) throw httpErr(400, k + ' 不对'); }
    else if (t === 'hm') { if (v !== '' && !/^\d{2}:\d{2}$/.test(v)) throw httpErr(400, k + ' 要写成 HH:mm 或留空'); }
    else if (t === 'list') {
      if (!Array.isArray(v) || v.length > 100) throw httpErr(400, 'folders 要是名字列表');
      const L = [...new Set(v.map((x) => String(x).trim().slice(0, 24)).filter(Boolean))]; db.settings[k] = L; continue;
    }
    else if (t === 'url') { if (v !== '' && !/^https?:\/\//.test(v)) throw httpErr(400, 'Webhook 地址要以 http(s):// 开头'); }
    db.settings[k] = t === 'num' ? +v : t === 'bool' ? !!v : v;
  }
  return settingsOut();
}
const settingsOut = () => Object.assign({ displayTz: C.DEFAULT_TZ, newDurMin: 30, remindOn: true, remindBefore: 10, remindAllDay: '09:00', remindDigest: '', remindWebhook: '', folders: [] }, db.settings);

/* ---------- 登录 ---------- */
const COOKIE = 'plan_s';
const fails = new Map(); // ip -> [时间]
function checkPassword(pw) {
  if (!sec.password) return false;
  const h = crypto.scryptSync(String(pw), Buffer.from(sec.password.salt, 'base64url'), 32, { N: 1 << 15, r: 8, p: 1, maxmem: 64 << 20 });
  return crypto.timingSafeEqual(h, Buffer.from(sec.password.hash, 'base64url'));
}
function cookies(req) { const o = {}; for (const p of (req.headers.cookie || '').split(';')) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); } return o; }
// 返回 { kind: 'session' | 'token', ... } 或 null
function tokenAuth(tok) { const h = sha(tok); const t = sec.tokens.find((x) => x.hash === h); if (!t) return null; if (now() - (t.used || 0) > 60e3) { t.used = now(); saveSec(); } return { kind: 'token', t }; }
function auth(req) {
  const c = cookies(req)[COOKIE];
  if (c) { const h = sha(c); const s = sec.sessions.find((x) => x.hash === h); if (s) { if (now() - (s.seen || 0) > 3600e3) { s.seen = now(); saveSec(); } return { kind: 'session', s }; } }
  const m = /^Bearer\s+(\S+)/i.exec(req.headers.authorization || '');
  if (m) { const h = sha(m[1]); const t = sec.tokens.find((x) => x.hash === h); if (t) { if (now() - (t.used || 0) > 60e3) { t.used = now(); saveSec(); } return { kind: 'token', t }; } }
  return null;
}
const ipOf = (req) => String(req.headers['x-real-ip'] || req.socket.remoteAddress || '');
function uaName(ua) {
  ua = ua || '';
  const os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Mac OS X/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : '设备';
  const br = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : '';
  return os + (br ? ' · ' + br : '');
}

/* ---------- 实时同步：SSE ---------- */
const streams = new Set();
let bcT = null;
function broadcast() { clearTimeout(bcT); bcT = setTimeout(() => { for (const r of streams) r.write(`event: change\ndata: ${db.rev}\n\n`); }, 60); }
setInterval(() => { for (const r of streams) r.write(`event: ping\ndata: ${db.rev}\n\n`); }, 20000).unref();

/* ---------- 网页推送（RFC 8291 / 8292） ---------- */
const vapidKey = crypto.createPrivateKey({ key: sec.vapid.priv, format: 'jwk' });
function vapidAuth(endpoint) {
  const aud = new URL(endpoint).origin;
  const enc = (o) => b64u(JSON.stringify(o));
  const data = enc({ typ: 'JWT', alg: 'ES256' }) + '.' + enc({ aud, exp: Math.floor(now() / 1000) + 12 * 3600, sub: ORIGIN });
  const sig = crypto.sign('sha256', Buffer.from(data), { key: vapidKey, dsaEncoding: 'ieee-p1363' });
  return `vapid t=${data}.${b64u(sig)}, k=${sec.vapid.pub}`;
}
function encryptPush(payload, p256dh, authSecret) {
  const uaPub = Buffer.from(p256dh, 'base64url'), authS = Buffer.from(authSecret, 'base64url');
  const ecdh = crypto.createECDH('prime256v1'); ecdh.generateKeys();
  const asPub = ecdh.getPublicKey(), shared = ecdh.computeSecret(uaPub), salt = crypto.randomBytes(16);
  const ikm = Buffer.from(crypto.hkdfSync('sha256', shared, authS, Buffer.concat([Buffer.from('WebPush: info\0'), uaPub, asPub]), 32));
  const cek = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));
  const ci = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([ci.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), ci.final(), ci.getAuthTag()]);
  const head = Buffer.alloc(21); salt.copy(head, 0); head.writeUInt32BE(4096, 16); head[20] = 65;
  return Buffer.concat([head, asPub, ct]);
}
async function pushOne(sub, msg) {
  const body = encryptPush(JSON.stringify(msg), sub.keys.p256dh, sub.keys.auth);
  const r = await fetch(sub.endpoint, { method: 'POST', body, headers: { Authorization: vapidAuth(sub.endpoint), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '3600', Urgency: 'high' }, signal: AbortSignal.timeout(15000) });
  if (r.status === 404 || r.status === 410) { sec.push = sec.push.filter((x) => x.endpoint !== sub.endpoint); saveSec(); return 'gone'; }
  if (!r.ok) throw new Error('推送服务返回 ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return 'ok';
}
async function notify(msg) {
  const res = { push: 0, pushFail: 0, webhook: null };
  await Promise.all(sec.push.map((s) => pushOne(s, msg).then((x) => { if (x === 'ok') res.push++; }, (e) => { res.pushFail++; console.error('push', e.message); })));
  const wh = settingsOut().remindWebhook;
  if (wh) {
    try { const r = await fetch(wh, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(Object.assign({ app: 'plan', at: new Date().toISOString() }, msg)), signal: AbortSignal.timeout(10000) }); res.webhook = r.status; }
    catch (e) { res.webhook = 'error: ' + e.message; console.error('webhook', e.message); }
  }
  return res;
}

/* ---------- 提醒调度 ---------- */
function reminderTick() {
  const st = settingsOut(); if (!st.remindOn) return;
  const z = st.displayTz, t = now(), WINDOW = 10 * 60e3; // 错过超过 10 分钟的就不补发了
  const due = [];
  for (const it of db.items) {
    if (it.archived || it.done || !it.start || it.remind === -1 || it.level === 'weekly') continue;
    let at, body;
    if (it.allDay) {
      if (!st.remindAllDay) continue;
      at = C.wallToUtc(it.start + 'T' + st.remindAllDay, z); body = '今天 · 全天';
    } else {
      const before = it.remind != null ? it.remind : st.remindBefore;
      const s = C.startMs(it); at = s - before * 60e3;
      const v = C.view(it, z); body = v.start.slice(11) + '–' + v.end.slice(11) + (before ? ` · ${before >= 60 && before % 60 === 0 ? before / 60 + ' 小时' : before + ' 分钟'}后开始` : ' · 现在开始');
    }
    const key = it.id + '|' + it.start + '|' + at;
    if (at <= t && t - at < WINDOW && !sec.sent[key]) { sec.sent[key] = t; due.push({ type: 'reminder', title: it.title, body, itemId: it.id, tag: 'item-' + it.id, url: '/?item=' + it.id }); }
  }
  if (st.remindDigest) {
    const d = C.todayIn(z, t), at = C.wallToUtc(d + 'T' + st.remindDigest, z), key = 'digest|' + d;
    if (at <= t && t - at < WINDOW && !sec.sent[key]) {
      sec.sent[key] = t; const a = agenda(d);
      const lines = a.schedule.map((x) => x.time.slice(0, 5) + ' ' + x.title).concat(a.allDay.map((x) => '全天 ' + x.title), a.dayPlan.map((x) => '· ' + x.title));
      due.push({ type: 'digest', title: `今天 ${lines.length} 项安排`, body: lines.length ? lines.slice(0, 8).join('\n') + (lines.length > 8 ? '\n…' : '') : '今天还没有安排', tag: 'digest', url: '/', agenda: a });
    }
  }
  for (const k of Object.keys(sec.sent)) if (t - sec.sent[k] > 3 * 86400e3) delete sec.sent[k];
  if (due.length) { saveSec(); for (const m of due) notify(m).catch((e) => console.error(e)); }
}
setInterval(reminderTick, 20000).unref();

/* ---------- MCP（Streamable HTTP，无状态） ---------- */
const itemSchema = {
  title: { type: 'string', description: '标题' },
  start: { type: ['string', 'null'], description: '开始。带时间：YYYY-MM-DDTHH:mm（墙上时间，按 tz 解释）；全天：YYYY-MM-DD；null = 不排时间' },
  end: { type: ['string', 'null'], description: '结束，格式同 start。带时间的不给就按开始时间 + 默认时长' },
  tz: { type: 'string', description: 'IANA 时区，默认用户的显示时区' },
  level: { type: 'string', enum: ['daily', 'weekly', 'long'], description: 'daily=普通条目/日程；weekly=周目标（start 给那周任意一天，全天）；long=长期目标' },
  done: { type: 'boolean' }, archived: { type: 'boolean' },
  tags: { type: 'array', items: { type: 'string' } },
  note: { type: 'string', description: '备注' },
  parentId: { type: ['integer', 'null'], description: '挂到哪个目标下（周目标的 id）' },
  planDate: { type: ['string', 'null'], description: 'YYYY-MM-DD：放进那天的「日规划」清单（只在没有 start 时有效）' },
  remind: { type: ['integer', 'null'], description: '提前几分钟提醒；null=用默认设置；-1=不提醒' },
  folder: { type: ['string', 'null'], description: '「即时」规划里的文件夹名（给没排时间的待办分组）；没有这个文件夹会自动建；null=移出文件夹' },
};
const TOOLS = [
  { name: 'get_agenda', description: '看某一天的完整安排：带时间的日程、全天事项、当天的日规划清单、收件箱（待安排）、本周目标和进度。规划前先调用它。', inputSchema: { type: 'object', properties: { date: { type: 'string', description: 'YYYY-MM-DD，默认今天' } } } },
  { name: 'list_items', description: '按条件查条目。', inputSchema: { type: 'object', properties: { from: { type: 'string', description: '日期范围起 YYYY-MM-DD' }, to: { type: 'string', description: '日期范围止 YYYY-MM-DD' }, q: { type: 'string', description: '标题/备注/标签里的关键词' }, level: { type: 'string', enum: ['daily', 'weekly', 'long'] }, done: { type: 'boolean' }, tag: { type: 'string' }, inbox: { type: 'boolean', description: '只看没排时间的待办' }, folder: { type: 'string', description: '只看这个文件夹里的（空字符串=不在文件夹里的）' }, planDate: { type: 'string' }, archived: { type: 'string', enum: ['false', 'true', 'all'] }, limit: { type: 'integer' } } } },
  { name: 'create_item', description: '新建条目（日程、待办、日规划、周目标）。', inputSchema: { type: 'object', properties: itemSchema, required: ['title'] } },
  { name: 'quick_add', description: '用一句中文新建，比如「明天下午3点开会1小时 #工作」「周五 交周报」。会自动解析时间和标签。', inputSchema: { type: 'object', properties: { text: { type: 'string' }, folder: { type: 'string', description: '没排时间时放进「即时」里的这个文件夹' } }, required: ['text'] } },
  { name: 'update_item', description: '修改条目。只传要改的字段；只改 start 时带时间的块保持原时长。', inputSchema: { type: 'object', properties: Object.assign({ id: { type: 'integer' } }, itemSchema), required: ['id'] } },
  { name: 'complete_item', description: '标记完成（done=false 取消完成）。', inputSchema: { type: 'object', properties: { id: { type: 'integer' }, done: { type: 'boolean', default: true } }, required: ['id'] } },
  { name: 'delete_item', description: '删除条目（不可恢复，优先考虑 archived=true）。', inputSchema: { type: 'object', properties: { id: { type: 'integer' } }, required: ['id'] } },
  { name: 'carry_over', description: '把某天之前（含）没完成的带时间日程顺延到目标日期，保持原来的钟点和时长。', inputSchema: { type: 'object', properties: { upTo: { type: 'string', description: '默认昨天' }, target: { type: 'string', description: '默认今天' } } } },
  { name: 'send_notification', description: '给用户发一条推送通知（手机/电脑）。', inputSchema: { type: 'object', properties: { title: { type: 'string' }, body: { type: 'string' } }, required: ['title'] } },
];
async function callTool(name, a) {
  a = a || {};
  switch (name) {
    case 'get_agenda': return agenda(a.date);
    case 'list_items': { const q = Object.assign({}, a); for (const k of ['done', 'inbox']) if (k in q) q[k] = String(q[k]); const L = filterItems(q); return { count: L.length, items: L.slice(0, a.limit || 200) }; }
    case 'create_item': { const it = createItem(a); saveDb(); return it; }
    case 'quick_add': {
      const st = settingsOut(); const p = C.parseQuick(String(a.text || ''), now(), st.displayTz, st.newDurMin);
      const it = createItem(Object.assign({ tz: st.displayTz }, p, a.folder ? { folder: a.folder } : {})); saveDb(); return it;
    }
    case 'update_item': { const { id, ...p } = a; const it = updateItem(+id, p); saveDb(); return it; }
    case 'complete_item': { const it = updateItem(+a.id, { done: a.done !== false }); saveDb(); return it; }
    case 'delete_item': removeItem(+a.id); saveDb(); return { ok: true, deleted: +a.id };
    case 'carry_over': return carry(a.upTo, a.target);
    case 'send_notification': return notify({ type: 'message', title: String(a.title), body: String(a.body || ''), tag: 'msg-' + now(), url: '/' });
    default: throw httpErr(400, '没有这个工具：' + name);
  }
}
function carry(upTo, target) {
  const z = tzSet(), t = C.todayIn(z); target = target || t; upTo = upTo || C.addDays(t, -1);
  const L = C.unfinishedUpTo(db.items, upTo, z).filter((x) => !x.allDay);
  const moved = L.map((x) => { const p = C.carryPatch(x, target, z); const { id, ...rest } = p; return updateItem(id, rest); });
  if (moved.length) saveDb();
  return { moved: moved.length, items: moved };
}
/* ---------- 合并「记账」的 MCP 工具（可选） ----------
 * 记账是独立的服务和数据库。这里只做转发：tools/list 时把它的工具加上 ledger_ 前缀并进来，
 * tools/call 遇到 ledger_ 开头的就转给它。记账连不上时，规划自己的工具照常能用。 */
const LEDGER_URL = process.env.PLAN_LEDGER_URL || '', LEDGER_TOKEN = process.env.PLAN_LEDGER_TOKEN || '';
const LP = 'ledger_';
let ledgerTools = null, ledgerAt = 0;
async function ledgerRpc(method, params) {
  const r = await fetch(LEDGER_URL, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + LEDGER_TOKEN }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: params || {} }), signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error('记账服务返回 ' + r.status);
  const j = await r.json(); if (j.error) throw new Error(j.error.message || '记账服务出错');
  return j.result;
}
async function getLedgerTools() {
  if (!LEDGER_URL) return [];
  if (ledgerTools && Date.now() - ledgerAt < 300e3) return ledgerTools;
  try {
    const r = await ledgerRpc('tools/list');
    ledgerTools = (r.tools || []).map((t) => Object.assign({}, t, { name: LP + t.name, description: '记账：' + (t.description || '') }));
    ledgerAt = Date.now();
  } catch (e) { if (!ledgerTools) return []; } // 连不上就先用上次拿到的；一次都没拿到就只列规划自己的
  return ledgerTools;
}
const LEDGER_HINT = '名字以 ledger_ 开头的是用户的记账工具（独立的账本）：用户随口说的花销和收入用 ledger_quick_add 直接记，记完用一句话回报；删除、新建分类、改预算前先问用户。';

async function mcp(req, res, body) {
  const one = async (m) => {
    const ok = (result) => ({ jsonrpc: '2.0', id: m.id, result });
    const fail = (code, message) => ({ jsonrpc: '2.0', id: m.id, error: { code, message } });
    if (m.id === undefined) return null; // 通知不回
    switch (m.method) {
      case 'initialize': return ok({ protocolVersion: (m.params && m.params.protocolVersion) || '2025-06-18', capabilities: { tools: { listChanged: false } }, serverInfo: { name: 'plan', title: '规划', version: VERSION }, instructions: AGENT_HINT + (LEDGER_URL ? '\n' + LEDGER_HINT : '') });
      case 'ping': return ok({});
      case 'tools/list': return ok({ tools: TOOLS.concat(await getLedgerTools()) });
      case 'tools/call': {
        const nm = (m.params && m.params.name) || '';
        if (LEDGER_URL && nm.startsWith(LP)) {
          try { return ok(await ledgerRpc('tools/call', { name: nm.slice(LP.length), arguments: m.params.arguments || {} })); }
          catch (e) { return ok({ content: [{ type: 'text', text: '记账服务暂时连不上：' + e.message }], isError: true }); }
        }
        try { const r = await callTool(m.params.name, m.params.arguments); return ok({ content: [{ type: 'text', text: JSON.stringify(r, null, 1) }], structuredContent: Array.isArray(r) ? { result: r } : r }); }
        catch (e) { return ok({ content: [{ type: 'text', text: '出错：' + e.message }], isError: true }); }
      }
      default: return fail(-32601, '不支持的方法：' + m.method);
    }
  };
  let msg; try { msg = JSON.parse(body || 'null'); } catch (e) { return send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'JSON 解析失败' } }); }
  if (Array.isArray(msg)) { const out = (await Promise.all(msg.map(one))).filter(Boolean); return out.length ? send(res, 200, out) : (res.writeHead(202), res.end()); }
  const out = await one(msg || {}); if (!out) { res.writeHead(202); return res.end(); }
  send(res, 200, out);
}
const AGENT_HINT = '这是用户的个人规划系统（日历 + 待办 + 周目标）。时间都是用户时区的墙上时间。改动前先用 get_agenda 看清当天安排，避免和已有日程冲突；删除前先确认。';

/* ---------- HTTP ---------- */
function send(res, status, obj, headers) {
  res.writeHead(status, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Rev': String(db.rev) }, headers || {}));
  res.end(obj === undefined ? '' : JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((res, rej) => { let n = 0; const ch = []; req.on('data', (c) => { n += c.length; if (n > 8 << 20) { rej(httpErr(413, '内容太大')); req.destroy(); } else ch.push(c); }); req.on('end', () => res(Buffer.concat(ch).toString('utf8'))); req.on('error', rej); });
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x'), p = u.pathname, M = req.method, q = Object.fromEntries(u.searchParams);
    const raw = M === 'GET' || M === 'HEAD' ? '' : await readBody(req);
    const body = () => { try { return raw ? JSON.parse(raw) : {}; } catch (e) { throw httpErr(400, 'JSON 解析失败'); } };

    // ---- 不需要登录的 ----
    if (p === '/api/health') return send(res, 200, { ok: true, version: VERSION });
    if (p === '/api/docs') { res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8' }); return res.end(DOCS()); }
    if (p === '/api/login' && M === 'POST') {
      const ip = ipOf(req), f = (fails.get(ip) || []).filter((x) => now() - x < 15 * 60e3);
      if (f.length >= 8) return send(res, 429, { error: '试错太多次了，15 分钟后再试' });
      if (!sec.password) return send(res, 503, { error: '还没设密码。在服务器上运行：plan-passwd' });
      const { password } = body();
      if (!checkPassword(password || '')) { f.push(now()); fails.set(ip, f); await new Promise((r) => setTimeout(r, 600)); return send(res, 401, { error: '密码不对' }); }
      fails.delete(ip);
      const tok = b64u(crypto.randomBytes(32));
      sec.sessions.push({ id: b64u(crypto.randomBytes(6)), hash: sha(tok), created: now(), seen: now(), device: uaName(req.headers['user-agent']) }); saveSec();
      return send(res, 200, { ok: true }, { 'Set-Cookie': `${COOKIE}=${tok}; Path=/; Max-Age=315360000; HttpOnly; Secure; SameSite=Lax` });
    }

    let mu;
    if ((mu = /^\/mcp\/(pl_[\w-]+)$/.exec(p))) {
      // 地址里带令牌的 MCP：只认 agent 令牌，不认登录 cookie
      const w = tokenAuth(mu[1]); if (!w) return send(res, 401, { error: '令牌不对或已删除' });
      if (M === 'POST') return mcp(req, res, raw);
      if (M === 'DELETE') { res.writeHead(204); return res.end(); }
      return send(res, 405, { error: '只支持 POST' }, { Allow: 'POST' });
    }
    const who = auth(req);
    if (p === '/mcp') {
      if (!who) return send(res, 401, { error: '需要令牌：Authorization: Bearer <token>' }, { 'WWW-Authenticate': 'Bearer' });
      if (M === 'POST') return mcp(req, res, raw);
      if (M === 'DELETE') { res.writeHead(204); return res.end(); }
      return send(res, 405, { error: '只支持 POST' }, { Allow: 'POST' });
    }
    if (!p.startsWith('/api/')) return send(res, 404, { error: 'not found' });
    if (!who) return send(res, 401, { error: '没有登录' });
    const sessionOnly = () => { if (who.kind !== 'session') throw httpErr(403, '这个操作只能在网页里登录后做'); };

    // ---- 账户 ----
    if (p === '/api/me') return send(res, 200, { ok: true, kind: who.kind, device: who.s ? who.s.device : who.t.name, rev: db.rev });
    if (p === '/api/logout' && M === 'POST') { sessionOnly(); sec.sessions = sec.sessions.filter((x) => x !== who.s); saveSec(); return send(res, 200, { ok: true }, { 'Set-Cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` }); }
    if (p === '/api/sessions' && M === 'GET') { sessionOnly(); return send(res, 200, { sessions: sec.sessions.map((s) => ({ id: s.id, device: s.device, created: s.created, seen: s.seen, current: s === who.s })) }); }
    if (p === '/api/sessions/others' && M === 'DELETE') { sessionOnly(); const n = sec.sessions.length - 1; sec.sessions = [who.s]; saveSec(); return send(res, 200, { ok: true, removed: n }); }

    // ---- agent 令牌 ----
    if (p === '/api/tokens') {
      sessionOnly();
      if (M === 'GET') return send(res, 200, { tokens: sec.tokens.map((t) => ({ id: t.id, name: t.name, prefix: t.prefix, created: t.created, used: t.used || null })) });
      if (M === 'POST') {
        const name = String(body().name || '').trim().slice(0, 40) || 'Agent';
        const tok = 'pl_' + b64u(crypto.randomBytes(24));
        const t = { id: b64u(crypto.randomBytes(6)), name, hash: sha(tok), prefix: tok.slice(0, 7), created: now() };
        sec.tokens.push(t); saveSec();
        return send(res, 200, { id: t.id, name, token: tok }); // 只在这一次返回明文
      }
    }
    let m;
    if ((m = /^\/api\/tokens\/([\w-]+)$/.exec(p)) && M === 'DELETE') { sessionOnly(); sec.tokens = sec.tokens.filter((t) => t.id !== m[1]); saveSec(); return send(res, 200, { ok: true }); }

    // ---- 推送 ----
    if (p === '/api/push/key') return send(res, 200, { key: sec.vapid.pub });
    if (p === '/api/push/subscribe' && M === 'POST') {
      sessionOnly(); const s = body(); if (!s.endpoint || !s.keys || !s.keys.p256dh || !s.keys.auth) throw httpErr(400, '订阅信息不完整');
      sec.push = sec.push.filter((x) => x.endpoint !== s.endpoint);
      sec.push.push({ endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth }, device: uaName(req.headers['user-agent']), created: now() }); saveSec();
      return send(res, 200, { ok: true, devices: sec.push.length });
    }
    if (p === '/api/push/unsubscribe' && M === 'POST') { sessionOnly(); const { endpoint } = body(); sec.push = sec.push.filter((x) => x.endpoint !== endpoint); saveSec(); return send(res, 200, { ok: true }); }
    if (p === '/api/push/devices') return send(res, 200, { devices: sec.push.map((x) => ({ device: x.device, created: x.created })) });
    if (p === '/api/push/test' && M === 'POST') return send(res, 200, await notify({ type: 'test', title: '提醒测试', body: '能看到这条，提醒就是通的。', tag: 'test', url: '/' }));
    if (p === '/api/notify' && M === 'POST') { const b = body(); if (!b.title) throw httpErr(400, '要有 title'); return send(res, 200, await notify({ type: 'message', title: String(b.title), body: String(b.body || ''), tag: 'msg-' + now(), url: '/' })); }

    // ---- 实时同步 ----
    if (p === '/api/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no', Connection: 'keep-alive' });
      res.write(`retry: 3000\nevent: change\ndata: ${db.rev}\n\n`); streams.add(res);
      req.on('close', () => streams.delete(res)); return;
    }

    // ---- 条目 ----
    if (p === '/api/items' && M === 'GET') { const L = filterItems(q); return send(res, 200, { items: L, rev: db.rev }); }
    if (p === '/api/items' && M === 'POST') { const it = createItem(body()); saveDb(); return send(res, 201, it); }
    if ((m = /^\/api\/items\/(\d+)$/.exec(p))) {
      const id = +m[1];
      if (M === 'GET') { const it = db.items.find((x) => x.id === id); if (!it) throw httpErr(404, '条目不存在'); return send(res, 200, it); }
      if (M === 'PATCH' || M === 'PUT') { const it = updateItem(id, body()); saveDb(); return send(res, 200, it); }
      if (M === 'DELETE') { removeItem(id); saveDb(); return send(res, 200, { ok: true }); }
    }
    if (p === '/api/quick' && M === 'POST') return send(res, 201, await callTool('quick_add', body()));
    if (p === '/api/agenda') return send(res, 200, agenda(q.date));
    if (p === '/api/carry' && M === 'POST') return send(res, 200, carry(body().upTo, body().target));
    if (p === '/api/bulk' && M === 'POST') {
      const b = body(); const created = (b.create || []).map(createItem);
      const updated = (b.update || []).map((u) => { const { id, ...rest } = u; return updateItem(+id, rest); });
      for (const id of b.delete || []) removeItem(+id);
      saveDb(); return send(res, 200, { created, updated, deleted: b.delete || [] });
    }
    if (p === '/api/import' && M === 'POST') {
      sessionOnly(); const d = body(); const src = Array.isArray(d.items) ? d.items : [];
      if (d.replace) {
        // 整体替换，保留原来的 id（从这台设备的本地数据迁移上来时用）
        const items = []; let seq = 0;
        for (const it of src) { const x = norm(pick(it)); x.id = +it.id; if (!x.id || items.some((y) => y.id === x.id)) continue; x.createdAt = it.createdAt || new Date().toISOString(); x.updatedAt = it.updatedAt || x.createdAt; items.push(x); seq = Math.max(seq, x.id); }
        const ids = new Set(items.map((x) => x.id)); for (const x of items) { x.parentId = it0(src, x.id).parentId; if (x.parentId != null && !ids.has(+x.parentId)) x.parentId = null; else if (x.parentId != null) x.parentId = +x.parentId; }
        db.items = items; db.seq = Math.max(db.seq, seq);
        if (d.settings && d.settings.displayTz && C.validTz(d.settings.displayTz)) db.settings.displayTz = d.settings.displayTz;
        if (d.settings && d.settings.newDurMin) db.settings.newDurMin = +d.settings.newDurMin || 30;
        saveDb(); return send(res, 200, { imported: items.length });
      }
      const map = new Map();
      for (const it of src) { const c = createItem(Object.assign({}, it, { parentId: null })); map.set(it.id, c.id); }
      for (const it of src) if (it.parentId != null && map.has(it.parentId)) updateItem(map.get(it.id), { parentId: map.get(it.parentId) });
      saveDb(); return send(res, 200, { imported: src.length });
    }
    if (p === '/api/settings' && M === 'GET') return send(res, 200, settingsOut());
    if (p === '/api/settings' && M === 'PATCH') { const s = patchSettings(body()); saveDb(); return send(res, 200, s); }
    if (p === '/api/export') { res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Disposition': 'attachment; filename="plan-' + C.todayIn(tzSet()) + '.json"' }); return res.end(JSON.stringify({ app: 'planner', version: 1, exportedAt: new Date().toISOString(), settings: settingsOut(), items: db.items }, null, 1)); }
    send(res, 404, { error: '没有这个接口：' + M + ' ' + p });
  } catch (e) {
    if (!e.status) console.error(e);
    if (!res.headersSent) send(res, e.status || 500, { error: e.message || '服务器出错' });
  }
});
const it0 = (src, id) => src.find((x) => +x.id === id) || {};

function DOCS() {
  return `# 规划 · Agent 接口

所有接口都要带令牌：\`Authorization: Bearer <令牌>\`。令牌在网页「设置 → Agent」里新建。

## MCP（推荐）
- 地址：\`${ORIGIN}/mcp\`（Streamable HTTP，无状态），请求头带 \`Authorization: Bearer <令牌>\`
- 客户端不能加请求头时，用 \`${ORIGIN}/mcp/<令牌>\`（令牌就在地址里，地址要当密码保管）
- 工具：${TOOLS.map((t) => '`' + t.name + '`').join('、')}${LEDGER_URL ? '\n- 记账工具（同一个连接器里，名字前加 `ledger_`）：' + (ledgerTools || []).map((t) => '`' + t.name + '`').join('、') : ''}

## REST
基础地址：\`${ORIGIN}/api\`

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | /agenda?date=YYYY-MM-DD | 某天完整安排（默认今天） |
| GET | /items?from=&to=&q=&level=&done=&tag=&inbox=true&folder=&planDate=&archived=false\\|true\\|all | 查条目 |
| GET | /items/:id | 单个条目 |
| POST | /items | 新建 |
| PATCH | /items/:id | 修改（只传要改的字段） |
| DELETE | /items/:id | 删除 |
| POST | /quick {"text":"明天下午3点开会","folder":"可选"} | 一句话新建 |
| POST | /carry {"upTo":"YYYY-MM-DD","target":"YYYY-MM-DD"} | 顺延没做完的 |
| POST | /notify {"title":"…","body":"…"} | 给用户发推送 |
| GET | /settings | 设置 |

## 条目字段
- \`title\` 标题
- \`start\` / \`end\`：带时间写 \`YYYY-MM-DDTHH:mm\`（用户时区的墙上时间），全天写 \`YYYY-MM-DD\`，不排时间写 null
- \`level\`：daily（普通）/ weekly（周目标，start 给那周的任意一天）/ long（长期）
- \`planDate\`：YYYY-MM-DD，放进那天的「日规划」清单（没有 start 时才有效）
- \`parentId\`：挂到哪个周目标下
- \`folder\`：「即时」里的文件夹名，没有就自动建；null 移出文件夹
- \`done\` \`archived\` \`tags\` \`note\`
- \`remind\`：提前几分钟提醒，null 用默认，-1 不提醒

用户时区：${tzSet()}
`;
}

server.listen(PORT, '127.0.0.1', () => console.log(`plan server ${VERSION} on 127.0.0.1:${PORT}, data ${DATA}, ${db.items.length} items`));
