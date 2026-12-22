/* skj accounts server.
   One file, no packages, Node 18 or newer:   node skj-server.js

   What it does: sign up with a four digit pin, sign in, sign out, save one state
   string per account, load it back. That is the whole thing. No admin, no owner,
   nothing else.

   Where the data lives: a Supabase table called kv, two columns, key and val.
   Every key this server touches starts with skj: and nothing else is ever read or
   written. The table already exists, so there is no schema to create.

     skj:acct:<name>        the account: salt, hash, made
     skj:sess:<sha256>      one session, holding the name and when it expires
     skj:save:<name>:head   the newest revision number for that account
     skj:save:<name>:<rev>  one revision, holding the state string
     skj:lock:<name>        wrong pin counting, so guessing cannot go on forever

   Environment:
     SUPABASE_URL   the project url, no trailing slash
     SUPABASE_KEY   the project secret key
     PORT           the host sets this; 8080 if it does not
     TOKEN_DAYS     how long a sign in lasts, 30 if not set

   If the two Supabase variables are missing the server still starts and still
   answers, it just says plainly that it is not set up. It never crashes on
   startup and never answers with a stack trace. */

'use strict';

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = Number(process.env.PORT) || 8080;
const SB_URL = String(process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SB_KEY = String(process.env.SUPABASE_KEY || '');
const TOKEN_DAYS = Math.max(1, Math.min(365, Number(process.env.TOKEN_DAYS) || 30));
const OWNER = String(process.env.OWNER_ACCOUNT || '').trim().toLowerCase().slice(0, 20);
const CONFIGURED = !!(SB_URL && SB_KEY);

const PREFIX = 'skj:';

/* The game page lives in the repo next to this file, and is streamed from disk rather
   than read into memory, because it is a very large single file. */
const PAGE_NAME = 'poki-world.html';
const PAGE_CACHE = 'public, max-age=86400';
const PAGE_RESCAN_MS = 10000;   /* look at the directory again at most this often */
let pagePick = null;            /* the file being served, and when we last looked */
let pageLooked = 0;
const MAX_STATE = 1000000;      /* one megabyte of state, as a string */
const MAX_BODY = 1300000;       /* a little more, for the json around it */
const FETCH_MS = 8000;          /* never let a database call hang a player */
const KEEP_REVISIONS = 5;       /* older revisions are cleaned up after a save */
const MAX_TRIES = 5;            /* wrong pins before a wait */
const LOCK_MS = 15 * 60000;
const SEEN_MS = 20000;          /* a player drops off the list this long after their last move */
const SAY_MAX = 300;            /* one spoken line, in characters */
const HEARD_KEEP = 300;         /* how many spoken lines are kept in memory */

if (!CONFIGURED) {
  console.log('[skj] not configured yet, missing: ' + [!SB_URL ? 'SUPABASE_URL' : '', !SB_KEY ? 'SUPABASE_KEY' : ''].filter(Boolean).join(' and '));
} else {
  console.log('[skj] ready, sessions last ' + TOKEN_DAYS + ' days, owner ' + (OWNER || 'not set'));
}

/* ---------- little helpers ---------- */

function sha(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }

function pinHash(pin, salt) {
  return crypto.scryptSync(String(pin), salt, 32).toString('hex');
}

function sameHex(a, b) {
  const x = Buffer.from(String(a || ''), 'utf8');
  const y = Buffer.from(String(b || ''), 'utf8');
  if (x.length !== y.length) return false;
  try { return crypto.timingSafeEqual(x, y); } catch (e) { return false; }
}

/* the name he types, tidied: trimmed, lower case, a few safe characters */
function cleanName(raw) {
  const n = String(raw == null ? '' : raw).trim().toLowerCase().slice(0, 20);
  if (n.length < 2) return null;
  if (!/^[a-z0-9 _-]+$/.test(n)) return null;
  return n;
}

function ok(res, code, obj) {
  res.writeHead(code, headers());
  res.end(JSON.stringify(Object.assign({ ok: true }, obj || {})));
}

/* every failure looks the same shape, and says one short thing the game can speak */
function fail(res, status, code, message) {
  res.writeHead(status, headers());
  res.end(JSON.stringify({ ok: false, code: code, message: message }));
}

function headers() {
  return {
    'content-type': 'application/json; charset=utf-8',
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type',
    'access-control-max-age': '86400',
    'cache-control': 'no-store'
  };
}

/* ---------- the database, through Supabase's REST interface ---------- */

async function dbFetch(path, opts) {
  const o = opts || {};
  const url = SB_URL + '/rest/v1/' + path;
  const h = {
    apikey: SB_KEY,
    authorization: 'Bearer ' + SB_KEY,
    'content-type': 'application/json',
    prefer: o.prefer || 'return=minimal'
  };
  const init = { method: o.method || 'GET', headers: h };
  if (o.body !== undefined) init.body = JSON.stringify(o.body);
  if (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) init.signal = AbortSignal.timeout(FETCH_MS);
  const r = await fetch(url, init);
  const text = await r.text();
  let body = null;
  if (text) { try { body = JSON.parse(text); } catch (e) { body = text; } }
  return { status: r.status, ok: r.ok, body: body };
}

class StoreError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

async function dbGet(key) {
  let r;
  try {
    r = await dbFetch('kv?select=val&key=eq.' + encodeURIComponent(key));
  } catch (e) {
    throw new StoreError('store_unreachable', 'The save service cannot be reached just now.');
  }
  if (!r.ok) throw new StoreError('store_error', 'The save service answered with a problem.');
  if (!Array.isArray(r.body) || !r.body.length) return null;
  return r.body[0].val;
}

async function dbInsert(key, val) {
  let r;
  try {
    r = await dbFetch('kv', { method: 'POST', body: [{ key: key, val: val }] });
  } catch (e) {
    throw new StoreError('store_unreachable', 'The save service cannot be reached just now.');
  }
  if (r.status === 409) return false;             /* the key is already there */
  if (!r.ok) throw new StoreError('store_error', 'The save service answered with a problem.');
  return true;
}

/* write a row whether or not it is already there: insert, and on a clash replace.
   A plain update would silently do nothing the first time a key is written. */
async function dbPut(key, val) {
  let r;
  try {
    r = await dbFetch('kv?on_conflict=key', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=minimal',
      body: [{ key: key, val: val }]
    });
  } catch (e) {
    throw new StoreError('store_unreachable', 'The save service cannot be reached just now.');
  }
  if (!r.ok) throw new StoreError('store_error', 'The save service answered with a problem.');
  return true;
}

/* every row whose key starts with this, for the lists */
async function dbList(prefix, limit) {
  let r;
  try {
    r = await dbFetch('kv?select=key,val&key=like.' + encodeURIComponent(prefix).replace(/%2A/g, '*') + '*&limit=' + String(limit || 200));
  } catch (e) {
    throw new StoreError('store_unreachable', 'The save service cannot be reached just now.');
  }
  if (!r.ok) throw new StoreError('store_error', 'The save service answered with a problem.');
  return Array.isArray(r.body) ? r.body : [];
}

async function dbDelete(key) {
  try {
    await dbFetch('kv?key=eq.' + encodeURIComponent(key), { method: 'DELETE' });
  } catch (e) { /* best effort, nothing depends on it */ }
}

/* ---------- accounts ---------- */

const acctKey = (n) => PREFIX + 'acct:' + n;
const sessKey = (t) => PREFIX + 'sess:' + sha(t);
const headKey = (n) => PREFIX + 'save:' + n + ':head';
const saveKey = (n, r) => PREFIX + 'save:' + n + ':' + r;
const lockKey = (n) => PREFIX + 'lock:' + n;

async function getAccount(name) {
  const raw = await dbGet(acctKey(name));
  if (!raw) return null;
  try { return JSON.parse(raw); } catch (e) { return null; }
}

async function issueSession(name) {
  const token = crypto.randomBytes(32).toString('hex');
  const exp = Date.now() + TOKEN_DAYS * 86400000;
  const made = Date.now();
  await dbPut(sessKey(token), JSON.stringify({ name: name, exp: exp, made: made }));
  return { token: token, exp: exp };
}

async function checkSession(token) {
  if (!token) return { ok: false, code: 'no_token', message: 'Sign in first.' };
  const raw = await dbGet(sessKey(token));
  if (!raw) return { ok: false, code: 'bad_token', message: 'That sign in is not known here. Sign in again.' };
  let s;
  try { s = JSON.parse(raw); } catch (e) { return { ok: false, code: 'bad_token', message: 'That sign in is not known here. Sign in again.' }; }
  if (!s || !s.exp || s.exp < Date.now()) {
    await dbDelete(sessKey(token));
    return { ok: false, code: 'token_expired', message: 'That sign in has run out. Sign in again.' };
  }
  return { ok: true, name: s.name };
}

async function lockState(name) {
  const raw = await dbGet(lockKey(name));
  if (!raw) return { tries: 0, until: 0 };
  try { const v = JSON.parse(raw); return { tries: Number(v.tries) || 0, until: Number(v.until) || 0 }; } catch (e) { return { tries: 0, until: 0 }; }
}

async function setLock(name, tries, until) {
  if (!tries && !until) { await dbDelete(lockKey(name)); return; }
  await dbPut(lockKey(name), JSON.stringify({ tries: tries, until: until }));
}

/* ---------- the handlers ---------- */

async function handleSignup(res, body) {
  const name = cleanName(body.name);
  if (!name) return fail(res, 400, 'bad_name', 'A name needs two or more letters or numbers.');
  const pin = String(body.pin == null ? '' : body.pin).trim();
  if (!/^[0-9]{8}$/.test(pin)) return fail(res, 400, 'eight_digits', 'The pin has to be eight numbers.');
  if (await getAccount(name)) return fail(res, 409, 'name_taken', 'That name is already used here. Choose another, or sign in to it.');
  const salt = crypto.randomBytes(16).toString('hex');
  const rec = JSON.stringify({ salt: salt, hash: pinHash(pin, salt), algo: 'scrypt', made: Date.now() });
  const won = await dbInsert(acctKey(name), rec);
  if (!won) return fail(res, 409, 'name_taken', 'That name is already used here. Choose another, or sign in to it.');
  const s = await issueSession(name);
  console.log('[skj] made an account: ' + name);
  return ok(res, 201, { name: name, token: s.token, exp: s.exp });
}

async function handleSignin(res, body) {
  const name = cleanName(body.name);
  if (!name) return fail(res, 400, 'bad_name', 'A name needs two or more letters or numbers.');
  /* four to eight digits, so an account made under the old four digit rule still signs in */
  const pin = String(body.pin == null ? '' : body.pin).trim();
  if (!/^[0-9]{4,8}$/.test(pin)) return fail(res, 400, 'bad_pin', 'The pin has to be between four and eight numbers.');
  const lock = await lockState(name);
  if (lock.until && lock.until > Date.now()) {
    const mins = Math.max(1, Math.ceil((lock.until - Date.now()) / 60000));
    return fail(res, 429, 'locked', 'Too many wrong pins. Wait ' + mins + ' more minute' + (mins === 1 ? '' : 's') + ' and try again.');
  }
  const a = await getAccount(name);
  if (!a) return fail(res, 404, 'no_account', 'No account called ' + name + ' here. Sign up first.');
  const good = sameHex(pinHash(pin, a.salt), a.hash);
  if (!good) {
    const tries = lock.tries + 1;
    if (tries >= MAX_TRIES) {
      await setLock(name, 0, Date.now() + LOCK_MS);
      return fail(res, 429, 'locked', 'Too many wrong pins. Wait fifteen minutes and try again.');
    }
    await setLock(name, tries, 0);
    return fail(res, 401, 'wrong_pin', 'That pin is not right for ' + name + '.');
  }
  await setLock(name, 0, 0);
  const s = await issueSession(name);
  console.log('[skj] signed in: ' + name);
  return ok(res, 200, { name: name, token: s.token, exp: s.exp });
}

async function handleSignout(res, body) {
  const token = String(body.token == null ? '' : body.token);
  if (!token) return fail(res, 400, 'no_token', 'Sign in first.');
  await dbDelete(sessKey(token));
  return ok(res, 200, { signedOut: true });
}

async function handleSave(res, body) {
  const token = String(body.token == null ? '' : body.token);
  const chk = await checkSession(token);
  if (!chk.ok) return fail(res, 401, chk.code, chk.message);
  const state = body.state;
  if (state === undefined || state === null) return fail(res, 400, 'state_missing', 'There was nothing to save.');
  const text = typeof state === 'string' ? state : JSON.stringify(state);
  if (text.length > MAX_STATE) return fail(res, 413, 'state_too_big', 'That save is too big. The limit is one megabyte.');

  const head = await getHead(chk.name);
  for (let attempt = 0; attempt < 3; attempt++) {
    const rev = (await getHead(chk.name)) + 1;
    const rec = JSON.stringify({ rev: rev, at: Date.now(), state: text });
    const won = await dbInsert(saveKey(chk.name, rev), rec);
    if (won) {
      await dbPut(headKey(chk.name), String(rev));
      pruneSaves(chk.name, rev);
      return ok(res, 200, { rev: rev });
    }
    await new Promise((r) => setTimeout(r, 40));
  }
  return fail(res, 409, 'save_busy', 'The save could not be written just now. Try once more.');
}

async function getHead(name) {
  const raw = await dbGet(headKey(name));
  const n = Number(raw || 0);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/* old revisions are dropped so the table does not grow forever; failures are ignored */
function pruneSaves(name, rev) {
  const old = rev - KEEP_REVISIONS;
  if (old < 1) return;
  dbDelete(saveKey(name, old)).catch(() => {});
}

async function handleLoad(res, token) {
  const chk = await checkSession(token);
  if (!chk.ok) return fail(res, 401, chk.code, chk.message);
  const head = await getHead(chk.name);
  if (!head) return ok(res, 200, { name: chk.name, rev: 0, state: null, empty: true });
  let raw = await dbGet(saveKey(chk.name, head));
  let rev = head;
  /* if the newest revision is missing, walk back a little rather than fail */
  for (let i = 0; !raw && i < KEEP_REVISIONS && rev > 1; i++) {
    rev -= 1;
    raw = await dbGet(saveKey(chk.name, rev));
  }
  if (!raw) return ok(res, 200, { name: chk.name, rev: 0, state: null, empty: true });
  let rec;
  try { rec = JSON.parse(raw); } catch (e) { return fail(res, 500, 'save_damaged', 'That save could not be read. Save again to replace it.'); }
  return ok(res, 200, { name: chk.name, rev: rec.rev, at: rec.at, state: rec.state });
}


/* ---------- who is where, and what they said ----------
   Presence and speech are kept in memory, not in the database. One instance, so
   that is enough, and it costs nothing. The price is that it all disappears when
   the service sleeps; the game simply shows nobody until people move again. */

const here = new Map();          /* name -> where they are and how they are treated */
const kicked = new Set();        /* names the owner removed, told once on their next call */
const notices = new Map();       /* name -> things the owner did to them, told once */
const NOTICE_KEEP = 40;          /* a queue never grows past this */
let saySeq = 0;
const heard = [];                /* the last few spoken lines */

function prunePlayers() {
  const cut = Date.now() - SEEN_MS;
  for (const [n, p] of here) { if (!p.at || p.at < cut) here.delete(n); }
}

function playerRecord(name) {
  let p = here.get(name);
  if (!p) {
    p = { name: name, x: null, y: null, dir: '', zone: '', at: 0, frozen: false, invisible: false, muted: false, slow: 1, tp: null };
    here.set(name, p);
  }
  return p;
}

function shown(p) {
  return { name: p.name, x: p.x, y: p.y, dir: p.dir, zone: p.zone, frozen: !!p.frozen, invisible: !!p.invisible, slow: p.slow || 1 };
}

function numOrNull(v) { const n = Number(v); return Number.isFinite(n) ? n : null; }

/* Something the owner did to a player. The code is what the game speaks in its own
   language; text is only a short English fallback. Amounts and counts live in their own
   field so nothing has to be picked out of a sentence. */
function tell(name, code, amount, text) {
  let q = notices.get(name);
  if (!q) { q = []; notices.set(name, q); }
  q.push({ code: code, from: OWNER || 'owner', amount: (amount === undefined || amount === null) ? null : amount, text: text || '', at: Date.now() });
  while (q.length > NOTICE_KEEP) q.shift();
}

function takeNotices(name) {
  const q = notices.get(name);
  if (!q || !q.length) return [];
  notices.delete(name);
  return q;
}

/* what a player is allowed to know about themselves right now */
async function ownState(name) {
  const p = playerRecord(name);
  return {
    frozen: !!p.frozen, slow: p.slow || 1, muted: !!p.muted, invisible: !!p.invisible,
    coins: await getCoins(name), banned: await isBanned(name)
  };
}

/* banned lives in the database so a restart does not forgive it; the rest are live states */
const banKey = (n) => PREFIX + 'ban:' + n;
const coinKey = (n) => PREFIX + 'coins:' + n;

async function isBanned(name) { return (await dbGet(banKey(name))) === '1'; }
async function getCoins(name) { const raw = await dbGet(coinKey(name)); const n = Number(raw || 0); return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0; }
async function setCoins(name, n) { await dbPut(coinKey(name), String(Math.max(0, Math.floor(n)))); }

async function dbDeleteLike(pattern) {
  try {
    await dbFetch('kv?key=like.' + encodeURIComponent(pattern).replace(/%2A/g, '*'), { method: 'DELETE' });
  } catch (e) {
    throw new StoreError('store_unreachable', 'The save service cannot be reached just now.');
  }
}

/* the two things every guarded call needs */
async function requirePlayer(token) {
  const chk = await checkSession(token);
  if (!chk.ok) return chk;
  if (await isBanned(chk.name)) { here.delete(chk.name); return { ok: false, code: 'banned', message: 'You are banned from this server.' }; }
  if (kicked.has(chk.name)) { kicked.delete(chk.name); here.delete(chk.name); return { ok: false, code: 'kicked', message: 'The owner removed you from the game.' }; }
  return chk;
}

/* The owner is the account named in OWNER_ACCOUNT, compared without caring about
   capitals, exactly like sign in. Nothing in a request body is ever trusted for this.
   If that account has not been made here yet, the tools stay shut and say so plainly
   rather than falling back to anything. */
async function requireOwner(token) {
  const chk = await checkSession(token);
  if (!chk.ok) return chk;
  if (!OWNER) return { ok: false, code: 'no_owner', message: 'No owner is set on this server, so the owner tools are shut.' };
  if (String(chk.name).toLowerCase() === OWNER) return chk;
  if (!(await getAccount(OWNER))) {
    return { ok: false, code: 'owner_not_created', message: 'The developer account ' + OWNER + ' has not been made on this server yet. Sign up as ' + OWNER + ' first.' };
  }
  return { ok: false, code: 'not_owner', message: 'That account does not have the owner tools.' };
}

function failGuard(res, g) {
  const status = g.code === 'no_token' || g.code === 'bad_token' || g.code === 'token_expired' ? 401 : 403;
  return fail(res, status, g.code, g.message);
}

/* ---------- presence handlers ---------- */

async function handleMove(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const p = playerRecord(g.name);
  /* a frozen player does not move, and the server is the one that decides that */
  if (p.frozen) return fail(res, 403, 'frozen', 'You are frozen. Wait for the owner to let you go.');
  const x = numOrNull(body.x), y = numOrNull(body.y);
  if (x !== null) p.x = x;
  if (y !== null) p.y = y;
  p.dir = String(body.dir == null ? p.dir : body.dir).slice(0, 8);
  p.zone = String(body.zone == null ? p.zone : body.zone).slice(0, 24);
  p.at = Date.now();
  const tp = p.tp; p.tp = null;
  const st = await ownState(g.name);
  const out = { at: p.at, x: p.x, y: p.y, zone: p.zone, frozen: st.frozen, slow: st.slow, muted: st.muted, invisible: st.invisible, coins: st.coins, banned: st.banned, notices: takeNotices(g.name) };
  if (tp) out.tp = tp;
  return ok(res, 200, out);
}

/* the same answer, for a player who is standing still and only asking how they are */
async function handleMe(res, token) {
  const g = await requirePlayer(token);
  if (!g.ok) return failGuard(res, g);
  const p = playerRecord(g.name);
  p.at = Date.now();
  const st = await ownState(g.name);
  return ok(res, 200, {
    name: g.name, at: p.at, x: p.x, y: p.y, zone: p.zone,
    frozen: st.frozen, slow: st.slow, muted: st.muted, invisible: st.invisible, coins: st.coins, banned: st.banned,
    notices: takeNotices(g.name)
  });
}

async function handlePlayers(res, token) {
  const g = await requirePlayer(token);
  if (!g.ok) return failGuard(res, g);
  const me = playerRecord(g.name);
  me.at = Date.now();
  prunePlayers();
  const cut = Date.now() - SEEN_MS;
  const list = [];
  for (const p of here.values()) {
    if (p.name === g.name) continue;
    if (!p.at || p.at < cut) continue;
    list.push(shown(p));
  }
  return ok(res, 200, { now: Date.now(), players: list });
}

async function handleSay(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const p = playerRecord(g.name);
  if (p.muted) return fail(res, 403, 'muted', 'You are muted on this server.');
  const text = String(body.text == null ? '' : body.text).trim().slice(0, SAY_MAX);
  if (!text) return fail(res, 400, 'say_empty', 'There was nothing to say.');
  p.at = Date.now();
  saySeq += 1;
  heard.push({ id: saySeq, name: g.name, zone: p.zone || '', text: text, at: Date.now() });
  while (heard.length > HEARD_KEEP) heard.shift();
  return ok(res, 200, { id: saySeq });
}

async function handleHeard(res, token, sinceRaw) {
  const g = await requirePlayer(token);
  if (!g.ok) return failGuard(res, g);
  const p = playerRecord(g.name);
  p.at = Date.now();
  const since = Number(sinceRaw || 0);
  const from = Number.isFinite(since) && since > 0 ? since : 0;
  const lines = [];
  for (const line of heard) {
    if (line.id <= from) continue;
    if (line.name === g.name) continue;
    if (line.zone !== '*' && line.zone !== (p.zone || '')) continue;
    lines.push(line);
  }
  return ok(res, 200, { now: saySeq, lines: lines });
}

/* ---------- teams ----------
   A team is one row: its name, its password (kept only as a hash), who owns it, up to four
   members, whether its building is bought, and who is inside the building now. The password is
   what a player is given by the person who made the team, so joining is by password and the team
   list never shows it. A player is in one team at a time. */

const TEAM_SIZE = 4;
const TEAM_PREFIX = PREFIX + 'team:';
const memberKey = (n) => PREFIX + 'teamof:' + n;

async function readTeam(id) {
  const raw = await dbGet(TEAM_PREFIX + id);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch (e) { return null; }
}
async function writeTeam(t) { await dbPut(TEAM_PREFIX + t.id, JSON.stringify(t)); }

async function teamRows() {
  const rows = await dbList(TEAM_PREFIX, 500);
  const out = [];
  for (const r of rows) {
    let t = null;
    try { t = JSON.parse(r.val); } catch (e) { t = null; }
    if (t && t.id) out.push(t);
  }
  return out;
}

async function myTeamName(name) {
  const id = await dbGet(memberKey(name));
  return id || null;
}

function teamPassword(teamId, password) { return sha('team:' + String(teamId) + ':' + String(password)); }

async function handleTeams(res, token) {
  const g = await requirePlayer(token);
  if (!g.ok) return failGuard(res, g);
  const rows = await teamRows();
  const out = rows.map((t) => ({ id: t.id, name: t.name, members: (t.members || []).length, owner: t.owner, building: !!t.building, size: TEAM_SIZE }));
  out.sort((a, b) => String(a.name).localeCompare(String(b.name)));
  return ok(res, 200, { teams: out, size: TEAM_SIZE });
}

async function handleMyTeam(res, token) {
  const g = await requirePlayer(token);
  if (!g.ok) return failGuard(res, g);
  const id = await myTeamName(g.name);
  if (!id) return ok(res, 200, { team: null });
  const t = await readTeam(id);
  if (!t) return ok(res, 200, { team: null });
  return ok(res, 200, {
    team: { id: t.id, name: t.name, owner: t.owner, members: t.members || [], building: !!t.building,
      inside: t.inside || [], size: TEAM_SIZE, mine: t.owner === g.name }
  });
}

async function handleTeamCreate(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const name = String(body.name == null ? '' : body.name).trim().slice(0, 40);
  const password = String(body.password == null ? '' : body.password);
  if (!name) return fail(res, 400, 'team_name_missing', 'The team needs a name.');
  if (password.length < 4) return fail(res, 400, 'team_password_short', 'The team password needs at least four characters.');
  const had = await myTeamName(g.name);
  if (had) return fail(res, 409, 'already_in_team', 'You are already in a team.');
  const rows = await teamRows();
  const taken = rows.some((t) => String(t.name).toLowerCase() === name.toLowerCase());
  if (taken) return fail(res, 409, 'team_name_taken', 'There is already a team called ' + name + '.');
  const id = 't' + String(Date.now()) + String(Math.floor(Math.random() * 900) + 100);
  const team = { id: id, name: name, owner: g.name, members: [g.name], building: false, inside: [], at: Date.now(), pw: '' };
  team.pw = teamPassword(id, password);
  await writeTeam(team);
  await dbPut(memberKey(g.name), id);
  return ok(res, 200, { id: id, name: name, owner: g.name, members: team.members, building: false });
}

async function handleTeamJoin(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const password = String(body.password == null ? '' : body.password);
  if (!password) return fail(res, 400, 'team_password_missing', 'Type the team password.');
  const had = await myTeamName(g.name);
  if (had) return fail(res, 409, 'already_in_team', 'You are already in a team.');
  const rows = await teamRows();
  let found = null;
  for (const t of rows) {
    if (t.pw && t.pw === teamPassword(t.id, password)) { found = t; break; }
  }
  if (!found) return fail(res, 404, 'team_password_wrong', 'That password does not belong to any team.');
  if ((found.members || []).length >= TEAM_SIZE) return fail(res, 409, 'team_full', found.name + ' is full, four people.');
  found.members = (found.members || []).concat([g.name]);
  await writeTeam(found);
  await dbPut(memberKey(g.name), found.id);
  return ok(res, 200, { id: found.id, name: found.name, owner: found.owner, members: found.members, building: !!found.building });
}

async function handleTeamLeave(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const id = await myTeamName(g.name);
  if (!id) return fail(res, 409, 'not_in_team', 'You are not in a team.');
  const t = await readTeam(id);
  if (!t) { await dbDelete(memberKey(g.name)); return ok(res, 200, { left: true }); }
  t.members = (t.members || []).filter((n) => n !== g.name);
  t.inside = (t.inside || []).filter((n) => n !== g.name);
  if (t.owner === g.name) {
    if (t.members.length) t.owner = t.members[0];
    else {
      await dbDelete(TEAM_PREFIX + t.id);
      await dbDelete(memberKey(g.name));
      return ok(res, 200, { left: true, dissolved: true });
    }
  }
  await writeTeam(t);
  await dbDelete(memberKey(g.name));
  return ok(res, 200, { left: true, owner: t.owner });
}

async function handleTeamBuilding(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const id = await myTeamName(g.name);
  if (!id) return fail(res, 409, 'not_in_team', 'You are not in a team.');
  const t = await readTeam(id);
  if (!t) return fail(res, 404, 'team_missing', 'That team is not here any more.');
  if (t.owner !== g.name) return fail(res, 403, 'not_team_owner', 'Only the one who made the team can buy its building.');
  if (t.building) return ok(res, 200, { building: true, already: true });
  if (body.bought === false) return ok(res, 200, { building: false });
  t.building = true;
  t.boughtAt = Date.now();
  await writeTeam(t);
  return ok(res, 200, { building: true });
}

async function handleTeamInside(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const id = await myTeamName(g.name);
  if (!id) return fail(res, 409, 'not_in_team', 'You are not in a team.');
  const t = await readTeam(id);
  if (!t) return fail(res, 404, 'team_missing', 'That team is not here any more.');
  if (!t.building) return fail(res, 409, 'no_building', 'The team has no building yet.');
  const want = body.in !== false;
  const inside = (t.inside || []).filter((n) => n !== g.name);
  if (want) inside.push(g.name);
  t.inside = inside;
  await writeTeam(t);
  return ok(res, 200, { inside: t.inside, building: true });
}

/* ---------- the owner tools ---------- */

function badTarget(raw) {
  const n = cleanName(raw);
  return n;
}

async function targetAccount(raw) {
  const n = badTarget(raw);
  if (!n) return { ok: false, code: 'bad_target', message: 'That is not a name here.' };
  const a = await getAccount(n);
  if (!a) return { ok: false, code: 'no_target', message: 'No account called ' + n + ' here.' };
  return { ok: true, name: n, acct: a };
}

async function handleAdminPlayers(res, token) {
  const g = await requireOwner(token);
  if (!g.ok) return failGuard(res, g);
  prunePlayers();
  const cut = Date.now() - SEEN_MS;
  const out = [];
  for (const p of here.values()) {
    if (!p.at || p.at < cut) continue;
    out.push({
      name: p.name, x: p.x, y: p.y, dir: p.dir, zone: p.zone,
      frozen: !!p.frozen, invisible: !!p.invisible, muted: !!p.muted, slow: p.slow || 1,
      banned: await isBanned(p.name), coins: await getCoins(p.name)
    });
  }
  return ok(res, 200, { now: Date.now(), players: out });
}

async function handleAdminCoins(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const t = await targetAccount(body.target);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  const amount = Math.trunc(Number(body.amount));
  if (!Number.isFinite(amount)) return fail(res, 400, 'bad_amount', 'The amount has to be a whole number.');
  const before = await getCoins(t.name);
  const now = Math.max(0, before + amount);
  await setCoins(t.name, now);
  const delta = now - before;
  if (delta > 0) tell(t.name, 'coins_given', delta);
  if (delta < 0) tell(t.name, 'coins_taken', -delta);
  return ok(res, 200, { target: t.name, coins: now });
}

async function handleAdminFlag(res, body, kind) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const name = badTarget(body.target);
  if (!name) return fail(res, 400, 'bad_target', 'That is not a name here.');
  const p = here.get(name);
  if (!p) return fail(res, 404, 'not_online', name + ' is not in the game just now.');
  if (kind === 'freeze') { p.frozen = !!body.frozen; tell(name, p.frozen ? 'frozen' : 'unfrozen'); }
  if (kind === 'invisible') { p.invisible = !!body.on; tell(name, p.invisible ? 'invisible_on' : 'invisible_off'); }
  if (kind === 'mute') { p.muted = !!body.muted; tell(name, p.muted ? 'muted' : 'unmuted'); }
  return ok(res, 200, { target: name, frozen: !!p.frozen, invisible: !!p.invisible, muted: !!p.muted });
}

async function handleAdminKick(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const name = badTarget(body.target);
  if (!name) return fail(res, 400, 'bad_target', 'That is not a name here.');
  const p = here.get(name);
  if (!p) return fail(res, 404, 'not_online', name + ' is not in the game just now.');
  kicked.add(name);
  tell(name, 'kicked');
  here.delete(name);
  return ok(res, 200, { target: name, kicked: true });
}

async function handleAdminBan(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const t = await targetAccount(body.target);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  const on = !!body.banned;
  if (on) await dbPut(banKey(t.name), '1'); else await dbDelete(banKey(t.name));
  tell(t.name, on ? 'banned' : 'unbanned');
  if (on) here.delete(t.name);
  return ok(res, 200, { target: t.name, banned: on });
}

async function handleAdminPin(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const t = await targetAccount(body.target);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  const pin = String(body.pin == null ? '' : body.pin).trim();
  if (!/^[0-9]{4,8}$/.test(pin)) return fail(res, 400, 'bad_pin', 'The pin has to be between four and eight numbers.');
  const salt = crypto.randomBytes(16).toString('hex');
  const rec = Object.assign({}, t.acct, { salt: salt, hash: pinHash(pin, salt), algo: 'scrypt', made: Date.now() });
  await dbPut(acctKey(t.name), JSON.stringify(rec));
  await setLock(t.name, 0, 0);
  tell(t.name, 'pin_changed');
  return ok(res, 200, { target: t.name, pinChanged: true });
}

async function handleAdminName(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const t = await targetAccount(body.target);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  const next = cleanName(body.name);
  if (!next) return fail(res, 400, 'bad_name', 'A name needs two or more letters or numbers.');
  if (next === t.name) return ok(res, 200, { from: t.name, to: next });
  if (await getAccount(next)) return fail(res, 409, 'name_taken', 'That name is already used here.');
  if (!(await dbInsert(acctKey(next), JSON.stringify(t.acct)))) return fail(res, 409, 'name_taken', 'That name is already used here.');

  /* carry the newest save, the coins and the ban across, then drop the old account */
  const head = await getHead(t.name);
  if (head) {
    const raw = await dbGet(saveKey(t.name, head));
    if (raw) { await dbPut(saveKey(next, head), raw); await dbPut(headKey(next), String(head)); }
  }
  const coins = await getCoins(t.name);
  if (coins) { await setCoins(next, coins); await dbDelete(coinKey(t.name)); }
  if (await isBanned(t.name)) { await dbPut(banKey(next), '1'); await dbDelete(banKey(t.name)); }
  await dbDelete(acctKey(t.name));
  await dbDelete(headKey(t.name));
  const live = here.get(t.name);
  if (live) { here.delete(t.name); live.name = next; here.set(next, live); }
  /* anything already waiting follows them to the new name; the rename itself is told
     to the name they are still connected under, so they hear it without signing in again */
  const waiting = notices.get(t.name);
  notices.delete(t.name);
  if (waiting && waiting.length) notices.set(next, waiting);
  tell(t.name, 'renamed', null, next);
  return ok(res, 200, { from: t.name, to: next });
}

async function handleAdminSaveRead(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const t = await targetAccount(body.target);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  const head = await getHead(t.name);
  if (!head) return ok(res, 200, { target: t.name, rev: 0, state: null, empty: true });
  const raw = await dbGet(saveKey(t.name, head));
  if (!raw) return ok(res, 200, { target: t.name, rev: 0, state: null, empty: true });
  let rec; try { rec = JSON.parse(raw); } catch (e) { return fail(res, 500, 'save_damaged', 'That save could not be read.'); }
  return ok(res, 200, { target: t.name, rev: rec.rev, at: rec.at, state: rec.state });
}

async function handleAdminSaveWrite(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const t = await targetAccount(body.target);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  const state = body.state;
  if (state === undefined || state === null) return fail(res, 400, 'state_missing', 'There was nothing to save.');
  const text = typeof state === 'string' ? state : JSON.stringify(state);
  if (text.length > MAX_STATE) return fail(res, 413, 'state_too_big', 'That save is too big. The limit is one megabyte.');
  const rev = (await getHead(t.name)) + 1;
  const wrote = await dbInsert(saveKey(t.name, rev), JSON.stringify({ rev: rev, at: Date.now(), state: text }));
  if (!wrote) return fail(res, 409, 'save_busy', 'The save could not be written just now. Try once more.');
  await dbPut(headKey(t.name), String(rev));
  pruneSaves(t.name, rev);
  tell(t.name, 'save_replaced');
  return ok(res, 200, { target: t.name, rev: rev });
}

async function handleAdminBroadcast(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const text = String(body.text == null ? '' : body.text).trim().slice(0, SAY_MAX);
  if (!text) return fail(res, 400, 'say_empty', 'There was nothing to say.');
  saySeq += 1;
  heard.push({ id: saySeq, name: g.name, zone: '*', text: text, at: Date.now() });
  while (heard.length > HEARD_KEEP) heard.shift();
  return ok(res, 200, { id: saySeq, to: 'everyone' });
}

async function handleAdminReset(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const raw = String(body.target == null ? '' : body.target).trim().toLowerCase();
  if (raw === 'all') {
    await dbDeleteLike(PREFIX + 'save:*');
    for (const n of here.keys()) tell(n, 'reset');
    return ok(res, 200, { target: 'all', reset: true });
  }
  const t = await targetAccount(raw);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  await dbDeleteLike(PREFIX + 'save:' + t.name + ':*');
  tell(t.name, 'reset');
  return ok(res, 200, { target: t.name, reset: true });
}

async function handleAdminTeleport(res, body, summon) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const name = badTarget(body.target);
  if (!name) return fail(res, 400, 'bad_target', 'That is not a name here.');
  const p = here.get(name);
  if (!p) return fail(res, 404, 'not_online', name + ' is not in the game just now.');
  let x = null, y = null;
  const to = summon ? 'me' : body.to;
  if (to === 'me') {
    const owner = here.get(g.name);
    if (!owner || owner.x === null || owner.y === null) return fail(res, 409, 'owner_not_moved', 'You have not moved in the game yet, so there is nowhere to bring them.');
    x = owner.x; y = owner.y;
  } else if (to && typeof to === 'object') {
    x = numOrNull(to.x); y = numOrNull(to.y);
  } else if (typeof to === 'string' && to.indexOf(',') > 0) {
    const parts = to.split(',');
    x = numOrNull(parts[0]); y = numOrNull(parts[1]);
  }
  if (x === null || y === null) return fail(res, 400, 'bad_place', 'Say where to, as x and y, or "me".');
  p.x = x; p.y = y; p.at = Date.now(); p.tp = { x: x, y: y };
  tell(name, summon ? 'summoned' : 'teleported');
  return ok(res, 200, { target: name, x: x, y: y });
}



/* speed, for the owner's own use: 0.25 and 0.5 slow a player down, 2 speeds them up,
   1 puts them back to normal. It lives in memory with the rest of the live state. */
async function handleAdminSlow(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const name = badTarget(body.target);
  if (!name) return fail(res, 400, 'bad_target', 'That is not a name here.');
  const p = here.get(name);
  if (!p) return fail(res, 404, 'not_online', name + ' is not in the game just now.');
  const factor = Number(body.factor);
  if (factor !== 0.25 && factor !== 0.5 && factor !== 1 && factor !== 2) {
    return fail(res, 400, 'bad_factor', 'The speed has to be 0.25, 0.5, 1 or 2.');
  }
  p.slow = factor;
  tell(name, 'slowed', factor);
  return ok(res, 200, { target: name, frozen: !!p.frozen, invisible: !!p.invisible, muted: !!p.muted, slow: factor });
}

/* take every creature out of another account's save, without the game having to know
   what that save looks like. It reads the newest save, empties the creatures, and writes
   it back as a new revision. If the save cannot be understood it changes nothing. */
const CREATURE_KEYS = ['creatures', 'beasts', 'animals'];
const CREATURE_HOLDERS = ['world', 'state', 'game', 'save'];

async function handleAdminCreaturesTake(res, body) {
  const g = await requireOwner(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const t = await targetAccount(body.target);
  if (!t.ok) return fail(res, 404, t.code, t.message);
  const head = await getHead(t.name);
  if (!head) return ok(res, 200, { target: t.name, rev: 0, taken: 0 });
  const raw = await dbGet(saveKey(t.name, head));
  if (!raw) return ok(res, 200, { target: t.name, rev: 0, taken: 0 });
  let rec;
  try { rec = JSON.parse(raw); } catch (e) { return fail(res, 409, 'save_unreadable', 'That save could not be read, so nothing was changed.'); }
  let obj;
  try { obj = typeof rec.state === 'string' ? JSON.parse(rec.state) : rec.state; } catch (e) { return fail(res, 409, 'save_unreadable', 'That save could not be read, so nothing was changed.'); }
  if (!obj || typeof obj !== 'object') return fail(res, 409, 'save_unreadable', 'That save could not be read, so nothing was changed.');

  let holder = null, key = null;
  for (const k of CREATURE_KEYS) { if (obj[k] !== undefined) { holder = obj; key = k; break; } }
  if (!holder) {
    for (const h of CREATURE_HOLDERS) {
      const inner = obj[h];
      if (!inner || typeof inner !== 'object') continue;
      for (const k of CREATURE_KEYS) { if (inner[k] !== undefined) { holder = inner; key = k; break; } }
      if (holder) break;
    }
  }
  if (!holder) return ok(res, 200, { target: t.name, rev: head, taken: 0 });

  const val = holder[key];
  const taken = Array.isArray(val) ? val.length : (val && typeof val === 'object' ? Object.keys(val).length : 0);
  if (!taken) return ok(res, 200, { target: t.name, rev: head, taken: 0 });

  holder[key] = Array.isArray(val) ? [] : {};
  const rev = head + 1;
  const wrote = await dbInsert(saveKey(t.name, rev), JSON.stringify({ rev: rev, at: Date.now(), state: JSON.stringify(obj) }));
  if (!wrote) return fail(res, 409, 'save_busy', 'The save could not be written just now. Try once more.');
  await dbPut(headKey(t.name), String(rev));
  pruneSaves(t.name, rev);
  tell(t.name, 'creatures_taken', taken);
  return ok(res, 200, { target: t.name, rev: rev, taken: taken });
}

/* ---------- the game page ---------- */

/* The game file can arrive under any name, because an upload keeps whatever name it was
   sent with. Prefer poki-world.html; otherwise serve the largest html file in the folder,
   and log which one, so there is never any doubt about what is being served. */
function choosePage() {
  const now = Date.now();
  if (pagePick && now - pageLooked < PAGE_RESCAN_MS) return pagePick;
  pageLooked = now;
  let names = [];
  try { names = fs.readdirSync(__dirname); } catch (e) { names = []; }
  const found = [];
  for (const n of names) {
    if (!/\.html$/i.test(n)) continue;
    const full = path.join(__dirname, n);
    try {
      const st = fs.statSync(full);
      if (st.isFile()) found.push({ name: n, path: full, size: st.size, mtime: st.mtimeMs });
    } catch (e) { }
  }
  let pick = null;
  if (found.length) {
    pick = found.find((x) => x.name.toLowerCase() === PAGE_NAME) || null;
    if (!pick) {
      found.sort((a, b) => (b.size - a.size) || (b.mtime - a.mtime));
      pick = found[0];
    }
  }
  if (!pick) { pagePick = null; return null; }
  if (!pagePick || pagePick.path !== pick.path || pagePick.size !== pick.size) {
    console.log('[page] serving ' + pick.name + ' (' + pick.size + ' bytes)' + (found.length > 1 ? ', chosen from ' + found.length + ' html files' : ''));
  }
  pagePick = pick;
  return pick;
}

function servePage(req, res) {
  const pick = choosePage();
  let info = null;
  if (pick) { try { info = fs.statSync(pick.path); } catch (e) { info = null; } }
  if (!info || !info.isFile()) {
    res.writeHead(404, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'access-control-allow-origin': '*' });
    res.end('<!doctype html><meta charset="utf-8"><title>Not here yet</title><p>The game file is not on the server yet. Everything else on this server is running.</p>');
    return;
  }
  /* No content security policy and no frame options are set anywhere in this server, so
     nothing here can stop the page from loading YouTube's player. */
  const head = {
    'content-type': 'text/html; charset=utf-8',
    'content-length': String(info.size),
    'cache-control': PAGE_CACHE,
    'access-control-allow-origin': '*'
  };
  if (req.method === 'HEAD') { res.writeHead(200, head); res.end(); return; }
  res.writeHead(200, head);
  const stream = fs.createReadStream(pick.path);
  stream.on('error', () => { try { res.destroy(); } catch (e) { } });
  stream.pipe(res);
}

/* ---------- words for the owner ----------
   A player writes one thing, and it waits until the owner reads it. Each message is a row of its
   own, so nothing can overwrite another, and the list is read newest first. */

const MSG_MAX = 2000;
const msgKey = (id) => PREFIX + 'msg:' + id;
let msgSeq = 0;

async function handleMessage(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const text = String(body.text == null ? '' : body.text).trim().slice(0, MSG_MAX);
  if (!text) return fail(res, 400, 'message_empty', 'There was nothing to send.');
  msgSeq += 1;
  const id = String(Date.now()) + '-' + String(msgSeq).padStart(4, '0');
  const rec = { id: id, name: g.name, text: text, at: Date.now(), read: false };
  await dbPut(msgKey(id), JSON.stringify(rec));
  return ok(res, 200, { id: id, at: rec.at });
}

async function handleMessages(res, token) {
  const g = await requireOwner(token);
  if (!g.ok) return failGuard(res, g);
  const rows = await dbList(PREFIX + 'msg:', 200);
  const out = [];
  for (const r of rows) {
    let m = null;
    try { m = JSON.parse(r.val); } catch (e) { m = null; }
    if (m && m.id) out.push(m);
  }
  out.sort((a, b) => (b.at || 0) - (a.at || 0));
  return ok(res, 200, { now: Date.now(), messages: out });
}

/* ---------- the auction ----------
   One row per auction, and one row for the bid on it, so two players bidding at the same moment
   cannot overwrite each other's reading of the price. Every amount is whole and positive, and the
   seller can never bid on his own auction. Nothing is moved by the server: the winner's own game
   asks to claim it once, and the claim can only be taken once. */

const AUCTION_MAX_HOURS = 168;
const aucKey = (id) => PREFIX + 'auc:' + id;
const bidKey = (id) => PREFIX + 'aucbid:' + id;
let aucSeq = 0;

function wholeNumber(v) { const n = Math.floor(Number(v)); return Number.isFinite(n) ? n : null; }

async function handleAuctionPut(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const item = String(body.item == null ? '' : body.item).trim().slice(0, 60);
  if (!item) return fail(res, 400, 'item_missing', 'There was no thing to put up.');
  const count = wholeNumber(body.count == null ? 1 : body.count);
  if (count === null || count < 1 || count > 99) return fail(res, 400, 'count_bad', 'The number of them has to be from one to ninety nine.');
  const want = body.want && typeof body.want === 'object' ? body.want : {};
  const kind = want.kind === 'item' ? 'item' : 'coins';
  const wantName = kind === 'item' ? String(want.name == null ? '' : want.name).trim().slice(0, 60) : '';
  if (kind === 'item' && !wantName) return fail(res, 400, 'want_missing', 'There was no thing asked for in return.');
  const wantCount = kind === 'item' ? (wholeNumber(want.count == null ? 1 : want.count) || 1) : 0;
  if (wantCount < 1 || wantCount > 99) return fail(res, 400, 'want_count_bad', 'The number asked for has to be from one to ninety nine.');
  const minBid = wholeNumber(body.minBid == null ? 1 : body.minBid);
  if (minBid === null || minBid < 1) return fail(res, 400, 'min_bid_bad', 'The opening bid has to be a whole number, one or more.');
  let hours = wholeNumber(body.hours == null ? 24 : body.hours);
  if (hours === null || hours < 1) hours = 24;
  if (hours > AUCTION_MAX_HOURS) hours = AUCTION_MAX_HOURS;
  aucSeq += 1;
  const id = String(Date.now()) + '-' + String(aucSeq).padStart(4, '0');
  const rec = {
    id: id, seller: g.name, item: item, count: count,
    want: kind === 'coins' ? { kind: 'coins' } : { kind: 'item', name: wantName, count: wantCount },
    minBid: minBid, top: null, topBy: null,
    at: Date.now(), ends: Date.now() + hours * 3600000, hours: hours, claimed: false
  };
  await dbPut(aucKey(id), JSON.stringify(rec));
  return ok(res, 200, { id: id, ends: rec.ends });
}

async function readAuction(id) {
  const raw = await dbGet(aucKey(id));
  if (!raw) return null;
  try { return JSON.parse(raw); } catch (e) { return null; }
}

async function handleAuctions(res, token) {
  const g = await requirePlayer(token);
  if (!g.ok) return failGuard(res, g);
  const rows = await dbList(PREFIX + 'auc:', 300);
  const now = Date.now();
  const out = [];
  for (const r of rows) {
    let a = null;
    try { a = JSON.parse(r.val); } catch (e) { a = null; }
    if (!a || !a.id) continue;
    out.push({
      id: a.id, seller: a.seller, item: a.item, count: a.count, want: a.want,
      minBid: a.minBid, top: a.top, topBy: a.topBy, at: a.at, ends: a.ends,
      ended: now >= a.ends, claimed: !!a.claimed
    });
  }
  out.sort((x, y) => (y.at || 0) - (x.at || 0));
  return ok(res, 200, { now: now, auctions: out });
}

async function handleAuctionBid(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const id = String(body.id == null ? '' : body.id);
  const a = await readAuction(id);
  if (!a) return fail(res, 404, 'auction_missing', 'There is no auction with that number.');
  if (Date.now() >= a.ends) return fail(res, 409, 'auction_ended', 'That auction has ended.');
  if (a.seller === g.name) return fail(res, 409, 'own_auction', 'That is your own auction.');
  const amount = wholeNumber(body.amount);
  const floor = a.top === null || a.top === undefined ? a.minBid : a.top + 1;
  if (amount === null || amount < floor) {
    return fail(res, 409, 'bid_too_low', 'The bid has to be at least ' + String(floor) + '.');
  }
  a.top = amount;
  a.topBy = g.name;
  await dbPut(aucKey(id), JSON.stringify(a));
  await dbPut(bidKey(id), JSON.stringify({ id: id, amount: amount, by: g.name, at: Date.now() }));
  return ok(res, 200, { id: id, top: a.top, topBy: a.topBy, ends: a.ends });
}

async function handleAuctionClaim(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const id = String(body.id == null ? '' : body.id);
  const a = await readAuction(id);
  if (!a) return fail(res, 404, 'auction_missing', 'There is no auction with that number.');
  if (a.claimed) return fail(res, 409, 'auction_claimed', 'That auction has already been settled.');
  if (Date.now() < a.ends) return fail(res, 409, 'auction_running', 'That auction has not ended yet.');
  if (!a.topBy) return fail(res, 409, 'auction_no_bids', 'Nobody bid on that auction, so there is nothing to settle.');
  if (a.topBy !== g.name) return fail(res, 409, 'not_winner', 'You are not the one who won that auction.');
  a.claimed = true;
  a.claimedAt = Date.now();
  await dbPut(aucKey(id), JSON.stringify(a));
  return ok(res, 200, { id: id, item: a.item, count: a.count, want: a.want, paid: a.top, seller: a.seller });
}

/* ---------- the shared house building ----------
   Thirty doors, and a door belongs to one player. The owner of a door is kept in one row, so
   everybody who reads the building sees the same thing, and two players cannot take the same
   door. A player has one door: taking another gives up the one he had. */

const SLOTS = 30;
const slotKey = (n) => PREFIX + 'slot:' + String(n);
const ownKey = (n) => PREFIX + 'slotof:' + n;

function slotNumber(v) { const n = Math.floor(Number(v)); return Number.isFinite(n) && n >= 1 && n <= SLOTS ? n : null; }

async function handleSlots(res, token) {
  const g = await requirePlayer(token);
  if (!g.ok) return failGuard(res, g);
  const out = [];
  for (let n = 1; n <= SLOTS; n++) {
    const owner = await dbGet(slotKey(n));
    out.push({ slot: n, owner: owner || null });
  }
  return ok(res, 200, { slots: out, count: SLOTS });
}

async function handleSlotClaim(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const n = slotNumber(body.slot);
  if (n === null) return fail(res, 400, 'slot_bad', 'That is not one of the thirty doors.');
  const owner = await dbGet(slotKey(n));
  if (owner && owner !== g.name) {
    return fail(res, 409, 'slot_taken', 'That door belongs to ' + owner + '.');
  }
  const had = await dbGet(ownKey(g.name));
  if (had && Number(had) !== n) {
    const was = await dbGet(slotKey(Number(had)));
    if (was === g.name) await dbDelete(slotKey(Number(had)));
  }
  await dbPut(slotKey(n), g.name);
  await dbPut(ownKey(g.name), String(n));
  return ok(res, 200, { slot: n, owner: g.name });
}

async function handleSlotRelease(res, body) {
  const g = await requirePlayer(String(body.token == null ? '' : body.token));
  if (!g.ok) return failGuard(res, g);
  const had = await dbGet(ownKey(g.name));
  if (!had) return ok(res, 200, { released: false, slot: null });
  const n = Number(had);
  const was = await dbGet(slotKey(n));
  if (was === g.name) await dbDelete(slotKey(n));
  await dbDelete(ownKey(g.name));
  return ok(res, 200, { released: true, slot: n });
}

/* ---------- the web server ---------- */

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const parts = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error('body_too_big')); try { req.destroy(); } catch (e) { } return; }
      parts.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
    req.on('error', () => reject(new Error('body_failed')));
  });
}

const POST_ROUTES = [
  'POST /signup', 'POST /signin', 'POST /signout', 'POST /save',
  'POST /move', 'POST /say',
  'POST /message', 'POST /auction/put', 'POST /auction/bid', 'POST /auction/claim',
  'POST /slot/claim', 'POST /slot/release',
  'POST /team/create', 'POST /team/join', 'POST /team/leave',
  'POST /team/building', 'POST /team/inside',
  'POST /admin/coins', 'POST /admin/freeze', 'POST /admin/invisible', 'POST /admin/mute',
  'POST /admin/kick', 'POST /admin/ban', 'POST /admin/pin', 'POST /admin/name',
  'POST /admin/save/read', 'POST /admin/save/write', 'POST /admin/broadcast',
  'POST /admin/reset', 'POST /admin/teleport', 'POST /admin/summon',
  'POST /admin/slow', 'POST /admin/creatures/take'
];

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');

  /* the game runs from a local file, so its origin is "null"; answer the preflight */
  if (req.method === 'OPTIONS') {
    res.writeHead(204, headers());
    res.end();
    return;
  }

  try {
    if ((req.method === 'GET' || req.method === 'HEAD') && (url.pathname === '/' || url.pathname === '/' + PAGE_NAME)) {
      return servePage(req, res);
    }

    if (url.pathname === '/health' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'access-control-allow-origin': '*' });
      res.end('ok');
      return;
    }

    if (!CONFIGURED) {
      return fail(res, 503, 'not_configured', 'The server is not set up yet. Please tell Aakarsh.');
    }

    const route = req.method + ' ' + url.pathname;
    const tokenParam = url.searchParams.get('token') || '';

    /* the reads, which carry nothing in the body */
    if (route === 'GET /load') return await handleLoad(res, tokenParam);
    if (route === 'GET /players') return await handlePlayers(res, tokenParam);
    if (route === 'GET /me') return await handleMe(res, tokenParam);
    if (route === 'GET /heard') return await handleHeard(res, tokenParam, url.searchParams.get('since'));
    if (route === 'GET /messages') return await handleMessages(res, tokenParam);
    if (route === 'GET /auctions') return await handleAuctions(res, tokenParam);
    if (route === 'GET /slots') return await handleSlots(res, tokenParam);
    if (route === 'GET /teams') return await handleTeams(res, tokenParam);
    if (route === 'GET /team') return await handleMyTeam(res, tokenParam);
    if (route === 'GET /admin/players') return await handleAdminPlayers(res, tokenParam);

    if (POST_ROUTES.indexOf(route) < 0) {
      return fail(res, 404, 'not_found', 'There is nothing at that address.');
    }

    let raw;
    try { raw = await readBody(req); }
    catch (e) {
      if (e.message === 'body_too_big') return fail(res, 413, 'body_too_big', 'That is too much to send at once.');
      return fail(res, 400, 'body_failed', 'The message did not arrive whole. Try again.');
    }

    let body = {};
    if (raw && raw.trim()) {
      try { body = JSON.parse(raw); } catch (e) { return fail(res, 400, 'bad_json', 'The message was not readable. Try again.'); }
      if (!body || typeof body !== 'object') return fail(res, 400, 'bad_json', 'The message was not readable. Try again.');
    }

    if (route === 'POST /signup') return await handleSignup(res, body);
    if (route === 'POST /signin') return await handleSignin(res, body);
    if (route === 'POST /signout') return await handleSignout(res, body);
    if (route === 'POST /save') return await handleSave(res, body);

    /* where players are, and what they say */
    if (route === 'POST /move') return await handleMove(res, body);
    if (route === 'POST /say') return await handleSay(res, body);

    /* words for the owner, and the auction */
    if (route === 'POST /message') return await handleMessage(res, body);
    if (route === 'POST /auction/put') return await handleAuctionPut(res, body);
    if (route === 'POST /auction/bid') return await handleAuctionBid(res, body);
    if (route === 'POST /auction/claim') return await handleAuctionClaim(res, body);

    /* the shared house building: thirty doors, one owner each */
    if (route === 'POST /slot/claim') return await handleSlotClaim(res, body);
    if (route === 'POST /slot/release') return await handleSlotRelease(res, body);

    /* teams */
    if (route === 'POST /team/create') return await handleTeamCreate(res, body);
    if (route === 'POST /team/join') return await handleTeamJoin(res, body);
    if (route === 'POST /team/leave') return await handleTeamLeave(res, body);
    if (route === 'POST /team/building') return await handleTeamBuilding(res, body);
    if (route === 'POST /team/inside') return await handleTeamInside(res, body);

    /* the owner tools */
    if (route === 'POST /admin/coins') return await handleAdminCoins(res, body);
    if (route === 'POST /admin/freeze') return await handleAdminFlag(res, body, 'freeze');
    if (route === 'POST /admin/invisible') return await handleAdminFlag(res, body, 'invisible');
    if (route === 'POST /admin/mute') return await handleAdminFlag(res, body, 'mute');
    if (route === 'POST /admin/kick') return await handleAdminKick(res, body);
    if (route === 'POST /admin/ban') return await handleAdminBan(res, body);
    if (route === 'POST /admin/pin') return await handleAdminPin(res, body);
    if (route === 'POST /admin/name') return await handleAdminName(res, body);
    if (route === 'POST /admin/save/read') return await handleAdminSaveRead(res, body);
    if (route === 'POST /admin/save/write') return await handleAdminSaveWrite(res, body);
    if (route === 'POST /admin/broadcast') return await handleAdminBroadcast(res, body);
    if (route === 'POST /admin/reset') return await handleAdminReset(res, body);
    if (route === 'POST /admin/teleport') return await handleAdminTeleport(res, body, false);
    if (route === 'POST /admin/summon') return await handleAdminTeleport(res, body, true);
    if (route === 'POST /admin/slow') return await handleAdminSlow(res, body);
    if (route === 'POST /admin/creatures/take') return await handleAdminCreaturesTake(res, body);

    return fail(res, 404, 'not_found', 'There is nothing at that address.');
  } catch (e) {
    /* one place for anything unexpected: a short code, never a stack trace */
    const code = (e && e.code) || 'server_error';
    const message = (e && e.code === 'store_unreachable')
      ? 'The save service cannot be reached just now. Try again in a moment.'
      : 'Something went wrong on the server. Try again.';
    console.log('[skj] error: ' + code + ' ' + (e && e.message ? e.message : ''));
    try { fail(res, 503, code, message); } catch (e2) { }
  }
});

server.listen(PORT, () => { console.log('[skj] listening on port ' + PORT); });
