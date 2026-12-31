require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const pino = require('pino');
const {
  default: makeWASocket,
  useMultiFileAuthState,
  DisconnectReason,
  fetchLatestBaileysVersion
} = require('@whiskeysockets/baileys');

const PORT = Number(process.env.PORT || 3000);
const PREMIUM_KEY = String(process.env.PREMIUM_KEY || 'LEVI_PRO');
const DATA_DIR = path.join(__dirname, 'data');
const AUTH_ROOT = path.join(__dirname, 'auth_sessions');
const PUBLIC_DIR = path.join(__dirname, 'public');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(AUTH_ROOT, { recursive: true });
fs.mkdirSync(PUBLIC_DIR, { recursive: true });

const USERS_FILE = path.join(DATA_DIR, 'users.json');
const readJson = (file, fallback) => {
  try {
    if (!fs.existsSync(file)) return fallback;
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
};
const writeJson = (file, data) => fs.writeFileSync(file, JSON.stringify(data, null, 2));

const usersDb = readJson(USERS_FILE, {});
const tokens = new Map(); // token -> username

function hashPass(pass, salt) {
  return crypto.scryptSync(String(pass), salt, 64).toString('hex');
}

function cleanPhone(raw) {
  return String(raw || '').replace(/\D/g, '');
}

function cleanNumberList(raw) {
  const parts = Array.isArray(raw)
    ? raw
    : String(raw || '').split(/[\s,;\n\r]+/);
  const seen = new Set();
  const out = [];
  for (const p of parts) {
    const digits = cleanPhone(p);
    if (digits.length >= 7 && digits.length <= 15 && !seen.has(digits)) {
      seen.add(digits);
      out.push(digits);
    }
  }
  return out;
}

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(PUBLIC_DIR));

function authMiddleware(req, res, next) {
  const header = String(req.headers.authorization || '');
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  const username = tokens.get(token);
  if (!username || !usersDb[username]) return res.status(401).json({ ok: false, error: 'Unauthorized' });
  req.username = username;
  next();
}

app.post('/api/register', (req, res) => {
  const user = String(req.body?.user || '').trim().toLowerCase();
  const pass = String(req.body?.pass || '');
  if (user.length < 3 || pass.length < 4) {
    return res.status(400).json({ ok: false, error: 'User (3+) and password (4+) required' });
  }
  if (usersDb[user]) return res.status(409).json({ ok: false, error: 'User already exists' });
  const salt = crypto.randomBytes(16).toString('hex');
  usersDb[user] = { salt, hash: hashPass(pass, salt), premium: false };
  writeJson(USERS_FILE, usersDb);
  const token = crypto.randomBytes(24).toString('hex');
  tokens.set(token, user);
  res.json({ ok: true, token, user: { username: user, premium: false } });
});

app.post('/api/login', (req, res) => {
  const user = String(req.body?.user || '').trim().toLowerCase();
  const pass = String(req.body?.pass || '');
  const rec = usersDb[user];
  if (!rec) return res.status(401).json({ ok: false, error: 'Invalid credentials' });
  const digest = hashPass(pass, rec.salt);
  if (!crypto.timingSafeEqual(Buffer.from(digest, 'hex'), Buffer.from(rec.hash, 'hex'))) {
    return res.status(401).json({ ok: false, error: 'Invalid credentials' });
  }
  const token = crypto.randomBytes(24).toString('hex');
  tokens.set(token, user);
  res.json({ ok: true, token, user: { username: user, premium: Boolean(rec.premium) } });
});

app.post('/api/logout', authMiddleware, (req, res) => {
  const header = String(req.headers.authorization || '');
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  tokens.delete(token);
  res.json({ ok: true });
});

app.post('/api/premium/unlock', authMiddleware, (req, res) => {
  const key = String(req.body?.key || '').trim();
  if (key !== PREMIUM_KEY) return res.status(403).json({ ok: false, error: 'Invalid key' });
  usersDb[req.username].premium = true;
  writeJson(USERS_FILE, usersDb);
  const state = getUserState(req.username);
  state.ioSockets.forEach((s) => s.emit('premium_status', { premium: true }));
  res.json({ ok: true, premium: true });
});

app.post('/api/clean-numbers', authMiddleware, (req, res) => {
  const cleaned = cleanNumberList(req.body?.numbers);
  res.json({ ok: true, numbers: cleaned, count: cleaned.length });
});

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

const userStates = new Map(); // username -> state

function getUserState(username) {
  if (userStates.has(username)) return userStates.get(username);
  const state = {
    username,
    sockets: new Map(),
    groupsByPhone: new Map(), // phone -> Array<{ jid, subject, ownerPhone }>
    profiles: new Map(), // phone -> { lines: [], msgCounter: 0, countEnabled: true, countStyle: '(count)' }
    gcLoops: new Map(), // `${phone}:${jid}` -> timer
    dmLoops: new Map(), // phone -> timer
    ioSockets: new Set()
  };
  userStates.set(username, state);
  return state;
}

function emitLog(state, type, msg) {
  const payload = { type, msg: `[${new Date().toLocaleTimeString()}] ${msg}` };
  state.ioSockets.forEach((s) => s.emit('log', payload));
}

function emitGroups(state) {
  const flat = [];
  for (const [phone, list] of state.groupsByPhone.entries()) {
    for (const g of list) {
      flat.push({ jid: g.jid, subject: g.subject, ownerPhone: phone });
    }
  }
  state.ioSockets.forEach((s) => s.emit('groups_update', flat));
}

function emitStatus(state) {
  const accounts = [];
  const accountProfiles = {};
  let onlineCount = 0;
  let totalLines = 0;
  let maxCounter = 0;

  const allPhones = new Set([
    ...state.sockets.keys(),
    ...state.profiles.keys(),
    ...state.groupsByPhone.keys()
  ]);

  for (const phone of allPhones) {
    const entry = state.sockets.get(phone);
    const prof = state.profiles.get(phone) || { lines: [], msgCounter: 0, countEnabled: true, countStyle: '(count)' };
    const status = entry?.status || 'offline';
    if (status === 'online') onlineCount += 1;
    const activeGc = Array.from(state.gcLoops.keys()).filter((k) => k.startsWith(`${phone}:`)).length;

    accounts.push({
      phone,
      status,
      lineCount: prof.lines.length,
      activeGc,
      groupCount: (state.groupsByPhone.get(phone) || []).length
    });
    accountProfiles[phone] = {
      msgCounter: prof.msgCounter,
      countEnabled: prof.countEnabled,
      countStyle: prof.countStyle
    };
    totalLines += prof.lines.length;
    if (prof.msgCounter > maxCounter) maxCounter = prof.msgCounter;
  }

  const payload = {
    accounts,
    accountProfiles,
    onlineCount,
    lineCount: totalLines,
    msgCounter: maxCounter
  };
  state.ioSockets.forEach((s) => s.emit('status_update', payload));
}

async function startAccountSocket(state, phone, wantPairCode = false) {
  const clean = cleanPhone(phone);
  if (clean.length < 8) {
    emitLog(state, 'error', `Invalid phone: ${phone}`);
    return;
  }

  const existing = state.sockets.get(clean);
  if (existing?.sock) {
    try { existing.sock.end(undefined); } catch {}
  }

  const authDir = path.join(AUTH_ROOT, state.username, clean);
  fs.mkdirSync(authDir, { recursive: true });

  const { state: authState, saveCreds } = await useMultiFileAuthState(authDir);
  const { version } = await fetchLatestBaileysVersion();

  const sock = makeWASocket({
    version,
    auth: authState,
    logger: pino({ level: 'silent' }),
    printQRInTerminal: false,
    browser: ['LEVI SOKYOKU', 'Chrome', '1.0.0']
  });

  state.sockets.set(clean, { sock, status: 'connecting' });
  emitStatus(state);

  if (wantPairCode && !authState.creds.registered) {
    setTimeout(async () => {
      try {
        const code = await sock.requestPairingCode(clean);
        state.ioSockets.forEach((s) => s.emit('pairing_code', { phone: clean, code }));
        emitLog(state, 'success', `Pairing code generated for +${clean}`);
      } catch (err) {
        emitLog(state, 'error', `Pair failed for +${clean}: ${err.message}`);
      }
    }, 1800);
  }

  sock.ev.on('creds.update', saveCreds);

  sock.ev.on('connection.update', async ({ connection, lastDisconnect }) => {
    if (connection === 'open') {
      state.sockets.set(clean, { sock, status: 'online' });
      emitLog(state, 'success', `+${clean} connected`);
      await refreshGroupsForPhone(state, clean);
      emitStatus(state);
    } else if (connection === 'close') {
      const code = lastDisconnect?.error?.output?.statusCode;
      const shouldReconnect = code !== DisconnectReason.loggedOut;
      state.sockets.set(clean, { sock: null, status: shouldReconnect ? 'reconnecting' : 'logged_out' });
      emitStatus(state);
      if (shouldReconnect) {
        setTimeout(() => startAccountSocket(state, clean, false), 3000);
      }
    }
  });
}

async function refreshGroupsForPhone(state, phone) {
  const clean = cleanPhone(phone);
  const entry = state.sockets.get(clean);
  if (!entry?.sock || entry.status !== 'online') {
    emitLog(state, 'error', `+${clean} is not online to sync groups`);
    return;
  }
  try {
    const raw = await entry.sock.groupFetchAllParticipating();
    const list = Object.values(raw || {}).map((g) => ({
      jid: g.id,
      subject: g.subject || g.id,
      ownerPhone: clean
    }));
    state.groupsByPhone.set(clean, list);
    emitGroups(state);
    emitStatus(state);
    emitLog(state, 'success', `Synced ${list.length} groups for +${clean}`);
  } catch (err) {
    emitLog(state, 'error', `Group sync failed for +${clean}: ${err.message}`);
  }
}

function formatCounter(tpl, n) {
  const s = String(tpl || '(count)').trim() || '(count)';
  return /count/i.test(s) ? s.replace(/count/gi, String(n)) : `${s} ${n}`;
}

io.use((socket, next) => {
  const token = String(socket.handshake.auth?.token || '');
  const username = tokens.get(token);
  if (!username || !usersDb[username]) return next(new Error('Unauthorized'));
  socket.username = username;
  next();
});

io.on('connection', (socket) => {
  const state = getUserState(socket.username);
  state.ioSockets.add(socket);

  socket.emit('premium_status', { premium: Boolean(usersDb[socket.username]?.premium) });
  emitGroups(state);
  emitStatus(state);

  socket.on('pair_bot', ({ phone }) => {
    const clean = cleanPhone(phone);
    if (!clean) return emitLog(state, 'error', 'Enter a valid phone number');
    startAccountSocket(state, clean, true);
  });

  socket.on('logout_bot', async ({ phone }) => {
    const clean = cleanPhone(phone);
    const entry = state.sockets.get(clean);
    if (entry?.sock) {
      try { await entry.sock.logout(); } catch {}
    }
    state.sockets.delete(clean);
    state.groupsByPhone.delete(clean);
    const authDir = path.join(AUTH_ROOT, state.username, clean);
    fs.rmSync(authDir, { recursive: true, force: true });
    emitGroups(state);
    emitStatus(state);
    emitLog(state, 'info', `Unlinked +${clean}`);
  });

  socket.on('clean_stale_accounts', () => {
    let removed = 0;
    for (const [phone, entry] of state.sockets.entries()) {
      const grpCount = (state.groupsByPhone.get(phone) || []).length;
      if (entry.status !== 'online' && grpCount === 0) {
        state.sockets.delete(phone);
        state.groupsByPhone.delete(phone);
        removed += 1;
      }
    }
    emitGroups(state);
    emitStatus(state);
    emitLog(state, 'success', `Cleaned ${removed} stale/offline accounts`);
  });

  socket.on('refresh_groups', ({ senderPhone }) => {
    const clean = cleanPhone(senderPhone);
    if (clean) {
      refreshGroupsForPhone(state, clean);
    } else {
      for (const phone of state.sockets.keys()) refreshGroupsForPhone(state, phone);
    }
  });

  socket.on('upload_lines', ({ senderPhone, lines }) => {
    const key = cleanPhone(senderPhone) || '_default';
    const prof = state.profiles.get(key) || { lines: [], msgCounter: 0, countEnabled: true, countStyle: '(count)' };
    prof.lines = Array.isArray(lines) ? lines.map((x) => String(x).trim()).filter(Boolean) : [];
    state.profiles.set(key, prof);
    emitStatus(state);
    emitLog(state, 'success', `Loaded ${prof.lines.length} lines for +${key}`);
  });

  socket.on('update_count_config', ({ senderPhone, enabled, style, reset }) => {
    const key = cleanPhone(senderPhone) || '_default';
    const prof = state.profiles.get(key) || { lines: [], msgCounter: 0, countEnabled: true, countStyle: '(count)' };
    prof.countEnabled = Boolean(enabled);
    prof.countStyle = String(style || '(count)').trim() || '(count)';
    if (reset) prof.msgCounter = 0;
    state.profiles.set(key, prof);
    emitStatus(state);
  });

  socket.on('start_gc_loop', (cfg = {}) => {
    const phone = cleanPhone(cfg.senderPhone);
    const groupJid = String(cfg.groupJid || '').trim();
    if (!phone || !groupJid) return emitLog(state, 'error', 'Select account and group first');

    const entry = state.sockets.get(phone);
    if (!entry?.sock || entry.status !== 'online') {
      return emitLog(state, 'error', `+${phone} is not online`);
    }

    const key = `${phone}:${groupJid}`;
    if (state.gcLoops.has(key)) clearInterval(state.gcLoops.get(key));

    const prof = state.profiles.get(phone) || { lines: [], msgCounter: 0, countEnabled: true, countStyle: '(count)' };
    const lines = Array.isArray(cfg.lines) && cfg.lines.length ? cfg.lines : prof.lines;
    if (!lines.length) return emitLog(state, 'error', `No lines loaded for +${phone}`);

    const delayMs = Math.max(1, Number(cfg.delayMs || 5)) * 1000;
    const tags = usersDb[socket.username]?.premium ? cleanNumberList(cfg.tagNumbers) : [];
    let idx = 0;

    const tick = async () => {
      try {
        prof.msgCounter += 1;
        const line = lines[idx % lines.length];
        idx += 1;
        const parts = [];
        if (cfg.topNameEnabled && cfg.topName) parts.push(String(cfg.topName).trim());
        if (tags.length) parts.push(tags.map((n) => `@${n}`).join(' '));
        if (cfg.bottomNameEnabled && cfg.bottomName) parts.push(String(cfg.bottomName).trim());
        parts.push(line);
        let text = parts.join('\n');
        if (prof.countEnabled) text += `\n\n${formatCounter(prof.countStyle, prof.msgCounter)}`;

        await entry.sock.sendMessage(groupJid, {
          text,
          mentions: tags.map((n) => `${n}@s.whatsapp.net`)
        });
        state.profiles.set(phone, prof);
        emitStatus(state);
      } catch (err) {
        emitLog(state, 'error', `GC send error (+${phone}): ${err.message}`);
      }
    };

    tick();
    state.gcLoops.set(key, setInterval(tick, delayMs));
    emitLog(state, 'success', `Started GC loop on +${phone} -> ${groupJid}`);
  });

  socket.on('stop_gc_loop', ({ senderPhone, groupJid }) => {
    const phone = cleanPhone(senderPhone);
    const prefix = groupJid ? `${phone}:${groupJid}` : `${phone}:`;
    for (const [k, timer] of state.gcLoops.entries()) {
      if (k === prefix || (!groupJid && k.startsWith(prefix))) {
        clearInterval(timer);
        state.gcLoops.delete(k);
      }
    }
    emitStatus(state);
    emitLog(state, 'info', `Stopped GC loop for +${phone}`);
  });

  socket.on('disconnect', () => {
    state.ioSockets.delete(socket);
  });
});

server.listen(PORT, () => {
  console.log(`LEVI SOKYOKU running on :${PORT}`);
});
