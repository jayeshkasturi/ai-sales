import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { GoogleGenAI, ThinkingLevel } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.use(express.json({ limit: '2mb' }));

// =========================================================================
// PERSISTENT BACKEND STORAGE (data/leads.json & data/admin-auth.json)
// =========================================================================
const DATA_DIR = path.resolve(__dirname, 'data');
const LEADS_FILE = path.join(DATA_DIR, 'leads.json');
const ADMIN_AUTH_FILE = path.join(DATA_DIR, 'admin-auth.json');
const SCENARIOS_FILE = path.join(DATA_DIR, 'scenarios.json');
const TEAMS_FILE = path.join(DATA_DIR, 'teams.json');
const PRESETS_FILE = path.join(__dirname, 'public', 'presets.json');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadDefaultScenarios() {
  try {
    const raw = fs.readFileSync(PRESETS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed?.DEFAULT_SCENARIOS) ? parsed.DEFAULT_SCENARIOS : [];
  } catch (err) {
    console.error('Failed to read default presets:', err);
    return [];
  }
}

function readLeads() {
  ensureDataDir();
  try {
    if (!fs.existsSync(LEADS_FILE)) return [];
    const raw = fs.readFileSync(LEADS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (err) {
    console.error('Failed to read leads store:', err);
    return [];
  }
}

function writeLeads(leads) {
  ensureDataDir();
  const tmpFile = path.join(DATA_DIR, `leads.${process.pid}.tmp`);
  fs.writeFileSync(tmpFile, JSON.stringify(leads, null, 2), 'utf8');
  fs.renameSync(tmpFile, LEADS_FILE);
}

function readScenarios() {
  ensureDataDir();
  try {
    if (!fs.existsSync(SCENARIOS_FILE)) {
      const defaults = loadDefaultScenarios();
      writeScenarios(defaults);
      return defaults;
    }
    const raw = fs.readFileSync(SCENARIOS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      return parsed;
    }
    const defaults = loadDefaultScenarios();
    writeScenarios(defaults);
    return defaults;
  } catch (err) {
    console.error('Failed to read scenarios store:', err);
    return loadDefaultScenarios();
  }
}

function writeScenarios(scenarios) {
  ensureDataDir();
  const tmpFile = path.join(DATA_DIR, `scenarios.${process.pid}.tmp`);
  fs.writeFileSync(tmpFile, JSON.stringify(scenarios, null, 2), 'utf8');
  fs.renameSync(tmpFile, SCENARIOS_FILE);
}

function readTeams() {
  ensureDataDir();
  try {
    if (!fs.existsSync(TEAMS_FILE)) return [];
    const raw = fs.readFileSync(TEAMS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (err) {
    console.error('Failed to read teams store:', err);
    return [];
  }
}

function writeTeams(teams) {
  ensureDataDir();
  const tmpFile = path.join(DATA_DIR, `teams.${process.pid}.tmp`);
  fs.writeFileSync(tmpFile, JSON.stringify(teams, null, 2), 'utf8');
  fs.renameSync(tmpFile, TEAMS_FILE);
}

function readAdminAuthRecord() {
  ensureDataDir();
  try {
    if (!fs.existsSync(ADMIN_AUTH_FILE)) return null;
    const raw = fs.readFileSync(ADMIN_AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.hash === 'string' && typeof parsed.salt === 'string') {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function writeAdminAuthRecord(record) {
  ensureDataDir();
  const tmpFile = path.join(DATA_DIR, `admin-auth.${process.pid}.tmp`);
  fs.writeFileSync(tmpFile, JSON.stringify(record, null, 2), 'utf8');
  fs.renameSync(tmpFile, ADMIN_AUTH_FILE);
}

// =========================================================================
// CRYPTO, PASSWORD HASHING & SIGNED BEARER TOKENS
// =========================================================================
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours

function hashSecret(secret, saltHex = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(secret), saltHex, 64).toString('hex');
  return { salt: saltHex, hash: derived };
}

function verifySecret(secret, saltHex, expectedHashHex) {
  try {
    const derived = crypto.scryptSync(String(secret), saltHex, 64);
    const expected = Buffer.from(expectedHashHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function signToken(payloadObj) {
  const payload = {
    ...payloadObj,
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS,
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encodedPayload)
    .digest('base64url');
  return `${encodedPayload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encodedPayload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encodedPayload)
    .digest('base64url');

  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
    if (!payload || typeof payload.exp !== 'number' || Date.now() > payload.exp) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function extractBearerPayload(req) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  return verifyToken(token);
}

function requireUserOrAdmin(req, res, next) {
  const payload = extractBearerPayload(req);
  if (!payload || (payload.role !== 'user' && payload.role !== 'admin')) {
    return res.status(401).json({ error: 'Verification required. Please log in to access this feature.' });
  }
  req.auth = payload;
  next();
}

function requireAdmin(req, res, next) {
  const payload = extractBearerPayload(req);
  if (!payload || payload.role !== 'admin') {
    return res.status(403).json({ error: 'Admin authorization required.' });
  }
  req.auth = payload;
  next();
}

// =========================================================================
// VALIDATION HELPERS
// =========================================================================
function normalizePhone(rawPhone) {
  const trimmed = String(rawPhone || '').trim();
  const hasPlus = trimmed.startsWith('+');
  const digits = trimmed.replace(/\D/g, '');
  return hasPlus ? `+${digits}` : digits;
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 120;
}

function isValidPhone(phone) {
  const digits = phone.replace(/\D/g, '');
  return digits.length >= 7 && digits.length <= 15;
}

// =========================================================================
// USER & TEAM LEADER REGISTRATION ROUTES
// =========================================================================
const ALLOWED_REGISTRATION_ROLES = new Set(['user', 'team_leader']);

app.get('/api/auth/me', (req, res) => {
  const payload = extractBearerPayload(req);
  if (!payload || payload.role !== 'user') {
    return res.status(401).json({ authenticated: false });
  }
  const leads = readLeads();
  const user = leads.find((u) => u.id === payload.userId);
  if (!user) {
    return res.status(401).json({ authenticated: false });
  }
  res.json({ authenticated: true, user });
});

app.post('/api/auth/register', (req, res) => {
  const name = String(req.body?.name || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const phone = normalizePhone(req.body?.phone);
  const rawRole = String(req.body?.role || 'user').trim().toLowerCase();
  const accountRole = rawRole === 'team_leader' || rawRole === 'team leader' ? 'team_leader' : rawRole;

  if (!ALLOWED_REGISTRATION_ROLES.has(accountRole)) {
    return res.status(400).json({ error: 'Please select a valid role: User or Team Leader.' });
  }
  if (name.length < 2 || name.length > 80) {
    return res.status(400).json({ error: 'Please enter your full name (2–80 characters).' });
  }
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Please enter a valid email address.' });
  }
  if (!isValidPhone(phone)) {
    return res.status(400).json({ error: 'Please enter a valid contact phone number (7–15 digits).' });
  }

  const nowIso = new Date().toISOString();
  const leads = readLeads();
  const existingIndex = leads.findIndex(
    (entry) => entry.email === email || entry.phone === phone
  );

  let userRecord;
  if (existingIndex > -1) {
    const existing = leads[existingIndex];
    userRecord = {
      ...existing,
      name,
      email,
      phone,
      role: accountRole,
      registeredAt: existing.registeredAt || existing.verifiedAt || nowIso,
      lastLoginAt: nowIso,
    };
    leads[existingIndex] = userRecord;
  } else {
    userRecord = {
      id: `usr_${crypto.randomUUID().slice(0, 12)}`,
      name,
      email,
      phone,
      role: accountRole,
      registeredAt: nowIso,
      lastLoginAt: nowIso,
      sessionsCount: 0,
      lastScenario: null,
    };
    leads.unshift(userRecord);
  }

  writeLeads(leads);

  const token = signToken({
    role: 'user',
    accountRole: userRecord.role,
    userId: userRecord.id,
    email: userRecord.email,
    name: userRecord.name,
  });

  res.json({
    token,
    user: userRecord,
  });
});

app.post('/api/user/activity', (req, res) => {
  const payload = extractBearerPayload(req);
  if (!payload || payload.role !== 'user') {
    return res.status(401).json({ error: 'User session required.' });
  }

  const scenarioTitle = String(req.body?.scenarioTitle || '').trim().slice(0, 120);
  if (!scenarioTitle) {
    return res.status(400).json({ error: 'Missing scenarioTitle.' });
  }

  const leads = readLeads();
  const idx = leads.findIndex((u) => u.id === payload.userId);
  if (idx > -1) {
    leads[idx] = {
      ...leads[idx],
      sessionsCount: (Number(leads[idx].sessionsCount) || 0) + 1,
      lastScenario: scenarioTitle,
      lastActiveAt: new Date().toISOString(),
    };
    writeLeads(leads);
    return res.json({ ok: true, user: leads[idx] });
  }

  res.status(404).json({ error: 'User record not found.' });
});

// =========================================================================
// ADMIN SERVER-SIDE AUTHENTICATION & LEADS COMMUNICATION ROUTES
// =========================================================================
function getAdminConfigState() {
  const envPass = (process.env.ADMIN_PASSWORD || '').trim();
  const storedRecord = readAdminAuthRecord();
  return {
    envConfigured: Boolean(envPass),
    hasClaimedPassword: Boolean(storedRecord),
    needsSetup: !envPass && !storedRecord,
  };
}

function checkAdminPassword(submitted) {
  const envPass = (process.env.ADMIN_PASSWORD || '').trim();
  if (envPass) {
    const a = crypto.createHash('sha256').update(String(submitted || '')).digest();
    const b = crypto.createHash('sha256').update(envPass).digest();
    return crypto.timingSafeEqual(a, b);
  }
  const stored = readAdminAuthRecord();
  if (!stored) return false;
  return verifySecret(submitted, stored.salt, stored.hash);
}

app.get('/api/admin/status', (req, res) => {
  const state = getAdminConfigState();
  const payload = extractBearerPayload(req);
  res.json({
    ...state,
    authenticated: Boolean(payload && payload.role === 'admin'),
  });
});

app.post('/api/admin/setup', (req, res) => {
  const state = getAdminConfigState();
  if (!state.needsSetup) {
    return res.status(409).json({ error: 'Admin password is already configured.' });
  }

  const password = String(req.body?.password || '');
  if (password.trim().length < 4 || password.length > 64) {
    return res.status(400).json({ error: 'Admin password must be between 4 and 64 characters.' });
  }

  const { salt, hash } = hashSecret(password);
  writeAdminAuthRecord({
    salt,
    hash,
    createdAt: new Date().toISOString(),
  });

  const token = signToken({ role: 'admin' });
  res.json({ token, envConfigured: false });
});

app.post('/api/admin/login', (req, res) => {
  const state = getAdminConfigState();
  if (state.needsSetup) {
    return res.status(409).json({ error: 'Admin password has not been set up yet.' });
  }

  const password = String(req.body?.password || '');
  if (!checkAdminPassword(password)) {
    return res.status(401).json({ error: 'Invalid admin password.' });
  }

  const token = signToken({ role: 'admin' });
  res.json({ token, envConfigured: state.envConfigured });
});

app.post('/api/admin/change-password', requireAdmin, (req, res) => {
  const state = getAdminConfigState();
  if (state.envConfigured) {
    return res.status(400).json({
      error: 'Admin password is managed by the ADMIN_PASSWORD secret in Settings > Secrets.',
    });
  }

  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');

  if (!checkAdminPassword(currentPassword)) {
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }
  if (newPassword.trim().length < 4 || newPassword.length > 64) {
    return res.status(400).json({ error: 'New password must be between 4 and 64 characters.' });
  }

  const { salt, hash } = hashSecret(newPassword);
  writeAdminAuthRecord({
    salt,
    hash,
    updatedAt: new Date().toISOString(),
  });

  res.json({ ok: true });
});

app.get('/api/admin/leads', requireAdmin, (req, res) => {
  const leads = readLeads();
  res.json({
    total: leads.length,
    leads,
  });
});

app.delete('/api/admin/leads/:id', requireAdmin, (req, res) => {
  const targetId = String(req.params.id || '').trim();
  const leads = readLeads();
  const next = leads.filter((u) => u.id !== targetId);
  if (next.length === leads.length) {
    return res.status(404).json({ error: 'Contact record not found.' });
  }
  writeLeads(next);
  res.json({ ok: true, total: next.length });
});

// =========================================================================
// REAL-TIME SSE STREAM, SCENARIOS & TEAM LEADER GROUPS
// =========================================================================
const sseClients = new Set();

function sendSseEvent(clientRes, eventName, payload) {
  try {
    clientRes.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
  } catch {}
}

function broadcastGlobalScenariosUpdate(action, title = '') {
  const payload = { scope: 'global', action, title, ts: Date.now() };
  for (const client of sseClients) {
    sendSseEvent(client.res, 'scenarios_updated', payload);
  }
}

function broadcastTeamUpdate(team, action, title = '', extraMemberIds = []) {
  const payload = {
    scope: 'team',
    teamId: team.id,
    teamName: team.name,
    action,
    title,
    ts: Date.now(),
  };
  const allowedUserIds = new Set([team.leaderId, ...(team.memberIds || []), ...extraMemberIds]);
  for (const client of sseClients) {
    if (client.role === 'admin' || allowedUserIds.has(client.userId)) {
      sendSseEvent(client.res, 'team_updated', payload);
    }
  }
}

app.get('/api/events', requireUserOrAdmin, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  const client = {
    res,
    role: req.auth.role,
    userId: req.auth.userId || null,
  };
  sseClients.add(client);
  sendSseEvent(res, 'connected', { ok: true, ts: Date.now() });

  const heartbeat = setInterval(() => {
    try {
      res.write(': keepalive\n\n');
    } catch {}
  }, 25000);

  req.on('close', () => {
    clearInterval(heartbeat);
    sseClients.delete(client);
  });
});

function clampNum(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(Math.round(n), min), max);
}

function sanitizeScenarioPayload(raw, overrideId, extraMeta = {}) {
  const scenarioTitle = String(raw?.scenarioTitle || '').trim().slice(0, 140);
  const product = String(raw?.product || '').trim().slice(0, 160);
  const name = String(raw?.name || '').trim().slice(0, 100);
  if (!scenarioTitle || !product || !name) {
    return { error: 'Scenario Name, Offer/Product, and Buyer Name are required.' };
  }

  const reqs = Array.isArray(raw?.mandatoryRequirements)
    ? raw.mandatoryRequirements.map((r) => String(r || '').trim().slice(0, 220)).filter(Boolean).slice(0, 8)
    : [];
  const tactics = Array.isArray(raw?.tactics)
    ? raw.tactics.map((t) => String(t || '').trim().slice(0, 160)).filter(Boolean).slice(0, 5)
    : [];

  return {
    scenario: {
      id: overrideId || String(raw?.id || '').trim() || `scn_${crypto.randomUUID().slice(0, 12)}`,
      scenarioTitle,
      name,
      role: String(raw?.role || 'Decision Maker').trim().slice(0, 140),
      sellerRole: String(raw?.sellerRole || 'Consultative Closer').trim().slice(0, 100),
      sellerMandate: String(raw?.sellerMandate || '').trim().slice(0, 300),
      industry: String(raw?.industry || 'Real Estate').trim().slice(0, 80),
      dealStage: String(raw?.dealStage || 'Discovery Call').trim().slice(0, 80),
      dealValue: String(raw?.dealValue || 'High-Ticket').trim().slice(0, 60),
      difficulty: String(raw?.difficulty || 'Challenger').trim().slice(0, 40),
      avatar: String(raw?.avatar || '🎯').trim().slice(0, 12),
      avatarBg: String(raw?.avatarBg || 'from-purple-600 to-indigo-700').trim().slice(0, 80),
      product,
      sceneContext: String(raw?.sceneContext || '').trim().slice(0, 600),
      surfaceObjection: String(raw?.surfaceObjection || '').trim().slice(0, 500),
      hiddenPainPoint: String(raw?.hiddenPainPoint || '').trim().slice(0, 500),
      personality: String(raw?.personality || '').trim().slice(0, 500),
      mandatoryRequirements: reqs.length > 0 ? reqs : ['Uncover the buyer\'s hidden pain point via discovery'],
      openingLine: String(raw?.openingLine || `Hello. Let's discuss ${product}.`).trim().slice(0, 600),
      initialMeters: {
        trust: clampNum(raw?.initialMeters?.trust, 0, 100, 45),
        intent: clampNum(raw?.initialMeters?.intent, 0, 100, 35),
        guard: clampNum(raw?.initialMeters?.guard, 0, 100, 70),
      },
      tactics: tactics.length > 0 ? tactics : ['Ask open discovery questions', 'Address objections calmly'],
      updatedAt: new Date().toISOString(),
      ...extraMeta,
    },
  };
}

function formatTeamSummaryForMember(team, currentUserId) {
  const isLeader = team.leaderId === currentUserId;
  const scenarios = Array.isArray(team.scenarios)
    ? team.scenarios.map((sc) => (isLeader ? sc : { ...sc, teamCode: undefined }))
    : [];
  return {
    id: team.id,
    name: team.name,
    code: isLeader ? team.code : undefined,
    leaderId: team.leaderId,
    leaderName: team.leaderName,
    isLeader,
    memberCount: Array.isArray(team.memberIds) ? team.memberIds.length : 0,
    members: isLeader ? (team.members || []) : undefined,
    scenarios,
    createdAt: team.createdAt,
  };
}

app.get('/api/scenarios', requireUserOrAdmin, (req, res) => {
  const globalScenarios = readScenarios();
  const teams = readTeams();

  if (req.auth.role === 'admin') {
    return res.json({
      globalScenarios,
      teams: teams.map((t) => ({
        id: t.id,
        name: t.name,
        code: t.code,
        leaderId: t.leaderId,
        leaderName: t.leaderName,
        leaderEmail: t.leaderEmail,
        memberCount: Array.isArray(t.memberIds) ? t.memberIds.length : 0,
        scenarioCount: Array.isArray(t.scenarios) ? t.scenarios.length : 0,
        createdAt: t.createdAt,
      })),
    });
  }

  const userId = req.auth.userId;
  const ledTeams = teams
    .filter((t) => t.leaderId === userId)
    .map((t) => formatTeamSummaryForMember(t, userId));
  const joinedTeams = teams
    .filter((t) => t.leaderId !== userId && Array.isArray(t.memberIds) && t.memberIds.includes(userId))
    .map((t) => formatTeamSummaryForMember(t, userId));

  const teamScenarios = [...ledTeams, ...joinedTeams].flatMap((t) =>
    (t.scenarios || []).map((sc) => ({
      ...sc,
      teamId: t.id,
      teamName: t.name,
      teamCode: t.isLeader ? t.code : undefined,
      leaderName: t.leaderName,
      isTeamScenario: true,
    }))
  );

  res.json({
    globalScenarios,
    ledTeams,
    joinedTeams,
    teamScenarios,
  });
});

// Admin Global Scenario CRUD (persisted + pushed live via SSE)
app.post('/api/admin/scenarios', requireAdmin, (req, res) => {
  const parsed = sanitizeScenarioPayload(req.body, `adm-${Date.now()}`, { createdByAdmin: true });
  if (parsed.error) return res.status(400).json({ error: parsed.error });

  const scenarios = readScenarios();
  scenarios.unshift(parsed.scenario);
  writeScenarios(scenarios);
  broadcastGlobalScenariosUpdate('created', parsed.scenario.scenarioTitle);
  res.json({ scenario: parsed.scenario, globalScenarios: scenarios });
});

app.put('/api/admin/scenarios/:id', requireAdmin, (req, res) => {
  const targetId = String(req.params.id || '').trim();
  const scenarios = readScenarios();
  const idx = scenarios.findIndex((s) => s.id === targetId);
  if (idx === -1) return res.status(404).json({ error: 'Scenario not found.' });

  const parsed = sanitizeScenarioPayload(req.body, targetId, {
    createdByAdmin: scenarios[idx].createdByAdmin ?? true,
  });
  if (parsed.error) return res.status(400).json({ error: parsed.error });

  scenarios[idx] = parsed.scenario;
  writeScenarios(scenarios);
  broadcastGlobalScenariosUpdate('updated', parsed.scenario.scenarioTitle);
  res.json({ scenario: parsed.scenario, globalScenarios: scenarios });
});

app.post('/api/admin/scenarios/:id/clone', requireAdmin, (req, res) => {
  const targetId = String(req.params.id || '').trim();
  const scenarios = readScenarios();
  const found = scenarios.find((s) => s.id === targetId);
  if (!found) return res.status(404).json({ error: 'Scenario not found.' });

  const copy = JSON.parse(JSON.stringify(found));
  copy.id = `adm-${Date.now()}`;
  copy.scenarioTitle = `${found.scenarioTitle || found.product} (Copy)`;
  copy.updatedAt = new Date().toISOString();
  scenarios.unshift(copy);
  writeScenarios(scenarios);
  broadcastGlobalScenariosUpdate('cloned', copy.scenarioTitle);
  res.json({ scenario: copy, globalScenarios: scenarios });
});

app.delete('/api/admin/scenarios/:id', requireAdmin, (req, res) => {
  const targetId = String(req.params.id || '').trim();
  const scenarios = readScenarios();
  if (scenarios.length <= 1) {
    return res.status(400).json({ error: 'At least one active scenario must remain in the User Arena.' });
  }
  const found = scenarios.find((s) => s.id === targetId);
  if (!found) return res.status(404).json({ error: 'Scenario not found.' });

  const next = scenarios.filter((s) => s.id !== targetId);
  writeScenarios(next);
  broadcastGlobalScenariosUpdate('deleted', found.scenarioTitle || '');
  res.json({ ok: true, globalScenarios: next });
});

app.post('/api/admin/scenarios/restore', requireAdmin, (req, res) => {
  const defaults = loadDefaultScenarios();
  writeScenarios(defaults);
  broadcastGlobalScenariosUpdate('restored', '20 Default Presets');
  res.json({ ok: true, globalScenarios: defaults });
});

app.get('/api/admin/teams', requireAdmin, (req, res) => {
  const teams = readTeams();
  res.json({
    teams: teams.map((t) => ({
      id: t.id,
      name: t.name,
      code: t.code,
      leaderId: t.leaderId,
      leaderName: t.leaderName,
      leaderEmail: t.leaderEmail,
      memberCount: Array.isArray(t.memberIds) ? t.memberIds.length : 0,
      scenarioCount: Array.isArray(t.scenarios) ? t.scenarios.length : 0,
      createdAt: t.createdAt,
    })),
  });
});

// Team Leader Group & Team Scenario Routes
function requireRegisteredUser(req, res, next) {
  const payload = extractBearerPayload(req);
  if (!payload || payload.role !== 'user' || !payload.userId) {
    return res.status(401).json({ error: 'Please register to access team features.' });
  }
  const leads = readLeads();
  const userRecord = leads.find((u) => u.id === payload.userId);
  if (!userRecord) {
    return res.status(401).json({ error: 'Account record not found. Please register again.' });
  }
  req.auth = payload;
  req.userRecord = userRecord;
  next();
}

function requireTeamLeader(req, res, next) {
  requireRegisteredUser(req, res, () => {
    if (req.userRecord.role !== 'team_leader') {
      return res.status(403).json({ error: 'Only registered Team Leaders can create team groups or team scenarios.' });
    }
    next();
  });
}

function generateUniqueTeamCode(existingTeams) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const used = new Set(existingTeams.map((t) => t.code));
  for (let attempt = 0; attempt < 25; attempt++) {
    let code = '';
    for (let i = 0; i < 6; i++) {
      code += alphabet[crypto.randomInt(0, alphabet.length)];
    }
    if (!used.has(code)) return code;
  }
  return crypto.randomBytes(3).toString('hex').toUpperCase();
}

app.post('/api/teams', requireTeamLeader, (req, res) => {
  const name = String(req.body?.name || '').trim().slice(0, 80);
  if (name.length < 2) {
    return res.status(400).json({ error: 'Please enter a team group name (at least 2 characters).' });
  }

  const teams = readTeams();
  const newTeam = {
    id: `team_${crypto.randomUUID().slice(0, 10)}`,
    name,
    code: generateUniqueTeamCode(teams),
    leaderId: req.userRecord.id,
    leaderName: req.userRecord.name,
    leaderEmail: req.userRecord.email,
    memberIds: [],
    members: [],
    scenarios: [],
    createdAt: new Date().toISOString(),
  };

  teams.unshift(newTeam);
  writeTeams(teams);
  broadcastTeamUpdate(newTeam, 'team_created', newTeam.name);
  res.json({ team: formatTeamSummaryForMember(newTeam, req.userRecord.id) });
});

app.post('/api/teams/join', requireRegisteredUser, (req, res) => {
  const rawCode = String(req.body?.code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (rawCode.length < 4 || rawCode.length > 12) {
    return res.status(400).json({ error: 'Please enter a valid Team Leader join code.' });
  }

  const teams = readTeams();
  const idx = teams.findIndex((t) => t.code === rawCode);
  if (idx === -1) {
    return res.status(404).json({ error: 'No team group found for that code. Check the code with your Team Leader.' });
  }

  const team = teams[idx];
  if (team.leaderId === req.userRecord.id) {
    return res.json({ team: formatTeamSummaryForMember(team, req.userRecord.id), alreadyLeader: true });
  }

  if (!Array.isArray(team.memberIds)) team.memberIds = [];
  if (!Array.isArray(team.members)) team.members = [];

  const alreadyJoined = team.memberIds.includes(req.userRecord.id);
  if (!alreadyJoined) {
    team.memberIds.push(req.userRecord.id);
    team.members.push({
      id: req.userRecord.id,
      name: req.userRecord.name,
      email: req.userRecord.email,
      role: req.userRecord.role,
      joinedAt: new Date().toISOString(),
    });
    teams[idx] = team;
    writeTeams(teams);
    broadcastTeamUpdate(team, 'member_joined', req.userRecord.name);
  }

  res.json({ team: formatTeamSummaryForMember(team, req.userRecord.id), alreadyJoined });
});

app.post('/api/teams/:teamId/leave', requireRegisteredUser, (req, res) => {
  const teamId = String(req.params.teamId || '').trim();
  const teams = readTeams();
  const idx = teams.findIndex((t) => t.id === teamId);
  if (idx === -1) return res.status(404).json({ error: 'Team not found.' });

  const team = teams[idx];
  const wasMember = (team.memberIds || []).includes(req.userRecord.id);
  team.memberIds = (team.memberIds || []).filter((id) => id !== req.userRecord.id);
  team.members = (team.members || []).filter((m) => m.id !== req.userRecord.id);
  teams[idx] = team;
  writeTeams(teams);
  if (wasMember) {
    broadcastTeamUpdate(team, 'member_left', req.userRecord.name, [req.userRecord.id]);
  }
  res.json({ ok: true });
});

app.post('/api/teams/:teamId/scenarios', requireTeamLeader, (req, res) => {
  const teamId = String(req.params.teamId || '').trim();
  const teams = readTeams();
  const idx = teams.findIndex((t) => t.id === teamId);
  if (idx === -1) return res.status(404).json({ error: 'Team group not found.' });

  const team = teams[idx];
  if (team.leaderId !== req.userRecord.id) {
    return res.status(403).json({ error: 'You can only publish scenarios to your own Team Leader group.' });
  }

  const parsed = sanitizeScenarioPayload(req.body, `tm-${Date.now()}`, {
    teamId: team.id,
    teamName: team.name,
    teamCode: team.code,
    leaderName: team.leaderName,
    isTeamScenario: true,
  });
  if (parsed.error) return res.status(400).json({ error: parsed.error });

  if (!Array.isArray(team.scenarios)) team.scenarios = [];
  team.scenarios.unshift(parsed.scenario);
  teams[idx] = team;
  writeTeams(teams);
  broadcastTeamUpdate(team, 'scenario_created', parsed.scenario.scenarioTitle);
  res.json({ scenario: parsed.scenario, team: formatTeamSummaryForMember(team, req.userRecord.id) });
});

app.put('/api/teams/:teamId/scenarios/:scenarioId', requireTeamLeader, (req, res) => {
  const teamId = String(req.params.teamId || '').trim();
  const scenarioId = String(req.params.scenarioId || '').trim();
  const teams = readTeams();
  const idx = teams.findIndex((t) => t.id === teamId);
  if (idx === -1) return res.status(404).json({ error: 'Team group not found.' });

  const team = teams[idx];
  if (team.leaderId !== req.userRecord.id) {
    return res.status(403).json({ error: 'You can only edit scenarios in your own Team Leader group.' });
  }

  const sIdx = (team.scenarios || []).findIndex((s) => s.id === scenarioId);
  if (sIdx === -1) return res.status(404).json({ error: 'Team scenario not found.' });

  const parsed = sanitizeScenarioPayload(req.body, scenarioId, {
    teamId: team.id,
    teamName: team.name,
    teamCode: team.code,
    leaderName: team.leaderName,
    isTeamScenario: true,
  });
  if (parsed.error) return res.status(400).json({ error: parsed.error });

  team.scenarios[sIdx] = parsed.scenario;
  teams[idx] = team;
  writeTeams(teams);
  broadcastTeamUpdate(team, 'scenario_updated', parsed.scenario.scenarioTitle);
  res.json({ scenario: parsed.scenario, team: formatTeamSummaryForMember(team, req.userRecord.id) });
});

app.delete('/api/teams/:teamId/scenarios/:scenarioId', requireTeamLeader, (req, res) => {
  const teamId = String(req.params.teamId || '').trim();
  const scenarioId = String(req.params.scenarioId || '').trim();
  const teams = readTeams();
  const idx = teams.findIndex((t) => t.id === teamId);
  if (idx === -1) return res.status(404).json({ error: 'Team group not found.' });

  const team = teams[idx];
  if (team.leaderId !== req.userRecord.id) {
    return res.status(403).json({ error: 'You can only delete scenarios in your own Team Leader group.' });
  }

  const found = (team.scenarios || []).find((s) => s.id === scenarioId);
  if (!found) return res.status(404).json({ error: 'Team scenario not found.' });

  team.scenarios = team.scenarios.filter((s) => s.id !== scenarioId);
  teams[idx] = team;
  writeTeams(teams);
  broadcastTeamUpdate(team, 'scenario_deleted', found.scenarioTitle || '');
  res.json({ ok: true, team: formatTeamSummaryForMember(team, req.userRecord.id) });
});

// =========================================================================
// SERVER-SIDE GEMINI API PROXY (WITH RETRY, LOW LATENCY & HEALTH CHECK)
// =========================================================================
const PRIMARY_GEMINI_MODEL = 'gemini-4-hydrogen';
const FALLBACK_GEMINI_MODELS = ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'];
const DEPRECATED_OR_LEGACY_MODELS = new Set([
  'gemini-1.5-flash',
  'gemini-1.5-pro',
  'gemini-pro',
  'gemini-2.0-flash',
  'gemini-2.0-pro',
  'gemini-2.0-flash-thinking',
  'gemini-2.5-flash',
]);

let sharedAiClient = null;
let sharedApiKey = null;

function getAiClient() {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  if (!apiKey) {
    return null;
  }
  if (!sharedAiClient || sharedApiKey !== apiKey) {
    sharedApiKey = apiKey;
    sharedAiClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
  }
  return sharedAiClient;
}

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    aiConfigured: Boolean((process.env.GEMINI_API_KEY || '').trim()),
    model: PRIMARY_GEMINI_MODEL,
  });
});

function isTransientGeminiError(err) {
  const status = Number(err?.status || err?.code || 0);
  if ([429, 500, 502, 503, 504].includes(status)) return true;
  const msg = String(err?.message || '').toLowerCase();
  return (
    msg.includes('unavailable') ||
    msg.includes('overloaded') ||
    msg.includes('resource_exhausted') ||
    msg.includes('deadline') ||
    msg.includes('timeout') ||
    msg.includes('econnreset') ||
    msg.includes('fetch failed')
  );
}

function buildSanitizedGeminiConfig(rawConfig, systemInstruction, modelName) {
  const cfg = { ...(rawConfig || {}) };
  // Strip parameters unsupported on Gemini 4 models
  delete cfg.temperature;
  delete cfg.topP;
  delete cfg.topK;
  delete cfg.candidateCount;

  if (systemInstruction) {
    if (typeof systemInstruction === 'string') {
      cfg.systemInstruction = systemInstruction;
    } else if (Array.isArray(systemInstruction?.parts)) {
      cfg.systemInstruction = systemInstruction.parts.map((p) => p.text || '').join('\n').trim();
    } else {
      cfg.systemInstruction = systemInstruction;
    }
  }

  if (modelName === 'gemini-4-hydrogen' && !cfg.thinkingConfig) {
    cfg.thinkingConfig = { thinkingLevel: ThinkingLevel.LOW };
  } else if (modelName === 'gemini-3.1-flash-lite') {
    delete cfg.thinkingConfig;
  }

  return cfg;
}

app.post('/api/gemini', requireUserOrAdmin, async (req, res) => {
  try {
    const ai = getAiClient();
    if (!ai) {
      return res.status(503).json({
        error: 'GEMINI_API_KEY is not configured on the server. Add it in Settings > Secrets.',
      });
    }

    const { model, contents, systemInstruction, generationConfig, config: reqConfig } = req.body || {};
    if (!contents) {
      return res.status(400).json({ error: 'Missing contents in request body.' });
    }

    const requested = typeof model === 'string' && model.trim() ? model.trim() : PRIMARY_GEMINI_MODEL;
    const primaryModel = DEPRECATED_OR_LEGACY_MODELS.has(requested) ? PRIMARY_GEMINI_MODEL : requested;
    const modelCandidates = [primaryModel, ...FALLBACK_GEMINI_MODELS.filter((m) => m !== primaryModel)];

    const baseConfig = generationConfig || reqConfig || {};
    let lastError = null;
    let response = null;

    for (const candidateModel of modelCandidates) {
      const sanitizedConfig = buildSanitizedGeminiConfig(baseConfig, systemInstruction, candidateModel);
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          response = await ai.models.generateContent({
            model: candidateModel,
            contents,
            config: sanitizedConfig,
          });
          break;
        } catch (err) {
          lastError = err;
          const status = Number(err?.status || 0);
          if (status === 400 || status === 401 || status === 403) {
            throw err;
          }
          if (status === 404) {
            // Try next fallback model immediately
            break;
          }
          if (isTransientGeminiError(err) && attempt < 2) {
            const backoffMs = 450 * Math.pow(2, attempt) + Math.floor(Math.random() * 200);
            await new Promise((resolve) => setTimeout(resolve, backoffMs));
            continue;
          }
          break;
        }
      }
      if (response) break;
    }

    if (!response) {
      throw lastError || new Error('Live AI service is temporarily unavailable. Please try again.');
    }

    const text = response.text || response.candidates?.[0]?.content?.parts?.[0]?.text || '';
    res.json({
      text,
      candidates: [
        {
          content: {
            parts: [{ text }],
          },
        },
      ],
    });
  } catch (err) {
    console.error('Gemini API proxy error:', err);
    const rawMsg = String(err?.message || '');
    const status = Number(err?.status) || (isTransientGeminiError(err) ? 503 : 500);
    let friendlyMsg = rawMsg || 'Failed to generate AI response.';

    if (status === 400 || status === 403 || /API_KEY_INVALID|PERMISSION_DENIED/i.test(rawMsg)) {
      friendlyMsg = 'Gemini API key is invalid or unauthorized. Please check GEMINI_API_KEY in Settings > Secrets.';
    } else if (status === 429 || /RESOURCE_EXHAUSTED/i.test(rawMsg)) {
      friendlyMsg = 'AI rate limit reached. Please wait a few seconds and send your message again.';
    } else if (status === 503 || isTransientGeminiError(err)) {
      friendlyMsg = 'Live AI service is temporarily busy. Please retry your message.';
    }

    res.status(status).json({
      error: friendlyMsg,
    });
  }
});

// =========================================================================
// GOOGLE PLAY TWA DIGITAL ASSET LINKS & SAFE STATIC FILE SERVING
// =========================================================================
app.get('/.well-known/assetlinks.json', (req, res) => {
  const packageName = (process.env.TWA_PACKAGE_NAME || '').trim();
  const fingerprintsRaw = (process.env.TWA_SHA256_FINGERPRINTS || '').trim();
  const fingerprints = fingerprintsRaw
    .split(',')
    .map((fp) => fp.trim())
    .filter(Boolean);

  if (!packageName || fingerprints.length === 0) {
    return res.type('application/json').json([]);
  }

  res.type('application/json').json([
    {
      relation: ['delegate_permission/common.handle_all_urls'],
      target: {
        namespace: 'android_app',
        package_name: packageName,
        sha256_cert_fingerprints: fingerprints,
      },
    },
  ]);
});

// Serve public assets (manifest.json, sw.js, PWA icons, favicon) without exposing data/ or server files
app.use(
  express.static(path.join(__dirname, 'public'), {
    setHeaders: (res, filePath) => {
      if (filePath.endsWith('sw.js')) {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
        res.setHeader('Service-Worker-Allowed', '/');
      } else if (filePath.endsWith('presets.json') || filePath.endsWith('admin.html')) {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      } else if (filePath.endsWith('manifest.json')) {
        res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache');
      }
    },
  })
);

app.get('/favicon.ico', (req, res) => {
  const pubFav = path.join(__dirname, 'public', 'favicon.ico');
  if (fs.existsSync(pubFav)) {
    return res.sendFile(pubFav);
  }
  const rootFav = path.join(__dirname, 'favicon.ico');
  if (fs.existsSync(rootFav)) {
    return res.sendFile(rootFav);
  }
  res.status(204).end();
});

// Dedicated Admin HTML Portal route
app.get(['/admin', '/admin.html'], (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// Return 404 JSON for unknown /api/* routes instead of HTML fallback
app.all('/api/*', (req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

// SPA fallback to index.html
app.get('*', (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`AI Sales Master running on http://${HOST}:${PORT}`);
});


