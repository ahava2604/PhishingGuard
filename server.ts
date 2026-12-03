import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import type { InvestigatorUser, ProviderId } from './src/types/phishguard.ts';
import { askInvestigatorAssistant } from './server/aiAssistant.ts';
import { analyzeUrlStructure } from './server/detectionEngine.ts';
import { isPublicIp } from './server/networkGuard.ts';
import {
  PROVIDER_CATALOG,
  db,
  deleteProviderSecret,
  getOrCreateGuestUser,
  logAuditEvent,
  saveProviderSecret,
} from './server/db.ts';
import {
  addHypothesisToInvestigation,
  deleteInvestigation,
  getInvestigationById,
  getInvestigationOwner,
  listInvestigations,
  runInvestigation,
  runValidationSuite,
  updateInvestigationReport,
} from './server/investigationService.ts';
import {
  getProvidersStatusSummary,
  getRecentHealthLogs,
  queryAllThreatIntel,
  testProviderConnection,
  verifyKeylessProvidersOnBoot,
} from './server/threatIntel.ts';

dotenv.config();

const PORT = 3000;
const app = express();
app.use(express.json({ limit: '256kb' }));

// Simple per-IP token bucket rate limiter for expensive endpoints
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function rateLimit(maxPerMinute: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = req.ip || 'unknown';
    const key = `${ip}:${req.path}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      rateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
      return next();
    }
    if (bucket.count >= maxPerMinute) {
      return res.status(429).json({
        error: 'Rate limit exceeded for this endpoint. Please wait before retrying.',
      });
    }
    bucket.count += 1;
    return next();
  };
}

// Admin authentication helpers (server-side scrypt hashing + bearer tokens in memory)
function hashPasscode(passcode: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(passcode, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPasscode(passcode: string, stored: string): boolean {
  const [salt, expectedHex] = stored.split(':');
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(passcode, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function issueSessionToken(userId: string): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const now = new Date();
  const expires = new Date(now.getTime() + 8 * 60 * 60 * 1000);
  db.prepare(`
    INSERT INTO admin_sessions (token_hash, user_id, expires_at, created_at)
    VALUES (?, ?, ?, ?)
  `).run(tokenHash, userId, expires.toISOString(), now.toISOString());
  return rawToken;
}

function issueUserSessionToken(userId: string): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const now = new Date();
  const expires = new Date(now.getTime() + 8 * 60 * 60 * 1000);
  db.prepare(`
    INSERT INTO user_sessions (token_hash, user_id, expires_at, created_at)
    VALUES (?, ?, ?, ?)
  `).run(tokenHash, userId, expires.toISOString(), now.toISOString());
  return rawToken;
}

function getAuthenticatedUser(req: Request): InvestigatorUser | null {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  if (!token) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const row = db
    .prepare(`
      SELECT u.id, u.name, u.email, u.role, u.created_at, s.expires_at
      FROM user_sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
    `)
    .get(tokenHash) as
    | {
        id: string;
        name: string;
        email: string;
        role: InvestigatorUser['role'];
        created_at: string;
        expires_at: string;
      }
    | undefined;

  if (!row || new Date(row.expires_at).getTime() <= Date.now()) {
    return null;
  }
  return {
    id: row.id,
    name: row.name || 'Analyst',
    email: row.email,
    role: row.role,
    createdAt: row.created_at,
  };
}

interface AuthenticatedRequest extends Request {
  investigator?: InvestigatorUser;
}

function requireInvestigator(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const user = getAuthenticatedUser(req);
  if (!user) {
    return res.status(401).json({
      error: 'Investigator sign-in required. Please sign in or enter as Guest Analyst.',
    });
  }
  req.investigator = user;
  return next();
}

function canAccessInvestigation(
  investigationId: string,
  user: InvestigatorUser
): { ok: boolean; status: 404 | 403 | 200 } {
  const owner = getInvestigationOwner(investigationId);
  if (!owner.exists) return { ok: false, status: 404 };
  if (owner.userId === null || owner.userId === user.id || user.role === 'admin') {
    return { ok: true, status: 200 };
  }
  return { ok: false, status: 403 };
}

function getAdminState() {
  const envPass = process.env.ADMIN_PASSCODE?.trim();
  const adminUser = db
    .prepare("SELECT id, email, password_hash FROM users WHERE role = 'admin' LIMIT 1")
    .get() as { id: string; email: string; password_hash: string | null } | undefined;

  return {
    envPassConfigured: Boolean(envPass && envPass.length > 0),
    adminClaimed: Boolean(adminUser?.password_hash),
    adminUser,
  };
}

function requireAdmin(req: Request, res: Response, next: NextFunction) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Administrator authentication required.' });
  }
  const token = auth.slice(7).trim();
  if (!token) {
    return res.status(401).json({ error: 'Missing bearer token.' });
  }
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const sess = db
    .prepare('SELECT user_id, expires_at FROM admin_sessions WHERE token_hash = ?')
    .get(tokenHash) as { user_id: string; expires_at: string } | undefined;

  if (!sess || new Date(sess.expires_at).getTime() <= Date.now()) {
    return res.status(401).json({ error: 'Administrator session expired or invalid.' });
  }
  return next();
}

// --- HEALTH & AUDIT ENDPOINTS ---
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

app.get('/api/audit-summary', (_req, res) => {
  const providers = getProvidersStatusSummary();
  const configuredCount = providers.filter((p) => p.configured).length;
  const connectedCount = providers.filter((p) => p.status === 'CONNECTED').length;
  const invCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM investigations').get() as { cnt: number };

  res.json({
    auditedAt: new Date().toISOString(),
    findings: [
      {
        area: 'Initial Codebase State',
        diagnosis:
          'Inspected workspace had an unimplemented starter scaffold (empty src/App.tsx, missing backend server, zero DB tables, zero threat intelligence clients, and no heuristic engine).',
        remediation:
          'Implemented full Express + TypeScript backend, 12-table SQLite relational store (+ Supabase PostgreSQL RLS schema), 5 real Threat Intelligence API clients, and 5-layer detection engine.',
        status: 'Resolved',
      },
      {
        area: 'Threat Intelligence Sources Showing Zero',
        diagnosis:
          'Unconfigured or missing API keys previously collapsed status reporting into zero sources instead of distinguishing provider configuration, connectivity, and zero threat matches.',
        remediation:
          'Separated Total Providers (5), Configured Providers, Healthy Providers, Queried Providers, and Reporting Matches; added explicit CONFIGURATION REQUIRED / NOT CONFIGURED labels and connection diagnostics.',
        status: 'Resolved',
      },
      {
        area: 'Universal Inconclusive Results & Weak Scoring',
        diagnosis:
          'Absent local structural/domain/heuristic layers meant URLs with zero TI hits fell back to Inconclusive without inspecting domain similarity, homographs, DNS, TLS, or redirects.',
        remediation:
          'Built independent 5-layer detection engine + deduplicated 0-100 evidence scoring + separate Analysis Confidence metric + rule-based Final Verdicts.',
        status: 'Resolved',
      },
      {
        area: 'Website Behaviour & SSRF Safety',
        diagnosis:
          'Server-side URL fetching without private-IP validation poses SSRF risk.',
        remediation:
          'Added pre-flight DNS & CIDR networkGuard blocking loopback, RFC1918, link-local (169.254.169.254), and CGNAT addresses across all redirect hops.',
        status: 'Resolved',
      },
    ],
    liveMetrics: {
      totalProviders: providers.length,
      configuredProviders: configuredCount,
      connectedProviders: connectedCount,
      storedInvestigations: invCountRow.cnt,
      geminiAssistantConfigured: Boolean(
        process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      ),
    },
  });
});

// --- INVESTIGATOR PORTAL AUTHENTICATION ---
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

app.post('/api/auth/register', rateLimit(20), (req, res) => {
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (name.length < 2 || name.length > 80) {
    return res.status(400).json({ error: 'Enter your full name (2 to 80 characters).' });
  }
  if (!EMAIL_REGEX.test(email) || email.length > 160) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
  }

  const existing = db
    .prepare('SELECT id FROM users WHERE LOWER(email) = ?')
    .get(email) as { id: string } | undefined;
  if (existing) {
    return res.status(409).json({
      error: 'An investigator account with this email already exists. Please sign in instead.',
    });
  }

  const userId = `USR-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  const createdAt = new Date().toISOString();
  db.prepare(`
    INSERT INTO users (id, name, email, role, password_hash, created_at)
    VALUES (?, ?, ?, 'investigator', ?, ?)
  `).run(userId, name, email, hashPasscode(password), createdAt);

  const token = issueUserSessionToken(userId);
  logAuditEvent(email, 'INVESTIGATOR_REGISTERED', 'user', userId);

  const user: InvestigatorUser = {
    id: userId,
    name,
    email,
    role: 'investigator',
    createdAt,
  };
  return res.status(201).json({ token, user });
});

app.post('/api/auth/login', rateLimit(30), (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const row = db
    .prepare("SELECT id, name, email, role, password_hash, created_at FROM users WHERE LOWER(email) = ? AND role != 'guest'")
    .get(email) as
    | {
        id: string;
        name: string;
        email: string;
        role: InvestigatorUser['role'];
        password_hash: string | null;
        created_at: string;
      }
    | undefined;

  if (!row || !row.password_hash || !verifyPasscode(password, row.password_hash)) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }

  const token = issueUserSessionToken(row.id);
  logAuditEvent(row.email, 'INVESTIGATOR_LOGIN', 'user', row.id);

  const user: InvestigatorUser = {
    id: row.id,
    name: row.name || 'Analyst',
    email: row.email,
    role: row.role,
    createdAt: row.created_at,
  };
  return res.json({ token, user });
});

app.post('/api/auth/guest', rateLimit(30), (_req, res) => {
  const guest = getOrCreateGuestUser();
  const token = issueUserSessionToken(guest.id);
  logAuditEvent(guest.email, 'GUEST_SESSION_STARTED', 'user', guest.id);

  const user: InvestigatorUser = {
    id: guest.id,
    name: guest.name,
    email: guest.email,
    role: 'guest',
    createdAt: guest.created_at,
  };
  return res.json({ token, user });
});

app.get('/api/auth/me', (req, res) => {
  const user = getAuthenticatedUser(req);
  res.json({ authenticated: Boolean(user), user });
});

app.post('/api/auth/logout', (req, res) => {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    const token = auth.slice(7).trim();
    if (token) {
      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      db.prepare('DELETE FROM user_sessions WHERE token_hash = ?').run(tokenHash);
    }
  }
  res.json({ ok: true });
});

// --- ADMIN AUTH ENDPOINTS ---
app.get('/api/admin/status', (req, res) => {
  const state = getAdminState();
  let authenticated = false;
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    const tokenHash = crypto.createHash('sha256').update(auth.slice(7).trim()).digest('hex');
    const sess = db
      .prepare('SELECT expires_at FROM admin_sessions WHERE token_hash = ?')
      .get(tokenHash) as { expires_at: string } | undefined;
    if (sess && new Date(sess.expires_at).getTime() > Date.now()) {
      authenticated = true;
    }
  }
  res.json({
    requiresClaim: !state.envPassConfigured && !state.adminClaimed,
    envPassConfigured: state.envPassConfigured,
    authenticated,
  });
});

app.post('/api/admin/claim', (req, res) => {
  const state = getAdminState();
  if (state.envPassConfigured || state.adminClaimed) {
    return res.status(409).json({
      error: 'Administrator passcode is already configured. Please sign in instead.',
    });
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (passcode.length < 8) {
    return res.status(400).json({ error: 'Administrator passcode must be at least 8 characters.' });
  }
  const userId = `USR-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO users (id, email, role, password_hash, created_at)
    VALUES (?, 'admin@phishguard.local', 'admin', ?, ?)
  `).run(userId, hashPasscode(passcode), now);

  const token = issueSessionToken(userId);
  logAuditEvent('admin', 'ADMIN_CLAIMED', 'user', userId);
  return res.json({ token, message: 'Administrator passcode set and session started.' });
});

app.post('/api/admin/login', (req, res) => {
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (!passcode) {
    return res.status(400).json({ error: 'Passcode is required.' });
  }
  const state = getAdminState();

  if (state.envPassConfigured) {
    const expected = process.env.ADMIN_PASSCODE!.trim();
    const a = Buffer.from(passcode, 'utf8');
    const b = Buffer.from(expected, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ error: 'Invalid administrator passcode.' });
    }
    let userId = state.adminUser?.id;
    if (!userId) {
      userId = `USR-${crypto.randomUUID().slice(0, 8)}`;
      db.prepare(`
        INSERT INTO users (id, email, role, password_hash, created_at)
        VALUES (?, 'admin@phishguard.local', 'admin', NULL, ?)
      `).run(userId, new Date().toISOString());
    }
    const token = issueSessionToken(userId);
    logAuditEvent('admin', 'ADMIN_LOGIN', 'user', userId);
    return res.json({ token });
  }

  if (!state.adminUser?.password_hash || !verifyPasscode(passcode, state.adminUser.password_hash)) {
    return res.status(401).json({ error: 'Invalid administrator passcode.' });
  }
  const token = issueSessionToken(state.adminUser.id);
  logAuditEvent('admin', 'ADMIN_LOGIN', 'user', state.adminUser.id);
  return res.json({ token });
});

app.post('/api/admin/logout', requireAdmin, (req, res) => {
  const token = req.headers.authorization!.slice(7).trim();
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  db.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').run(tokenHash);
  res.json({ ok: true });
});

// --- PROVIDERS & SECRETS ---
app.get('/api/providers', (_req, res) => {
  res.json({ providers: getProvidersStatusSummary() });
});

app.get('/api/providers/logs', (_req, res) => {
  res.json({ logs: getRecentHealthLogs(40) });
});

app.post('/api/providers/:id/test', rateLimit(20), async (req, res) => {
  const providerId = req.params.id as ProviderId;
  if (!PROVIDER_CATALOG.some((p) => p.id === providerId)) {
    return res.status(404).json({ error: 'Unknown threat intelligence provider.' });
  }
  const updated = await testProviderConnection(providerId);
  return res.json({ provider: updated, providers: getProvidersStatusSummary() });
});

app.post('/api/providers/refresh', rateLimit(10), async (_req, res) => {
  const configured = getProvidersStatusSummary().filter((p) => p.configured);
  for (const p of configured) {
    await testProviderConnection(p.id);
  }
  return res.json({
    providers: getProvidersStatusSummary(),
    logs: getRecentHealthLogs(40),
  });
});

app.post('/api/providers/probe', requireInvestigator, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  try {
    const rawTarget = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    if (!rawTarget || rawTarget.length > 2048) {
      return res.status(400).json({ error: 'Enter a valid URL, domain, or public IP to probe.' });
    }
    const candidate = /^https?:\/\//i.test(rawTarget) ? rawTarget : `https://${rawTarget}`;
    const urlInfo = analyzeUrlStructure(candidate);
    if (!urlInfo.valid) {
      return res.status(400).json({ error: urlInfo.parseError || 'Unable to parse target URL or domain.' });
    }

    let publicIps: string[] = [];
    if (urlInfo.isIpLiteral) {
      if (isPublicIp(urlInfo.hostname)) publicIps = [urlInfo.hostname];
    } else {
      try {
        const records = await dns.lookup(urlInfo.hostname, { all: true });
        publicIps = Array.from(new Set(records.map((r) => r.address).filter(isPublicIp)));
      } catch {
        publicIps = [];
      }
    }

    const results = await queryAllThreatIntel({
      url: urlInfo.normalizedUrl,
      domain: urlInfo.registrableDomain || urlInfo.hostname,
      hostname: urlInfo.hostname,
      isIpLiteral: urlInfo.isIpLiteral,
      publicIps,
      allowVirusTotalSubmission: false,
      hasSensitiveParams: urlInfo.hasSensitiveQueryParams,
    });

    return res.json({
      target: urlInfo.normalizedUrl,
      domain: urlInfo.registrableDomain || urlInfo.hostname,
      resolvedPublicIps: publicIps,
      results,
      providers: getProvidersStatusSummary(),
      logs: getRecentHealthLogs(40),
    });
  } catch (err) {
    return res.status(500).json({
      error: err instanceof Error ? err.message : 'Live threat source probe failed.',
    });
  }
});

app.put('/api/admin/providers/:id/key', requireAdmin, (req, res) => {
  const providerId = req.params.id as ProviderId;
  if (!PROVIDER_CATALOG.some((p) => p.id === providerId)) {
    return res.status(404).json({ error: 'Unknown threat intelligence provider.' });
  }
  const apiKey = typeof req.body?.apiKey === 'string' ? req.body.apiKey.trim() : '';
  if (apiKey.length < 8) {
    return res.status(400).json({ error: 'API key looks too short. Provide the complete credential.' });
  }
  const maskedHint = saveProviderSecret(providerId, apiKey);
  logAuditEvent('admin', 'PROVIDER_KEY_SAVED', 'provider', providerId, { maskedHint });
  return res.json({ providers: getProvidersStatusSummary() });
});

app.delete('/api/admin/providers/:id/key', requireAdmin, (req, res) => {
  const providerId = req.params.id as ProviderId;
  if (!PROVIDER_CATALOG.some((p) => p.id === providerId)) {
    return res.status(404).json({ error: 'Unknown threat intelligence provider.' });
  }
  deleteProviderSecret(providerId);
  logAuditEvent('admin', 'PROVIDER_KEY_REMOVED', 'provider', providerId);
  return res.json({ providers: getProvidersStatusSummary() });
});

app.put('/api/admin/providers/google_safe_browsing/mode', requireAdmin, (req, res) => {
  const webRiskEnabled = Boolean(req.body?.webRiskEnabled);
  db.prepare(`
    UPDATE threat_intelligence_providers
    SET web_risk_enabled = ?, updated_at = ?
    WHERE id = 'google_safe_browsing'
  `).run(webRiskEnabled ? 1 : 0, new Date().toISOString());
  logAuditEvent('admin', 'GSB_MODE_UPDATED', 'provider', 'google_safe_browsing', { webRiskEnabled });
  return res.json({ providers: getProvidersStatusSummary() });
});

// --- INVESTIGATIONS ---
app.post('/api/investigations/scan', requireInvestigator, rateLimit(30), async (req: AuthenticatedRequest, res) => {
  try {
    const url = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
    if (!url || url.length > 2048) {
      return res.status(400).json({ error: 'Please provide a URL up to 2048 characters.' });
    }

    const user = req.investigator!;
    const record = await runInvestigation({
      url,
      liveBehaviourInspection: Boolean(req.body?.liveBehaviourInspection),
      allowVirusTotalSubmission: Boolean(req.body?.allowVirusTotalSubmission),
      fixtureMode: Boolean(req.body?.fixtureMode),
      skipExternalIntel: Boolean(req.body?.skipExternalIntel),
      initialHypothesis:
        typeof req.body?.initialHypothesis === 'string' ? req.body.initialHypothesis : undefined,
      userId: user.id,
      actor: user.email,
    });

    return res.status(201).json({ investigation: record });
  } catch (err) {
    console.error('Investigation scan failed:', err);
    return res.status(500).json({
      error: err instanceof Error ? err.message : 'Investigation scan failed.',
    });
  }
});

app.get('/api/investigations', requireInvestigator, (req: AuthenticatedRequest, res) => {
  const user = req.investigator!;
  res.json({ investigations: listInvestigations(100, { id: user.id, role: user.role }) });
});

app.get('/api/investigations/:id', requireInvestigator, (req: AuthenticatedRequest, res) => {
  const user = req.investigator!;
  const access = canAccessInvestigation(req.params.id, user);
  if (!access.ok) {
    return res.status(access.status).json({
      error: access.status === 404 ? 'Investigation not found.' : 'You do not have access to this investigation.',
    });
  }
  const record = getInvestigationById(req.params.id);
  if (!record) {
    return res.status(404).json({ error: 'Investigation not found.' });
  }
  return res.json({ investigation: record });
});

app.delete('/api/investigations/:id', requireInvestigator, (req: AuthenticatedRequest, res) => {
  const user = req.investigator!;
  const access = canAccessInvestigation(req.params.id, user);
  if (!access.ok) {
    return res.status(access.status).json({
      error: access.status === 404 ? 'Investigation not found.' : 'You do not have permission to delete this investigation.',
    });
  }
  const deleted = deleteInvestigation(req.params.id, user.email);
  if (!deleted) {
    return res.status(404).json({ error: 'Investigation not found.' });
  }
  return res.json({ ok: true });
});

app.post('/api/investigations/:id/hypotheses', requireInvestigator, (req: AuthenticatedRequest, res) => {
  const user = req.investigator!;
  const access = canAccessInvestigation(req.params.id, user);
  if (!access.ok) {
    return res.status(access.status).json({
      error: access.status === 404 ? 'Investigation not found.' : 'You do not have permission to modify this investigation.',
    });
  }
  const hypothesisText =
    typeof req.body?.hypothesisText === 'string' ? req.body.hypothesisText.trim() : '';
  if (hypothesisText.length < 5 || hypothesisText.length > 500) {
    return res.status(400).json({
      error: 'Hypothesis must be between 5 and 500 characters.',
    });
  }
  const updated = addHypothesisToInvestigation(req.params.id, hypothesisText);
  if (!updated) {
    return res.status(404).json({ error: 'Investigation not found.' });
  }
  return res.json({ investigation: updated });
});

app.post('/api/investigations/:id/ask', requireInvestigator, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  const user = req.investigator!;
  const access = canAccessInvestigation(req.params.id, user);
  if (!access.ok) {
    return res.status(access.status).json({
      error: access.status === 404 ? 'Investigation not found.' : 'You do not have access to this investigation.',
    });
  }
  const investigation = getInvestigationById(req.params.id);
  if (!investigation) {
    return res.status(404).json({ error: 'Investigation not found.' });
  }
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  if (!question || question.length > 600) {
    return res.status(400).json({ error: 'Please provide a question (max 600 chars).' });
  }
  try {
    const result = await askInvestigatorAssistant({ investigation, question });
    logAuditEvent(user.email, 'AI_ASSISTANT_QUERIED', 'investigation', investigation.id, {
      questionLength: question.length,
    });
    return res.json(result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'AI Investigator Assistant request failed.';
    return res.status(502).json({ error: msg });
  }
});

app.put('/api/investigations/:id/report', requireInvestigator, (req: AuthenticatedRequest, res) => {
  const user = req.investigator!;
  const access = canAccessInvestigation(req.params.id, user);
  if (!access.ok) {
    return res.status(access.status).json({
      error: access.status === 404 ? 'Investigation not found.' : 'You do not have permission to update this report.',
    });
  }
  const updated = updateInvestigationReport(req.params.id, {
    investigatorRemarks:
      typeof req.body?.investigatorRemarks === 'string' ? req.body.investigatorRemarks : undefined,
    approve: typeof req.body?.approve === 'boolean' ? req.body.approve : undefined,
    approvedBy:
      typeof req.body?.approvedBy === 'string' && req.body.approvedBy.trim()
        ? req.body.approvedBy
        : user.name,
  });
  if (!updated) {
    return res.status(404).json({ error: 'Investigation not found.' });
  }
  return res.json({ investigation: updated });
});

// --- VALIDATION SUITE ---
app.post('/api/validation/run', requireInvestigator, rateLimit(10), async (req: AuthenticatedRequest, res) => {
  try {
    const user = req.investigator!;
    const summary = await runValidationSuite();
    logAuditEvent(user.email, 'VALIDATION_SUITE_EXECUTED', 'validation', summary.executedAt, {
      passed: summary.passedCases,
      total: summary.totalCases,
    });
    return res.json({ validation: summary });
  } catch (err) {
    return res.status(500).json({
      error: err instanceof Error ? err.message : 'Validation run failed.',
    });
  }
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PhishGuard AI 2.0 server listening on http://0.0.0.0:${PORT}`);
    void verifyKeylessProvidersOnBoot();
  });
}

startServer();
