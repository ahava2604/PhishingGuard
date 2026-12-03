import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { ProviderId, ProviderStatusLabel } from '../src/types/phishguard.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const MASTER_KEY_PATH = path.join(DATA_DIR, '.master.key');
function getMasterKey(): Buffer {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) {
    return crypto.createHash('sha256').update(process.env.SESSION_SECRET).digest();
  }
  if (fs.existsSync(MASTER_KEY_PATH)) {
    const hex = fs.readFileSync(MASTER_KEY_PATH, 'utf8').trim();
    if (/^[0-9a-f]{64}$/i.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }
  const generated = crypto.randomBytes(32);
  fs.writeFileSync(MASTER_KEY_PATH, generated.toString('hex'), { mode: 0o600 });
  return generated;
}

const MASTER_KEY = getMasterKey();
const DB_PATH = path.join(DATA_DIR, 'phishguard.db');

export const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

// 12 Core Normalized Tables + Server Secret Vault + TI Cache + Admin Sessions
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'investigator',
    password_hash TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS threat_intelligence_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role_description TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    key_env_var TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'NOT CHECKED',
    last_successful_check TEXT,
    last_error TEXT,
    requests_performed INTEGER NOT NULL DEFAULT 0,
    quota_info TEXT,
    last_response_time_ms INTEGER,
    web_risk_enabled INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS provider_secrets (
    provider_id TEXT PRIMARY KEY,
    encrypted_value TEXT NOT NULL,
    iv TEXT NOT NULL,
    auth_tag TEXT NOT NULL,
    masked_hint TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (provider_id) REFERENCES threat_intelligence_providers(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS api_health_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider_id TEXT NOT NULL,
    status TEXT NOT NULL,
    http_status INTEGER,
    response_time_ms INTEGER,
    error_message TEXT,
    checked_at TEXT NOT NULL,
    FOREIGN KEY (provider_id) REFERENCES threat_intelligence_providers(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    submitted_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    analyzed_domain TEXT NOT NULL,
    scan_options_json TEXT NOT NULL,
    url_structure_json TEXT NOT NULL,
    domain_analysis_json TEXT NOT NULL,
    website_behaviour_json TEXT NOT NULL,
    final_assessment_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS scanned_urls (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    submitted_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    scheme TEXT NOT NULL,
    hostname TEXT NOT NULL,
    registrable_domain TEXT NOT NULL,
    is_ip_literal INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS intelligence_results (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    threat_matches INTEGER NOT NULL DEFAULT 0,
    response_time_ms INTEGER,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL,
    error_message TEXT,
    queried_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS technical_indicators (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    layer TEXT NOT NULL,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    raw_weight REAL NOT NULL,
    weight_applied REAL NOT NULL,
    deduplicated INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    metadata_json TEXT,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS risk_assessments (
    investigation_id TEXT PRIMARY KEY,
    score INTEGER NOT NULL,
    classification TEXT NOT NULL,
    confidence TEXT NOT NULL,
    assessment_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS investigator_hypotheses (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    hypothesis_text TEXT NOT NULL,
    evaluation TEXT NOT NULL,
    supporting_ids_json TEXT NOT NULL,
    contradictory_ids_json TEXT NOT NULL,
    missing_evidence_json TEXT NOT NULL,
    guidance_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS investigation_hints (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    priority TEXT NOT NULL,
    rationale TEXT NOT NULL,
    next_steps_json TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'Draft',
    investigator_remarks TEXT NOT NULL DEFAULT '',
    approved_by TEXT,
    approved_at TEXT,
    generated_at TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    details_json TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS ti_cache (
    cache_key TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_investigations_created ON investigations(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_indicators_inv ON technical_indicators(investigation_id);
  CREATE INDEX IF NOT EXISTS idx_intel_inv ON intelligence_results(investigation_id);
  CREATE INDEX IF NOT EXISTS idx_health_provider ON api_health_checks(provider_id, checked_at DESC);
  CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at);
`);

// Safe migration for feed_stats column
const providerCols = db
  .prepare("PRAGMA table_info('threat_intelligence_providers')")
  .all() as Array<{ name: string }>;
if (!providerCols.some((c) => c.name === 'feed_stats')) {
  db.exec('ALTER TABLE threat_intelligence_providers ADD COLUMN feed_stats TEXT;');
}

// Safe migration for users.name column
const userCols = db.prepare("PRAGMA table_info('users')").all() as Array<{ name: string }>;
if (!userCols.some((c) => c.name === 'name')) {
  db.exec("ALTER TABLE users ADD COLUMN name TEXT NOT NULL DEFAULT 'Analyst';");
}

export function getOrCreateGuestUser(): {
  id: string;
  name: string;
  email: string;
  role: 'guest';
  created_at: string;
} {
  const existing = db
    .prepare("SELECT id, name, email, role, created_at FROM users WHERE id = 'USR-GUEST'")
    .get() as
    | { id: string; name: string; email: string; role: 'guest'; created_at: string }
    | undefined;
  if (existing) return existing;

  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO users (id, name, email, role, password_hash, created_at)
    VALUES ('USR-GUEST', 'Guest Analyst', 'guest@phishguard.local', 'guest', NULL, ?)
  `).run(now);
  return {
    id: 'USR-GUEST',
    name: 'Guest Analyst',
    email: 'guest@phishguard.local',
    role: 'guest',
    created_at: now,
  };
}

export interface ProviderMetaSeed {
  id: ProviderId;
  name: string;
  roleDescription: string;
  endpoint: string;
  keyEnvVar: string;
  requiresApiKey: boolean;
}

export const PROVIDER_CATALOG: ProviderMetaSeed[] = [
  {
    id: 'openphish',
    name: 'OpenPhish Live Feed',
    roleDescription: 'Real-time verified active phishing URL community intelligence feed (keyless)',
    endpoint: 'https://openphish.com/feed.txt',
    keyEnvVar: 'PUBLIC_KEYLESS_FEED',
    requiresApiKey: false,
  },
  {
    id: 'feodo_tracker',
    name: 'abuse.ch Feodo Tracker',
    roleDescription: 'Active malware C2 and botnet IP blocklist intelligence (keyless)',
    endpoint: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json',
    keyEnvVar: 'PUBLIC_KEYLESS_FEED',
    requiresApiKey: false,
  },
  {
    id: 'dns_rdap_intel',
    name: 'Google DoH & IANA RDAP',
    roleDescription: 'Live DNSSEC validation, authoritative DNS resolution, and registry RDAP lookup (keyless)',
    endpoint: 'https://dns.google/resolve',
    keyEnvVar: 'PUBLIC_KEYLESS_FEED',
    requiresApiKey: false,
  },
  {
    id: 'virustotal',
    name: 'VirusTotal API v3',
    roleDescription: 'Multi-engine URL, domain, and public IP reputation & malware/phishing telemetry',
    endpoint: 'https://www.virustotal.com/api/v3',
    keyEnvVar: 'VIRUSTOTAL_API_KEY',
    requiresApiKey: true,
  },
  {
    id: 'google_safe_browsing',
    name: 'Google Safe Browsing / Web Risk',
    roleDescription: 'Social engineering, malware, and unwanted software threat list matching',
    endpoint: 'https://safebrowsing.googleapis.com/v4/threatMatches:find',
    keyEnvVar: 'GOOGLE_SAFE_BROWSING_API_KEY',
    requiresApiKey: true,
  },
  {
    id: 'urlhaus',
    name: 'URLhaus (abuse.ch)',
    roleDescription: 'Dedicated malware-distribution URL and payload host intelligence',
    endpoint: 'https://urlhaus-api.abuse.ch/v1/url/',
    keyEnvVar: 'URLHAUS_AUTH_KEY',
    requiresApiKey: true,
  },
  {
    id: 'phishtank',
    name: 'PhishTank Verification API',
    roleDescription: 'Community-verified phishing submission lookup and verification timestamps',
    endpoint: 'https://checkurl.phishtank.com/checkurl/',
    keyEnvVar: 'PHISHTANK_APP_KEY',
    requiresApiKey: true,
  },
  {
    id: 'abuseipdb',
    name: 'AbuseIPDB API v2',
    roleDescription: 'Public IP infrastructure abuse confidence and ISP/ASN context',
    endpoint: 'https://api.abuseipdb.com/api/v2/check',
    keyEnvVar: 'ABUSEIPDB_API_KEY',
    requiresApiKey: true,
  },
];

const upsertProviderStmt = db.prepare(`
  INSERT INTO threat_intelligence_providers (id, name, role_description, endpoint, key_env_var, status, updated_at)
  VALUES (?, ?, ?, ?, ?, 'NOT CHECKED', ?)
  ON CONFLICT(id) DO UPDATE SET
    name = excluded.name,
    role_description = excluded.role_description,
    endpoint = excluded.endpoint,
    key_env_var = excluded.key_env_var
`);

const nowIso = new Date().toISOString();
for (const p of PROVIDER_CATALOG) {
  upsertProviderStmt.run(p.id, p.name, p.roleDescription, p.endpoint, p.keyEnvVar, nowIso);
}

export function encryptSecret(plaintext: string): {
  encryptedValue: string;
  iv: string;
  authTag: string;
  maskedHint: string;
} {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const trimmed = plaintext.trim();
  const maskedHint = trimmed.length <= 8
    ? `••••${trimmed.slice(-2)}`
    : `${trimmed.slice(0, 4)}••••${trimmed.slice(-4)}`;
  return {
    encryptedValue: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    maskedHint,
  };
}

export function decryptSecret(encryptedValue: string, ivB64: string, authTagB64: string): string {
  const iv = Buffer.from(ivB64, 'base64');
  const authTag = Buffer.from(authTagB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', MASTER_KEY, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(encryptedValue, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function resolveProviderApiKey(providerId: ProviderId): {
  key: string | null;
  source: 'env' | 'vault' | 'none';
  maskedHint: string | null;
} {
  const meta = PROVIDER_CATALOG.find((p) => p.id === providerId);
  if (!meta) return { key: null, source: 'none', maskedHint: null };

  const envVal = process.env[meta.keyEnvVar]?.trim();
  if (envVal && envVal.length > 0 && !envVal.startsWith('MY_')) {
    const maskedHint = envVal.length <= 8
      ? `••••${envVal.slice(-2)}`
      : `${envVal.slice(0, 4)}••••${envVal.slice(-4)}`;
    return { key: envVal, source: 'env', maskedHint };
  }

  const row = db
    .prepare('SELECT encrypted_value, iv, auth_tag, masked_hint FROM provider_secrets WHERE provider_id = ?')
    .get(providerId) as
    | { encrypted_value: string; iv: string; auth_tag: string; masked_hint: string }
    | undefined;

  if (!row) return { key: null, source: 'none', maskedHint: null };
  try {
    const key = decryptSecret(row.encrypted_value, row.iv, row.auth_tag);
    return { key, source: 'vault', maskedHint: row.masked_hint };
  } catch {
    return { key: null, source: 'none', maskedHint: null };
  }
}

export function saveProviderSecret(providerId: ProviderId, apiKey: string): string {
  const trimmed = apiKey.trim();
  const { encryptedValue, iv, authTag, maskedHint } = encryptSecret(trimmed);
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO provider_secrets (provider_id, encrypted_value, iv, auth_tag, masked_hint, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(provider_id) DO UPDATE SET
      encrypted_value = excluded.encrypted_value,
      iv = excluded.iv,
      auth_tag = excluded.auth_tag,
      masked_hint = excluded.masked_hint,
      updated_at = excluded.updated_at
  `).run(providerId, encryptedValue, iv, authTag, maskedHint, now);

  db.prepare(`
    UPDATE threat_intelligence_providers
    SET status = 'AVAILABLE', last_error = NULL, updated_at = ?
    WHERE id = ?
  `).run(now, providerId);

  return maskedHint;
}

export function deleteProviderSecret(providerId: ProviderId): void {
  db.prepare('DELETE FROM provider_secrets WHERE provider_id = ?').run(providerId);
  const resolved = resolveProviderApiKey(providerId);
  db.prepare(`
    UPDATE threat_intelligence_providers
    SET status = ?, last_error = NULL, updated_at = ?
    WHERE id = ?
  `).run(resolved.key ? 'AVAILABLE' : 'NOT CONFIGURED', new Date().toISOString(), providerId);
}

export function recordProviderHealth(params: {
  providerId: ProviderId;
  status: ProviderStatusLabel;
  httpStatus: number | null;
  responseTimeMs: number | null;
  errorMessage: string | null;
  quotaInfo?: string | null;
  feedStats?: string | null;
  incrementRequest?: boolean;
}): void {
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO api_health_checks (provider_id, status, http_status, response_time_ms, error_message, checked_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(
    params.providerId,
    params.status,
    params.httpStatus,
    params.responseTimeMs,
    params.errorMessage,
    now
  );

  const isSuccess = params.status === 'CONNECTED' || params.status === 'AVAILABLE';
  db.prepare(`
    UPDATE threat_intelligence_providers
    SET
      status = ?,
      last_successful_check = CASE WHEN ? = 1 THEN ? ELSE last_successful_check END,
      last_error = ?,
      requests_performed = requests_performed + ?,
      quota_info = COALESCE(?, quota_info),
      feed_stats = COALESCE(?, feed_stats),
      last_response_time_ms = COALESCE(?, last_response_time_ms),
      updated_at = ?
    WHERE id = ?
  `).run(
    params.status,
    isSuccess ? 1 : 0,
    now,
    params.errorMessage,
    params.incrementRequest ? 1 : 0,
    params.quotaInfo ?? null,
    params.feedStats ?? null,
    params.responseTimeMs,
    now,
    params.providerId
  );
}

export function logAuditEvent(
  actor: string,
  action: string,
  resourceType: string,
  resourceId: string,
  details?: Record<string, unknown>
): void {
  db.prepare(`
    INSERT INTO audit_events (actor, action, resource_type, resource_id, details_json, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(actor, action, resourceType, resourceId, details ? JSON.stringify(details) : null, new Date().toISOString());
}
