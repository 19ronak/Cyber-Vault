import crypto from 'node:crypto';
import pg from 'pg';
import { config, getDatabaseRuntimeConfig, type DatabaseRuntimeConfig } from '../config.ts';
import {
  computeEvidenceCounts,
  computeRiskLevelFromScore,
  normalizeStoredRiskLevel,
} from '../services/scoring.ts';
import { buildPlainExplanation } from '../services/explanationEngine.ts';
import { runMigrations } from './migrate.ts';
import type {
  AppNotification,
  AppSettings,
  AuthUser,
  DashboardStats,
  FinalAssessment,
  FindingConfidence,
  FindingSeverity,
  LoginActivityRecord,
  NotificationCategory,
  RiskLevel,
  ScanFinding,
  ScanModule,
  ScanRecord,
  ScanStatus,
  ThreatIntelResult,
  ThreatIntelSummary,
  UserSessionInfo,
} from '../../src/types/security.ts';

const { Pool } = pg;

export type QueryExecutor = pg.Pool | pg.PoolClient;

export class DatabaseNotConfiguredError extends Error {
  public readonly statusCode = 503;
  constructor(
    message = 'PostgreSQL database is not configured. Set DATABASE_URL to connect to Supabase PostgreSQL.'
  ) {
    super(message);
    this.name = 'DatabaseNotConfiguredError';
  }
}

let poolInstance: pg.Pool | null = null;
let initializedFlag = false;

function toIso(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'string') return value;
  return new Date().toISOString();
}

function toNullableIso(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null;
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

function toBool(value: unknown, fallback = false): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  if (typeof value === 'string') {
    const low = value.toLowerCase();
    if (low === 'true' || low === 't' || low === '1') return true;
    if (low === 'false' || low === 'f' || low === '0') return false;
  }
  return fallback;
}

function isLocalhostDatabaseUrl(connectionString: string): boolean {
  try {
    const parsed = new URL(connectionString);
    const host = parsed.hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1';
  } catch {
    return false;
  }
}

function resolveSslConfig(
  connectionString: string,
  dbCfg: DatabaseRuntimeConfig
): pg.PoolConfig['ssl'] {
  const explicitlyDisabled = dbCfg.ssl === false;
  if (explicitlyDisabled) return false;

  const isLocal = isLocalhostDatabaseUrl(connectionString);
  const urlRequiresSsl = /sslmode=(require|verify-ca|verify-full)/i.test(connectionString);
  const shouldUseSsl = dbCfg.ssl === true || urlRequiresSsl || !isLocal;
  if (!shouldUseSsl) return false;

  if (dbCfg.sslCa) {
    return {
      ca: dbCfg.sslCa,
      rejectUnauthorized: dbCfg.sslRejectUnauthorized ?? true,
    };
  }

  return {
    rejectUnauthorized: dbCfg.sslRejectUnauthorized ?? false,
  };
}

export function isDatabaseConfigured(): boolean {
  return Boolean(getDatabaseRuntimeConfig().url);
}

export function createDatabasePool(overrideConnectionString?: string): pg.Pool {
  const dbCfg = getDatabaseRuntimeConfig();
  const connectionString = (overrideConnectionString ?? dbCfg.url).trim();
  if (!connectionString) {
    throw new DatabaseNotConfiguredError();
  }

  // Strip sslmode param when managing SSL explicitly via pg ssl option to prevent
  // pg-connection-string from overriding rejectUnauthorized/ca settings.
  let normalizedUrl = connectionString;
  try {
    const u = new URL(connectionString);
    if (u.searchParams.has('sslmode')) {
      u.searchParams.delete('sslmode');
      normalizedUrl = u.toString();
    }
  } catch {
    // Pass raw URL if non-standard URI format
  }

  const pool = new Pool({
    connectionString: normalizedUrl,
    ssl: resolveSslConfig(connectionString, dbCfg),
    max: dbCfg.poolMax,
    idleTimeoutMillis: dbCfg.idleTimeoutMs,
    connectionTimeoutMillis: dbCfg.connectionTimeoutMs,
  });

  pool.on('error', (err) => {
    console.error('[CyberVault PostgreSQL] Unexpected idle client error:', err.message);
  });

  return pool;
}

export function getDb(): pg.Pool {
  if (poolInstance) {
    return poolInstance;
  }
  poolInstance = createDatabasePool();
  return poolInstance;
}

export async function initializeDatabase(): Promise<{
  applied: string[];
  skipped: string[];
}> {
  const pool = getDb();
  // Verify live TCP/TLS connectivity before running schema migrations
  await pool.query('SELECT 1');
  const result = await runMigrations(pool, { seedDefaultSettings: true });
  initializedFlag = true;
  return result;
}

export function isDatabaseInitialized(): boolean {
  return initializedFlag;
}

export async function checkDatabaseHealth(): Promise<{
  configured: boolean;
  connected: boolean;
  error?: string;
}> {
  if (!poolInstance && !isDatabaseConfigured()) {
    return {
      configured: false,
      connected: false,
      error: 'DATABASE_URL is not configured.',
    };
  }
  try {
    const pool = getDb();
    await pool.query('SELECT 1');
    return { configured: true, connected: true };
  } catch (err) {
    return {
      configured: true,
      connected: false,
      error: (err as Error).message,
    };
  }
}

export async function closeDatabase(): Promise<void> {
  if (!poolInstance) return;
  const current = poolInstance;
  poolInstance = null;
  initializedFlag = false;
  await current.end();
}

export async function resetDbForTests(pool: pg.Pool): Promise<void> {
  await runMigrations(pool, { seedDefaultSettings: true });
  poolInstance = pool;
  initializedFlag = true;
}

export async function closeDbForTests(): Promise<void> {
  await closeDatabase();
}

export async function withTransaction<T>(
  fn: (client: pg.PoolClient) => Promise<T>,
  pool: pg.Pool = getDb()
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Preserve original error
    }
    throw err;
  } finally {
    client.release();
  }
}

// ==================== USER & AUTH QUERIES ====================

export interface DbUserRow {
  id: string;
  fullName: string;
  email: string;
  pendingEmail: string | null;
  passwordHash: string;
  emailVerified: boolean;
  emailVerifiedAt: string | null;
  loginNotificationsEnabled: boolean;
  status: 'active' | 'deleted';
  createdAt: string;
  updatedAt: string;
}

function rowToDbUser(r: Record<string, unknown>): DbUserRow {
  return {
    id: String(r.id),
    fullName: String(r.full_name),
    email: String(r.email),
    pendingEmail: r.pending_email ? String(r.pending_email) : null,
    passwordHash: String(r.password_hash),
    emailVerified: toBool(r.email_verified, false),
    emailVerifiedAt: toNullableIso(r.email_verified_at),
    loginNotificationsEnabled: toBool(r.login_notifications_enabled, true),
    status: String(r.status) === 'deleted' ? 'deleted' : 'active',
    createdAt: toIso(r.created_at),
    updatedAt: toIso(r.updated_at),
  };
}

export function toPublicUser(u: DbUserRow): AuthUser {
  return {
    id: u.id,
    fullName: u.fullName,
    email: u.email,
    pendingEmail: u.pendingEmail,
    emailVerified: u.emailVerified,
    emailVerifiedAt: u.emailVerifiedAt,
    loginNotificationsEnabled: u.loginNotificationsEnabled,
    createdAt: u.createdAt,
  };
}

export async function findUserByEmail(
  email: string,
  db: QueryExecutor = getDb()
): Promise<DbUserRow | null> {
  const res = await db.query(
    `SELECT * FROM users WHERE email = $1 AND status = 'active' LIMIT 1`,
    [email.toLowerCase().trim()]
  );
  return res.rows[0] ? rowToDbUser(res.rows[0] as Record<string, unknown>) : null;
}

export async function findUserById(
  userId: string,
  db: QueryExecutor = getDb()
): Promise<DbUserRow | null> {
  const res = await db.query(
    `SELECT * FROM users WHERE id = $1 AND status = 'active' LIMIT 1`,
    [userId]
  );
  return res.rows[0] ? rowToDbUser(res.rows[0] as Record<string, unknown>) : null;
}

export async function createPendingUserWithVerification(
  params: {
    userId: string;
    fullName: string;
    email: string;
    passwordHash: string;
    verificationId: string;
    codeHash: string;
    tokenHash: string;
    expiresAt: string;
    now: string;
  },
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    await client.query(
      `INSERT INTO users (
        id, full_name, email, password_hash, email_verified,
        login_notifications_enabled, status, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, FALSE, TRUE, 'active', $5, $6)`,
      [
        params.userId,
        params.fullName,
        params.email,
        params.passwordHash,
        params.now,
        params.now,
      ]
    );

    await client.query(
      `INSERT INTO verification_tokens (
        id, user_id, target_email, purpose, code_hash, token_hash,
        attempts, max_attempts, expires_at, created_at
      ) VALUES ($1, $2, $3, 'register', $4, $5, 0, 5, $6, $7)`,
      [
        params.verificationId,
        params.userId,
        params.email,
        params.codeHash,
        params.tokenHash,
        params.expiresAt,
        params.now,
      ]
    );
  }, pool);
}

export async function updateUserPasswordHash(
  userId: string,
  newPasswordHash: string,
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query(
    'UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3',
    [newPasswordHash, new Date().toISOString(), userId]
  );
}

export async function replaceUnverifiedUserRegistration(
  params: {
    userId: string;
    fullName: string;
    passwordHash: string;
    verificationId: string;
    targetEmail: string;
    codeHash: string;
    tokenHash: string;
    expiresAt: string;
    now: string;
  },
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    await client.query(
      `UPDATE users SET full_name = $1, password_hash = $2, updated_at = $3
       WHERE id = $4 AND email_verified = FALSE AND status = 'active'`,
      [params.fullName, params.passwordHash, params.now, params.userId]
    );

    await client.query(
      `UPDATE verification_tokens SET consumed_at = $1
       WHERE user_id = $2 AND purpose = 'register' AND consumed_at IS NULL`,
      [params.now, params.userId]
    );

    await client.query(
      `INSERT INTO verification_tokens (
        id, user_id, target_email, purpose, code_hash, token_hash,
        attempts, max_attempts, expires_at, created_at
      ) VALUES ($1, $2, $3, 'register', $4, $5, 0, 5, $6, $7)`,
      [
        params.verificationId,
        params.userId,
        params.targetEmail,
        params.codeHash,
        params.tokenHash,
        params.expiresAt,
        params.now,
      ]
    );
  }, pool);
}

export async function issueVerificationToken(
  params: {
    id: string;
    userId: string;
    targetEmail: string;
    purpose: 'register' | 'email_change';
    codeHash: string;
    tokenHash: string;
    expiresAt: string;
    now: string;
    setPendingEmail?: boolean;
  },
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    if (params.setPendingEmail) {
      await client.query(
        'UPDATE users SET pending_email = $1, updated_at = $2 WHERE id = $3',
        [params.targetEmail, params.now, params.userId]
      );
    }

    await client.query(
      `UPDATE verification_tokens SET consumed_at = $1
       WHERE user_id = $2 AND purpose = $3 AND consumed_at IS NULL`,
      [params.now, params.userId, params.purpose]
    );

    await client.query(
      `INSERT INTO verification_tokens (
        id, user_id, target_email, purpose, code_hash, token_hash,
        attempts, max_attempts, expires_at, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, 0, 5, $7, $8)`,
      [
        params.id,
        params.userId,
        params.targetEmail,
        params.purpose,
        params.codeHash,
        params.tokenHash,
        params.expiresAt,
        params.now,
      ]
    );
  }, pool);
}

function normalizeVerificationRow(row: Record<string, unknown>): Record<string, unknown> {
  return {
    ...row,
    expires_at: toIso(row.expires_at),
    created_at: toIso(row.created_at),
    consumed_at: toNullableIso(row.consumed_at),
  };
}

export async function getLatestActiveVerificationToken(
  userId: string,
  purpose: 'register' | 'email_change',
  db: QueryExecutor = getDb()
): Promise<Record<string, unknown> | null> {
  const res = await db.query(
    `SELECT * FROM verification_tokens
     WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL
     ORDER BY created_at DESC LIMIT 1`,
    [userId, purpose]
  );
  return res.rows[0] ? normalizeVerificationRow(res.rows[0] as Record<string, unknown>) : null;
}

export async function findVerificationByTokenHash(
  tokenHash: string,
  db: QueryExecutor = getDb()
): Promise<Record<string, unknown> | null> {
  const res = await db.query(
    `SELECT * FROM verification_tokens
     WHERE token_hash = $1 AND consumed_at IS NULL
     ORDER BY created_at DESC LIMIT 1`,
    [tokenHash]
  );
  return res.rows[0] ? normalizeVerificationRow(res.rows[0] as Record<string, unknown>) : null;
}

export async function incrementVerificationAttempt(
  id: string,
  invalidate: boolean,
  db: QueryExecutor = getDb()
): Promise<void> {
  if (invalidate) {
    await db.query(
      'UPDATE verification_tokens SET attempts = attempts + 1, consumed_at = $1 WHERE id = $2',
      [new Date().toISOString(), id]
    );
  } else {
    await db.query(
      'UPDATE verification_tokens SET attempts = attempts + 1 WHERE id = $1',
      [id]
    );
  }
}

export async function completeEmailVerification(
  params: {
    tokenId: string;
    userId: string;
    purpose: 'register' | 'email_change';
    targetEmail: string;
    now: string;
  },
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    await client.query(
      'UPDATE verification_tokens SET consumed_at = $1 WHERE id = $2',
      [params.now, params.tokenId]
    );
    if (params.purpose === 'email_change') {
      await client.query(
        `UPDATE users SET email = $1, pending_email = NULL, email_verified = TRUE, email_verified_at = $2, updated_at = $3
         WHERE id = $4`,
        [params.targetEmail, params.now, params.now, params.userId]
      );
    } else {
      await client.query(
        `UPDATE users SET email_verified = TRUE, email_verified_at = $1, updated_at = $2
         WHERE id = $3`,
        [params.now, params.now, params.userId]
      );
    }
  }, pool);
}

// ==================== SESSIONS & BRUTE FORCE ====================

export async function createSession(
  params: {
    id: string;
    userId: string;
    tokenHash: string;
    csrfToken: string;
    userAgent: string;
    ipAddress: string;
    deviceLabel: string;
    rememberMe: boolean;
    expiresAt: string;
    now: string;
  },
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query(
    `INSERT INTO sessions (
      id, user_id, token_hash, csrf_token, user_agent, ip_address,
      device_label, remember_me, expires_at, last_seen_at, created_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
    [
      params.id,
      params.userId,
      params.tokenHash,
      params.csrfToken,
      params.userAgent,
      params.ipAddress,
      params.deviceLabel,
      params.rememberMe,
      params.expiresAt,
      params.now,
      params.now,
    ]
  );
}

export async function findValidSessionByTokenHash(
  tokenHash: string,
  db: QueryExecutor = getDb()
): Promise<{
  sessionId: string;
  userId: string;
  csrfToken: string;
  rememberMe: boolean;
  expiresAt: string;
  user: DbUserRow;
} | null> {
  const now = new Date().toISOString();
  const res = await db.query(
    `SELECT s.id AS session_id, s.user_id, s.csrf_token, s.remember_me, s.expires_at,
            u.id, u.full_name, u.email, u.pending_email, u.password_hash,
            u.email_verified, u.email_verified_at, u.login_notifications_enabled,
            u.status, u.created_at, u.updated_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > $2 AND u.status = 'active'
     LIMIT 1`,
    [tokenHash, now]
  );

  const row = res.rows[0] as Record<string, unknown> | undefined;
  if (!row) return null;
  return {
    sessionId: String(row.session_id),
    userId: String(row.user_id),
    csrfToken: String(row.csrf_token),
    rememberMe: toBool(row.remember_me, false),
    expiresAt: toIso(row.expires_at),
    user: rowToDbUser(row),
  };
}

export async function touchSession(
  sessionId: string,
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query('UPDATE sessions SET last_seen_at = $1 WHERE id = $2', [
    new Date().toISOString(),
    sessionId,
  ]);
}

export async function revokeSessionById(
  sessionId: string,
  userId: string,
  db: QueryExecutor = getDb()
): Promise<boolean> {
  const res = await db.query(
    'UPDATE sessions SET revoked_at = $1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL',
    [new Date().toISOString(), sessionId, userId]
  );
  return Number(res.rowCount || 0) > 0;
}

export async function revokeOtherSessions(
  userId: string,
  keepSessionId: string,
  db: QueryExecutor = getDb()
): Promise<number> {
  const res = await db.query(
    'UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND id != $3 AND revoked_at IS NULL',
    [new Date().toISOString(), userId, keepSessionId]
  );
  return Number(res.rowCount || 0);
}

export async function revokeAllUserSessions(
  userId: string,
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query(
    'UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL',
    [new Date().toISOString(), userId]
  );
}

export async function listUserSessions(
  userId: string,
  currentSessionId: string,
  db: QueryExecutor = getDb()
): Promise<UserSessionInfo[]> {
  const now = new Date().toISOString();
  const res = await db.query(
    `SELECT id, device_label, ip_address, remember_me, last_seen_at, expires_at, created_at
     FROM sessions
     WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
     ORDER BY last_seen_at DESC`,
    [userId, now]
  );

  return (res.rows as Array<Record<string, unknown>>).map((r) => ({
    id: String(r.id),
    deviceLabel: String(r.device_label),
    ipAddress: String(r.ip_address),
    rememberMe: toBool(r.remember_me, false),
    current: String(r.id) === currentSessionId,
    lastSeenAt: toIso(r.last_seen_at),
    expiresAt: toIso(r.expires_at),
    createdAt: toIso(r.created_at),
  }));
}

export async function getLoginAttemptStatus(
  key: string,
  db: QueryExecutor = getDb()
): Promise<{ locked: boolean; lockedUntil: string | null; failures: number }> {
  const res = await db.query(
    'SELECT failures, locked_until FROM login_attempts WHERE key = $1 LIMIT 1',
    [key]
  );
  const row = res.rows[0] as { failures: number; locked_until: Date | string | null } | undefined;
  if (!row) return { locked: false, lockedUntil: null, failures: 0 };
  const lockedUntil = toNullableIso(row.locked_until);
  if (lockedUntil && lockedUntil > new Date().toISOString()) {
    return { locked: true, lockedUntil, failures: Number(row.failures) };
  }
  return { locked: false, lockedUntil: null, failures: Number(row.failures) };
}

export async function recordLoginFailure(
  key: string,
  maxFailures = 5,
  lockMinutes = 15,
  db: QueryExecutor = getDb()
): Promise<void> {
  const now = new Date().toISOString();
  const existingRes = await db.query(
    'SELECT failures, locked_until FROM login_attempts WHERE key = $1 LIMIT 1',
    [key]
  );
  const existing = existingRes.rows[0] as
    | { failures: number; locked_until: Date | string | null }
    | undefined;

  const failures = existing ? Number(existing.failures) + 1 : 1;
  const lockedUntil =
    failures >= maxFailures
      ? new Date(Date.now() + lockMinutes * 60_000).toISOString()
      : null;

  await db.query(
    `INSERT INTO login_attempts (key, failures, locked_until, last_attempt_at)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (key) DO UPDATE SET
       failures = EXCLUDED.failures,
       locked_until = EXCLUDED.locked_until,
       last_attempt_at = EXCLUDED.last_attempt_at`,
    [key, failures, lockedUntil, now]
  );
}

export async function clearLoginFailures(
  key: string,
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query('DELETE FROM login_attempts WHERE key = $1', [key]);
}

export async function recordLoginActivity(
  params: {
    userId: string;
    email: string;
    ipAddress: string;
    userAgent: string;
    deviceLabel: string;
    locationSummary: string;
    status: string;
    emailNotificationStatus: string;
    now: string;
  },
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query(
    `INSERT INTO login_activity (
      id, user_id, email, ip_address, user_agent, device_label,
      location_summary, status, email_notification_status, created_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
    [
      `lga_${crypto.randomUUID().slice(0, 12)}`,
      params.userId,
      params.email,
      params.ipAddress,
      params.userAgent,
      params.deviceLabel,
      params.locationSummary,
      params.status,
      params.emailNotificationStatus,
      params.now,
    ]
  );
}

export async function wasRecentLoginEmailSent(
  userId: string,
  ipAddress: string,
  deviceLabel: string,
  withinMinutes = 15,
  db: QueryExecutor = getDb()
): Promise<boolean> {
  const cutoff = new Date(Date.now() - withinMinutes * 60_000).toISOString();
  const res = await db.query(
    `SELECT id FROM login_activity
     WHERE user_id = $1 AND ip_address = $2 AND device_label = $3
       AND status = 'success' AND email_notification_status = 'sent'
       AND created_at > $4
     LIMIT 1`,
    [userId, ipAddress, deviceLabel, cutoff]
  );
  return res.rows.length > 0;
}

export async function listLoginActivity(
  userId: string,
  limit = 20,
  db: QueryExecutor = getDb()
): Promise<LoginActivityRecord[]> {
  const res = await db.query(
    `SELECT id, email, ip_address, device_label, location_summary,
            status, email_notification_status, created_at
     FROM login_activity
     WHERE user_id = $1
     ORDER BY created_at DESC LIMIT $2`,
    [userId, limit]
  );

  return (res.rows as Array<Record<string, unknown>>).map((r) => ({
    id: String(r.id),
    email: String(r.email),
    ipAddress: String(r.ip_address),
    deviceLabel: String(r.device_label),
    locationSummary: String(r.location_summary),
    status: String(r.status),
    emailNotificationStatus: String(r.email_notification_status),
    createdAt: toIso(r.created_at),
  }));
}

// ==================== PASSWORD CHANGE & OTP RECOVERY ====================

export async function changeUserPasswordTransaction(
  params: {
    userId: string;
    newPasswordHash: string;
    currentSessionId: string;
    newSessionTokenHash: string;
    newCsrfToken: string;
    now: string;
  },
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    await client.query(
      'UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3',
      [params.newPasswordHash, params.now, params.userId]
    );
    await client.query(
      'UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND id != $3 AND revoked_at IS NULL',
      [params.now, params.userId, params.currentSessionId]
    );
    await client.query(
      'UPDATE sessions SET token_hash = $1, csrf_token = $2, last_seen_at = $3 WHERE id = $4 AND user_id = $5',
      [
        params.newSessionTokenHash,
        params.newCsrfToken,
        params.now,
        params.currentSessionId,
        params.userId,
      ]
    );
  }, pool);
}

export async function getLatestPasswordResetOtp(
  userId: string,
  db: QueryExecutor = getDb()
): Promise<Record<string, unknown> | null> {
  const res = await db.query(
    `SELECT * FROM password_reset_otps
     WHERE user_id = $1 AND consumed_at IS NULL
     ORDER BY created_at DESC LIMIT 1`,
    [userId]
  );
  const row = res.rows[0] as Record<string, unknown> | undefined;
  if (!row) return null;
  return {
    ...row,
    expires_at: toIso(row.expires_at),
    created_at: toIso(row.created_at),
    verified_at: toNullableIso(row.verified_at),
    consumed_at: toNullableIso(row.consumed_at),
  };
}

export async function issuePasswordResetOtp(
  params: {
    id: string;
    userId: string;
    otpHash: string;
    expiresAt: string;
    now: string;
  },
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    await client.query(
      `UPDATE password_reset_otps SET consumed_at = $1
       WHERE user_id = $2 AND consumed_at IS NULL`,
      [params.now, params.userId]
    );

    await client.query(
      `INSERT INTO password_reset_otps (
        id, user_id, otp_hash, attempts, max_attempts, expires_at, created_at
      ) VALUES ($1, $2, $3, 0, 5, $4, $5)`,
      [params.id, params.userId, params.otpHash, params.expiresAt, params.now]
    );
  }, pool);
}

export async function incrementResetOtpAttempt(
  id: string,
  invalidate: boolean,
  db: QueryExecutor = getDb()
): Promise<void> {
  if (invalidate) {
    await db.query(
      'UPDATE password_reset_otps SET attempts = attempts + 1, consumed_at = $1 WHERE id = $2',
      [new Date().toISOString(), id]
    );
  } else {
    await db.query(
      'UPDATE password_reset_otps SET attempts = attempts + 1 WHERE id = $1',
      [id]
    );
  }
}

export async function markResetOtpVerified(
  id: string,
  resetGrantHash: string,
  now: string,
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query(
    'UPDATE password_reset_otps SET verified_at = $1, reset_grant_hash = $2 WHERE id = $3',
    [now, resetGrantHash, id]
  );
}

export async function completePasswordResetTransaction(
  params: {
    otpId: string;
    userId: string;
    newPasswordHash: string;
    now: string;
  },
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    await client.query(
      'UPDATE password_reset_otps SET consumed_at = $1 WHERE id = $2',
      [params.now, params.otpId]
    );

    await client.query(
      'UPDATE users SET password_hash = $1, updated_at = $2 WHERE id = $3',
      [params.newPasswordHash, params.now, params.userId]
    );

    await client.query(
      'UPDATE sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL',
      [params.now, params.userId]
    );
  }, pool);
}

export async function updateUserProfile(
  userId: string,
  patch: { fullName?: string; loginNotificationsEnabled?: boolean },
  db: QueryExecutor = getDb()
): Promise<DbUserRow | null> {
  const now = new Date().toISOString();
  if (typeof patch.fullName === 'string' && patch.fullName.trim()) {
    await db.query(
      'UPDATE users SET full_name = $1, updated_at = $2 WHERE id = $3',
      [patch.fullName.trim(), now, userId]
    );
  }
  if (typeof patch.loginNotificationsEnabled === 'boolean') {
    await db.query(
      'UPDATE users SET login_notifications_enabled = $1, updated_at = $2 WHERE id = $3',
      [patch.loginNotificationsEnabled, now, userId]
    );
  }
  return findUserById(userId, db);
}

export async function deleteUserAccountTransaction(
  userId: string,
  pool: pg.Pool = getDb()
): Promise<void> {
  await withTransaction(async (client) => {
    await client.query('DELETE FROM scans WHERE user_id = $1', [userId]);
    await client.query('DELETE FROM notifications WHERE user_id = $1', [userId]);
    await client.query('DELETE FROM user_settings WHERE user_id = $1', [userId]);
    await client.query('DELETE FROM sessions WHERE user_id = $1', [userId]);
    await client.query('DELETE FROM verification_tokens WHERE user_id = $1', [userId]);
    await client.query('DELETE FROM password_reset_otps WHERE user_id = $1', [userId]);
    await client.query('DELETE FROM login_activity WHERE user_id = $1', [userId]);
    await client.query('DELETE FROM users WHERE id = $1', [userId]);
  }, pool);
}

// ==================== NOTIFICATIONS ====================

export async function createNotification(
  params: {
    userId: string;
    title: string;
    message: string;
    severity: AppNotification['severity'];
    category: NotificationCategory;
    scanId?: string;
    module?: ScanModule;
    linkPath?: string;
    createdAt?: string;
  },
  db: QueryExecutor = getDb()
): Promise<AppNotification> {
  const id = `notif_${crypto.randomUUID()}`;
  const createdAt = params.createdAt || new Date().toISOString();
  await db.query(
    `INSERT INTO notifications (
      id, user_id, title, message, severity, category,
      scan_id, module, link_path, read, dismissed, created_at
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE, FALSE, $10)`,
    [
      id,
      params.userId,
      params.title,
      params.message,
      params.severity,
      params.category,
      params.scanId || null,
      params.module || null,
      params.linkPath || null,
      createdAt,
    ]
  );
  return {
    id,
    title: params.title,
    message: params.message,
    severity: params.severity,
    category: params.category,
    scanId: params.scanId,
    module: params.module,
    linkPath: params.linkPath,
    read: false,
    createdAt,
  };
}

export async function listNotifications(
  userId: string,
  db: QueryExecutor = getDb()
): Promise<AppNotification[]> {
  const res = await db.query(
    `SELECT * FROM notifications
     WHERE user_id = $1 AND dismissed = FALSE
     ORDER BY created_at DESC LIMIT 40`,
    [userId]
  );

  return (res.rows as Array<Record<string, unknown>>).map((r) => ({
    id: String(r.id),
    title: String(r.title),
    message: String(r.message),
    severity: String(r.severity) as AppNotification['severity'],
    category: (r.category ? String(r.category) : 'file') as NotificationCategory,
    scanId: r.scan_id ? String(r.scan_id) : undefined,
    module: r.module ? (String(r.module) as ScanModule) : undefined,
    linkPath: r.link_path ? String(r.link_path) : undefined,
    read: toBool(r.read, false),
    createdAt: toIso(r.created_at),
  }));
}

export async function markNotificationRead(
  notificationId: string,
  userId: string,
  db: QueryExecutor = getDb()
): Promise<boolean> {
  const res = await db.query(
    'UPDATE notifications SET read = TRUE WHERE id = $1 AND user_id = $2',
    [notificationId, userId]
  );
  return Number(res.rowCount || 0) > 0;
}

export async function dismissNotification(
  notificationId: string,
  userId: string,
  db: QueryExecutor = getDb()
): Promise<boolean> {
  const res = await db.query(
    'UPDATE notifications SET dismissed = TRUE, read = TRUE WHERE id = $1 AND user_id = $2',
    [notificationId, userId]
  );
  return Number(res.rowCount || 0) > 0;
}

export async function markAllNotificationsRead(
  userId: string,
  db: QueryExecutor = getDb()
): Promise<void> {
  await db.query(
    'UPDATE notifications SET read = TRUE WHERE user_id = $1 AND dismissed = FALSE',
    [userId]
  );
}

// ==================== SCANS & USER DATA ISOLATION ====================

function deriveLegacyAssessment(
  riskLevel: RiskLevel,
  malwareDetected: boolean
): FinalAssessment {
  if (malwareDetected) return 'Malicious';
  if (riskLevel === 'Inconclusive') return 'Inconclusive';
  if (riskLevel === 'Minimal Risk' || riskLevel === 'No Suspicious Indicators Found') return 'Clean';
  return 'Suspicious';
}

function rowToScanRecord(row: Record<string, unknown>, findings: ScanFinding[]): ScanRecord {
  const module = row.module as ScanModule;
  const details = JSON.parse(String(row.details_json || '{}'));
  const limitations = JSON.parse(String(row.limitations_json || '[]')) as string[];
  const riskLevel = normalizeStoredRiskLevel(String(row.risk_level || ''));
  const malwareDetected = toBool(row.malware_detected, false);
  const rawAssessment = row.final_assessment ? String(row.final_assessment) : '';
  const validAssessments: FinalAssessment[] = [
    'Clean',
    'Suspicious',
    'Malicious',
    'Inconclusive',
    'Unsupported',
  ];
  const finalAssessment = validAssessments.includes(rawAssessment as FinalAssessment)
    ? (rawAssessment as FinalAssessment)
    : deriveLegacyAssessment(riskLevel, malwareDetected);
  const threatIntel = JSON.parse(String(row.threat_intel_json || '[]')) as ThreatIntelResult[];
  let engineVersions: Record<string, string> | undefined;
  if (row.engine_versions_json) {
    try {
      const parsed = JSON.parse(String(row.engine_versions_json));
      if (parsed && typeof parsed === 'object') {
        engineVersions = parsed as Record<string, string>;
      }
    } catch {
      engineVersions = undefined;
    }
  }

  let scoringNotes: string[] | undefined;
  if (row.scoring_notes_json) {
    try {
      const parsed = JSON.parse(String(row.scoring_notes_json));
      if (Array.isArray(parsed) && parsed.length > 0) {
        scoringNotes = parsed.map(String);
      }
    } catch {
      scoringNotes = undefined;
    }
  }

  let plainExplanation;
  if (row.plain_explanation_json) {
    try {
      const parsed = JSON.parse(String(row.plain_explanation_json));
      if (parsed && typeof parsed === 'object' && Array.isArray(parsed.items)) {
        plainExplanation = parsed;
      }
    } catch {
      plainExplanation = undefined;
    }
  }

  const record: ScanRecord = {
    id: String(row.id),
    userId: row.user_id ? String(row.user_id) : undefined,
    module,
    scanStatus: String(row.scan_status || 'completed') as ScanStatus,
    limitations: limitations.length > 0 ? limitations : undefined,
    target: String(row.target),
    targetSecondary: String(row.target_secondary),
    riskLevel,
    finalAssessment,
    riskScore: Number(row.risk_score),
    summary: String(row.summary),
    createdAt: toIso(row.created_at),
    durationMs: Number(row.duration_ms),
    evidenceCounts: computeEvidenceCounts(findings, threatIntel),
    engineVersions,
    contextualAssessment: row.contextual_assessment ? String(row.contextual_assessment) : undefined,
    scoringNotes,
    plainExplanation,
    stages: JSON.parse(String(row.stages_json || '[]')),
    threatIntel,
    findings,
    ...(module === 'file' ? { fileDetails: details } : { urlDetails: details }),
  };

  if (!record.plainExplanation) {
    record.plainExplanation = buildPlainExplanation(record);
  }
  return record;
}

function mapFindingRow(r: Record<string, unknown>): ScanFinding {
  return {
    id: String(r.id),
    name: String(r.name),
    severity: String(r.severity) as FindingSeverity,
    category: String(r.category),
    confidence: String(r.confidence || 'medium') as FindingConfidence,
    riskContribution: Number(r.risk_contribution || 0),
    explanation: String(r.explanation),
    evidence: String(r.evidence),
    whyItMatters: String(r.why_it_matters),
    recommendedAction: String(r.recommended_action),
    detectionSource: r.detection_source ? String(r.detection_source) : undefined,
    matchedSnippet: r.matched_snippet ? String(r.matched_snippet) : undefined,
    sourceLocation: r.source_location ? String(r.source_location) : undefined,
    mitigatingContext: r.mitigating_context ? String(r.mitigating_context) : undefined,
  };
}

async function getFindingsForScan(
  db: QueryExecutor,
  scanId: string
): Promise<ScanFinding[]> {
  const res = await db.query(
    `SELECT id, name, severity, category, confidence, risk_contribution,
            explanation, evidence, why_it_matters, recommended_action,
            detection_source, matched_snippet, source_location, mitigating_context
     FROM scan_findings WHERE scan_id = $1 ORDER BY seq ASC`,
    [scanId]
  );
  return (res.rows as Array<Record<string, unknown>>).map(mapFindingRow);
}

async function getFindingsByScanIds(
  db: QueryExecutor,
  scanIds: string[]
): Promise<Map<string, ScanFinding[]>> {
  const grouped = new Map<string, ScanFinding[]>();
  if (scanIds.length === 0) return grouped;
  const res = await db.query(
    `SELECT scan_id, id, name, severity, category, confidence, risk_contribution,
            explanation, evidence, why_it_matters, recommended_action,
            detection_source, matched_snippet, source_location, mitigating_context
     FROM scan_findings
     WHERE scan_id = ANY($1::text[])
     ORDER BY seq ASC`,
    [scanIds]
  );
  for (const row of res.rows as Array<Record<string, unknown>>) {
    const sid = String(row.scan_id);
    const list = grouped.get(sid) || [];
    list.push(mapFindingRow(row));
    grouped.set(sid, list);
  }
  return grouped;
}

export async function saveScanRecord(
  record: ScanRecord,
  userId: string,
  pool: pg.Pool = getDb()
): Promise<ScanRecord> {
  const details =
    record.module === 'file' ? record.fileDetails || {} : record.urlDetails || {};
  const fileCategory =
    record.module === 'file' ? record.fileDetails?.fileCategory || 'Unknown' : null;
  const malwareConfirmed =
    record.module === 'file' &&
    Boolean(
      record.fileDetails?.malwareInspection?.malwareConfirmed ||
        record.finalAssessment === 'Malicious'
    );
  const contentAnalysisStatus =
    record.module === 'file'
      ? record.fileDetails?.contentAnalysis?.extractionStatus || null
      : null;
  const normalizedRiskLevel = normalizeStoredRiskLevel(record.riskLevel);
  const finalAssessment: FinalAssessment =
    record.finalAssessment || deriveLegacyAssessment(normalizedRiskLevel, malwareConfirmed);
  const evidenceCounts =
    record.evidenceCounts || computeEvidenceCounts(record.findings, record.threatIntel);

  const savedRecord: ScanRecord = {
    ...record,
    riskLevel: normalizedRiskLevel,
    finalAssessment,
    evidenceCounts,
    userId,
  };

  await withTransaction(async (client) => {
    const plainExplanation = savedRecord.plainExplanation || buildPlainExplanation(savedRecord);
    savedRecord.plainExplanation = plainExplanation;

    await client.query(
      `INSERT INTO scans (
        id, user_id, module, scan_status, limitations_json, target, target_secondary,
        risk_level, final_assessment, malware_detected, content_analysis_status,
        risk_score, summary, file_category, created_at, duration_ms,
        stages_json, threat_intel_json, details_json, engine_versions_json,
        contextual_assessment, scoring_notes_json, plain_explanation_json
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7,
        $8, $9, $10, $11,
        $12, $13, $14, $15, $16,
        $17, $18, $19, $20,
        $21, $22, $23
      )`,
      [
        savedRecord.id,
        userId,
        savedRecord.module,
        savedRecord.scanStatus,
        JSON.stringify(savedRecord.limitations || []),
        savedRecord.target,
        savedRecord.targetSecondary,
        savedRecord.riskLevel,
        savedRecord.finalAssessment,
        malwareConfirmed,
        contentAnalysisStatus,
        savedRecord.riskScore,
        savedRecord.summary,
        fileCategory,
        savedRecord.createdAt,
        savedRecord.durationMs,
        JSON.stringify(savedRecord.stages),
        JSON.stringify(savedRecord.threatIntel),
        JSON.stringify(details),
        savedRecord.engineVersions ? JSON.stringify(savedRecord.engineVersions) : null,
        savedRecord.contextualAssessment || null,
        savedRecord.scoringNotes ? JSON.stringify(savedRecord.scoringNotes) : null,
        JSON.stringify(plainExplanation),
      ]
    );

    for (const f of savedRecord.findings) {
      await client.query(
        `INSERT INTO scan_findings (
          id, scan_id, module, name, severity, category, confidence, risk_contribution,
          explanation, evidence, why_it_matters, recommended_action,
          detection_source, matched_snippet, source_location, mitigating_context, created_at
        ) VALUES (
          $1, $2, $3, $4, $5, $6, $7, $8,
          $9, $10, $11, $12,
          $13, $14, $15, $16, $17
        )`,
        [
          `${savedRecord.id}_${f.id}_${crypto.randomUUID().slice(0, 6)}`,
          savedRecord.id,
          savedRecord.module,
          f.name,
          f.severity,
          f.category,
          f.confidence || 'medium',
          f.riskContribution || 0,
          f.explanation,
          f.evidence,
          f.whyItMatters,
          f.recommendedAction,
          f.detectionSource || null,
          f.matchedSnippet || null,
          f.sourceLocation || null,
          f.mitigatingContext || null,
          savedRecord.createdAt,
        ]
      );
    }

    if (savedRecord.module === 'file' && savedRecord.fileDetails?.contentAnalysis) {
      const ca = savedRecord.fileDetails.contentAnalysis;
      await client.query(
        `INSERT INTO file_content_analyses (
          scan_id, extraction_status, extractor_used, page_count, line_count,
          word_count, char_count, suspicious_content, analysis_score,
          extracted_urls_json, indicators_json, summary, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (scan_id) DO UPDATE SET
          extraction_status = EXCLUDED.extraction_status,
          extractor_used = EXCLUDED.extractor_used,
          page_count = EXCLUDED.page_count,
          line_count = EXCLUDED.line_count,
          word_count = EXCLUDED.word_count,
          char_count = EXCLUDED.char_count,
          suspicious_content = EXCLUDED.suspicious_content,
          analysis_score = EXCLUDED.analysis_score,
          extracted_urls_json = EXCLUDED.extracted_urls_json,
          indicators_json = EXCLUDED.indicators_json,
          summary = EXCLUDED.summary,
          created_at = EXCLUDED.created_at`,
        [
          savedRecord.id,
          ca.extractionStatus,
          ca.extractorUsed,
          ca.pageCount ?? null,
          ca.lineCount,
          ca.wordCount,
          ca.charCount,
          Boolean(ca.suspiciousContentDetected),
          ca.analysisScore,
          JSON.stringify(ca.extractedUrls || []),
          JSON.stringify(ca.indicators || []),
          ca.summary,
          savedRecord.createdAt,
        ]
      );
    }

    if (savedRecord.module === 'file' && savedRecord.fileDetails?.malwareInspection) {
      const mi = savedRecord.fileDetails.malwareInspection;
      await client.query(
        `INSERT INTO malware_scan_results (
          scan_id, clamav_engine, clamav_status, clamav_match,
          yara_engine, yara_status, yara_matches_count,
          malware_confirmed, test_signature_detected, payload_json, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (scan_id) DO UPDATE SET
          clamav_engine = EXCLUDED.clamav_engine,
          clamav_status = EXCLUDED.clamav_status,
          clamav_match = EXCLUDED.clamav_match,
          yara_engine = EXCLUDED.yara_engine,
          yara_status = EXCLUDED.yara_status,
          yara_matches_count = EXCLUDED.yara_matches_count,
          malware_confirmed = EXCLUDED.malware_confirmed,
          test_signature_detected = EXCLUDED.test_signature_detected,
          payload_json = EXCLUDED.payload_json,
          created_at = EXCLUDED.created_at`,
        [
          savedRecord.id,
          mi.clamav.engine,
          mi.clamav.status,
          mi.clamav.signatureMatch || null,
          mi.yara.engine,
          mi.yara.status,
          mi.yara.matches.length,
          Boolean(mi.malwareConfirmed),
          Boolean(mi.testSignatureDetected),
          JSON.stringify(mi),
          savedRecord.createdAt,
        ]
      );
    }

    let notifSeverity: AppNotification['severity'] = 'info';
    let title =
      savedRecord.module === 'file'
        ? 'File inspection completed'
        : 'URL investigation completed';
    let message = '';

    if (savedRecord.finalAssessment === 'Malicious') {
      notifSeverity = 'critical';
      title =
        savedRecord.module === 'file'
          ? 'Malware confirmed in uploaded file'
          : 'Malicious URL detected';
      message =
        savedRecord.module === 'file'
          ? `Confirmed malicious detection for ${savedRecord.target} (${savedRecord.riskLevel}). Do not open or execute this file.`
          : `LinkShield flagged ${savedRecord.targetSecondary} as Malicious (${savedRecord.riskLevel}).`;
    } else if (savedRecord.finalAssessment === 'Suspicious') {
      notifSeverity = 'warning';
      title =
        savedRecord.module === 'file'
          ? 'Suspicious file detected'
          : 'Suspicious URL detected';
      message =
        savedRecord.module === 'file'
          ? `${savedRecord.target} triggered suspicious indicators (${savedRecord.riskLevel}). Review the evidence report before opening.`
          : `Submitted URL (${savedRecord.targetSecondary}) triggered suspicious indicators (${savedRecord.riskLevel}).`;
    } else if (savedRecord.finalAssessment === 'Clean') {
      notifSeverity = 'success';
      message =
        savedRecord.module === 'file'
          ? `Your file ${savedRecord.target} completed inspection with no suspicious indicators found.`
          : `Submitted URL (${savedRecord.targetSecondary}) completed inspection with no suspicious indicators found.`;
    } else {
      notifSeverity = 'info';
      message =
        savedRecord.module === 'file'
          ? `Inspection of ${savedRecord.target} finished as ${savedRecord.finalAssessment}. Review limitations in the report.`
          : `Inspection of ${savedRecord.targetSecondary} finished as ${savedRecord.finalAssessment}. Review limitations in the report.`;
    }

    await client.query(
      `INSERT INTO notifications (
        id, user_id, title, message, severity, category,
        scan_id, module, link_path, read, dismissed, created_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE, FALSE, $10)`,
      [
        `notif_${crypto.randomUUID()}`,
        userId,
        title,
        message,
        notifSeverity,
        savedRecord.module,
        savedRecord.id,
        savedRecord.module,
        `/scans/${savedRecord.id}`,
        savedRecord.createdAt,
      ]
    );
  }, pool);

  return savedRecord;
}

export async function getScanByIdForUser(
  id: string,
  userId: string,
  db: QueryExecutor = getDb()
): Promise<ScanRecord | null> {
  const res = await db.query(
    'SELECT * FROM scans WHERE id = $1 AND user_id = $2 LIMIT 1',
    [id, userId]
  );
  const row = res.rows[0] as Record<string, unknown> | undefined;
  if (!row) return null;
  const findings = await getFindingsForScan(db, id);
  return rowToScanRecord(row, findings);
}

export async function deleteScanByIdForUser(
  id: string,
  userId: string,
  pool: pg.Pool = getDb()
): Promise<boolean> {
  return withTransaction(async (client) => {
    const result = await client.query(
      'DELETE FROM scans WHERE id = $1 AND user_id = $2',
      [id, userId]
    );
    await client.query(
      'DELETE FROM notifications WHERE scan_id = $1 AND user_id = $2',
      [id, userId]
    );
    return Number(result.rowCount || 0) > 0;
  }, pool);
}

export async function clearAllScansForUser(
  userId: string,
  pool: pg.Pool = getDb()
): Promise<number> {
  return withTransaction(async (client) => {
    const result = await client.query('DELETE FROM scans WHERE user_id = $1', [userId]);
    await client.query(
      'DELETE FROM notifications WHERE user_id = $1 AND scan_id IS NOT NULL',
      [userId]
    );
    return Number(result.rowCount || 0);
  }, pool);
}

export async function purgeExpiredScansForUser(
  days: number,
  userId: string,
  db: QueryExecutor = getDb()
): Promise<number> {
  const cutoff = new Date(Date.now() - days * 86400_000).toISOString();
  const result = await db.query(
    'DELETE FROM scans WHERE user_id = $1 AND created_at < $2',
    [userId, cutoff]
  );
  return Number(result.rowCount || 0);
}

export interface ScanQueryOptions {
  userId: string;
  module?: 'all' | 'file' | 'url';
  riskLevel?: string;
  fileType?: string;
  search?: string;
  dateFrom?: string;
  dateTo?: string;
  highRiskOnly?: boolean;
  inconclusiveOnly?: boolean;
  sortBy?: 'created_at' | 'risk_score' | 'target';
  sortDir?: 'asc' | 'desc';
  page?: number;
  pageSize?: number;
}

export async function listScans(
  options: ScanQueryOptions,
  db: QueryExecutor = getDb()
): Promise<{ items: ScanRecord[]; total: number; page: number; pageSize: number }> {
  const where: string[] = [];
  const params: Array<string | number> = [];

  const addParam = (val: string | number): string => {
    params.push(val);
    return `$${params.length}`;
  };

  where.push(`user_id = ${addParam(options.userId)}`);

  if (options.module && options.module !== 'all') {
    where.push(`module = ${addParam(options.module)}`);
  }
  if (options.riskLevel && options.riskLevel !== 'all') {
    if (
      options.riskLevel === 'Minimal Risk' ||
      options.riskLevel === 'No Suspicious Indicators Found'
    ) {
      where.push("risk_level IN ('Minimal Risk', 'No Suspicious Indicators Found')");
    } else {
      where.push(`risk_level = ${addParam(options.riskLevel)}`);
    }
  }
  if (options.highRiskOnly) {
    where.push("risk_level IN ('High Risk', 'Critical Risk')");
  }
  if (options.inconclusiveOnly) {
    where.push("risk_level = 'Inconclusive'");
  }
  if (options.fileType && options.fileType !== 'all') {
    where.push(`file_category = ${addParam(options.fileType)}`);
  }
  if (options.search && options.search.trim()) {
    const q = addParam(`%${options.search.trim()}%`);
    where.push(`(target ILIKE ${q} OR target_secondary ILIKE ${q} OR summary ILIKE ${q} OR id ILIKE ${q})`);
  }
  if (options.dateFrom) {
    where.push(`created_at >= ${addParam(options.dateFrom)}`);
  }
  if (options.dateTo) {
    where.push(`created_at <= ${addParam(`${options.dateTo}T23:59:59.999Z`)}`);
  }

  const sortColMap: Record<string, string> = {
    created_at: 'created_at',
    risk_score: 'risk_score',
    target: 'target',
  };
  const sortCol = sortColMap[options.sortBy || 'created_at'] || 'created_at';
  const sortDir = options.sortDir === 'asc' ? 'ASC' : 'DESC';

  const page = Math.max(1, Number(options.page || 1));
  const pageSize = Math.min(100, Math.max(1, Number(options.pageSize || 15)));
  const offset = (page - 1) * pageSize;

  const whereClause = where.join(' AND ');
  const countRes = await db.query(
    `SELECT COUNT(*)::int AS cnt FROM scans WHERE ${whereClause}`,
    params
  );
  const total = Number((countRes.rows[0] as { cnt?: number } | undefined)?.cnt || 0);

  const listParams = [...params, pageSize, offset];
  const rowsRes = await db.query(
    `SELECT * FROM scans WHERE ${whereClause} ORDER BY ${sortCol} ${sortDir} LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
    listParams
  );
  const rows = rowsRes.rows as Array<Record<string, unknown>>;
  const findingsMap = await getFindingsByScanIds(
    db,
    rows.map((r) => String(r.id))
  );

  const items = rows.map((row) =>
    rowToScanRecord(row, findingsMap.get(String(row.id)) || [])
  );

  return { items, total, page, pageSize };
}

export async function getDashboardStatsForUser(
  userId: string,
  db: QueryExecutor = getDb()
): Promise<DashboardStats> {
  const countsRes = await db.query(
    `SELECT
      COUNT(*)::int AS "totalScans",
      SUM(CASE WHEN module = 'file' THEN 1 ELSE 0 END)::int AS "totalFileScans",
      SUM(CASE WHEN module = 'url' THEN 1 ELSE 0 END)::int AS "totalUrlScans",
      SUM(CASE WHEN module = 'file' AND risk_level IN ('Low Risk', 'Medium Risk', 'High Risk', 'Critical Risk') THEN 1 ELSE 0 END)::int AS "suspiciousFiles",
      SUM(CASE WHEN module = 'url' AND risk_level IN ('Low Risk', 'Medium Risk', 'High Risk', 'Critical Risk') THEN 1 ELSE 0 END)::int AS "suspiciousUrls",
      SUM(CASE WHEN final_assessment = 'Malicious' OR malware_detected = TRUE THEN 1 ELSE 0 END)::int AS "maliciousDetected",
      SUM(CASE WHEN risk_level IN ('Minimal Risk', 'No Suspicious Indicators Found') THEN 1 ELSE 0 END)::int AS "cleanAssessments",
      SUM(CASE WHEN risk_level = 'Inconclusive' OR final_assessment IN ('Inconclusive', 'Unsupported') THEN 1 ELSE 0 END)::int AS "inconclusiveAssessments"
    FROM scans WHERE user_id = $1`,
    [userId]
  );
  const counts = (countsRes.rows[0] || {}) as Record<string, number | null>;

  const fileActivityRes = await db.query(
    `SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS date,
            COUNT(*)::int AS count,
            SUM(CASE WHEN risk_level NOT IN ('Minimal Risk', 'No Suspicious Indicators Found', 'Inconclusive') THEN 1 ELSE 0 END)::int AS suspicious
     FROM scans WHERE user_id = $1 AND module = 'file'
     GROUP BY to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')
     ORDER BY date ASC LIMIT 30`,
    [userId]
  );

  const urlActivityRes = await db.query(
    `SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS date,
            COUNT(*)::int AS count,
            SUM(CASE WHEN risk_level NOT IN ('Minimal Risk', 'No Suspicious Indicators Found', 'Inconclusive') THEN 1 ELSE 0 END)::int AS suspicious
     FROM scans WHERE user_id = $1 AND module = 'url'
     GROUP BY to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')
     ORDER BY date ASC LIMIT 30`,
    [userId]
  );

  const riskRes = await db.query(
    'SELECT risk_level AS "riskLevel", COUNT(*)::int AS count FROM scans WHERE user_id = $1 GROUP BY risk_level',
    [userId]
  );
  const normalizedRiskMap = new Map<string, number>();
  for (const r of riskRes.rows as Array<{ riskLevel: string; count: number }>) {
    const key = normalizeStoredRiskLevel(r.riskLevel);
    normalizedRiskMap.set(key, (normalizedRiskMap.get(key) || 0) + Number(r.count));
  }

  const fileTypeRes = await db.query(
    `SELECT COALESCE(file_category, 'Other') AS category, COUNT(*)::int AS count
     FROM scans WHERE user_id = $1 AND module = 'file'
     GROUP BY file_category ORDER BY count DESC`,
    [userId]
  );

  const threatCategoryRes = await db.query(
    `SELECT f.category, COUNT(*)::int AS count
     FROM scan_findings f
     JOIN scans s ON s.id = f.scan_id
     WHERE s.user_id = $1 AND f.severity != 'info'
     GROUP BY f.category ORDER BY count DESC LIMIT 8`,
    [userId]
  );

  const recentRes = await db.query(
    'SELECT * FROM scans WHERE user_id = $1 ORDER BY created_at DESC LIMIT 8',
    [userId]
  );
  const recentRows = recentRes.rows as Array<Record<string, unknown>>;
  const findingsMap = await getFindingsByScanIds(
    db,
    recentRows.map((r) => String(r.id))
  );
  const recentScans = recentRows.map((row) =>
    rowToScanRecord(row, findingsMap.get(String(row.id)) || [])
  );

  const indicatorRes = await db.query(
    `SELECT f.id, f.scan_id, f.module, s.target, f.name, f.severity, f.category, f.created_at
     FROM scan_findings f
     JOIN scans s ON s.id = f.scan_id
     WHERE s.user_id = $1 AND f.severity != 'info'
     ORDER BY f.created_at DESC LIMIT 10`,
    [userId]
  );

  return {
    totals: {
      totalScans: Number(counts.totalScans || 0),
      totalFileScans: Number(counts.totalFileScans || 0),
      totalUrlScans: Number(counts.totalUrlScans || 0),
      suspiciousFiles: Number(counts.suspiciousFiles || 0),
      suspiciousUrls: Number(counts.suspiciousUrls || 0),
      maliciousDetected: Number(counts.maliciousDetected || 0),
      cleanAssessments: Number(counts.cleanAssessments || 0),
      inconclusiveAssessments: Number(counts.inconclusiveAssessments || 0),
    },
    fileActivityOverTime: (
      fileActivityRes.rows as Array<{ date: string; count: number; suspicious: number }>
    ).map((r) => ({
      date: String(r.date),
      count: Number(r.count),
      suspicious: Number(r.suspicious || 0),
    })),
    urlActivityOverTime: (
      urlActivityRes.rows as Array<{ date: string; count: number; suspicious: number }>
    ).map((r) => ({
      date: String(r.date),
      count: Number(r.count),
      suspicious: Number(r.suspicious || 0),
    })),
    riskDistribution: Array.from(normalizedRiskMap.entries()).map(([riskLevel, count]) => ({
      riskLevel,
      count,
    })),
    fileTypeDistribution: (
      fileTypeRes.rows as Array<{ category: string; count: number }>
    ).map((r) => ({
      category: String(r.category),
      count: Number(r.count),
    })),
    threatCategoryDistribution: (
      threatCategoryRes.rows as Array<{ category: string; count: number }>
    ).map((r) => ({
      category: String(r.category),
      count: Number(r.count),
    })),
    recentScans,
    recentThreatIndicators: (indicatorRes.rows as Array<Record<string, unknown>>).map((r) => ({
      id: String(r.id),
      scanId: String(r.scan_id),
      module: String(r.module) as ScanModule,
      target: String(r.target),
      findingName: String(r.name),
      severity: String(r.severity) as FindingSeverity,
      category: String(r.category),
      createdAt: toIso(r.created_at),
    })),
  };
}

export async function getThreatIntelSummaryForUser(
  userId: string,
  search = '',
  db: QueryExecutor = getDb()
): Promise<ThreatIntelSummary> {
  const q = search.trim() ? `%${search.trim()}%` : null;

  const fileRes = q
    ? await db.query(
        `SELECT * FROM scans
         WHERE user_id = $1 AND module = 'file' AND risk_level NOT IN ('Minimal Risk', 'No Suspicious Indicators Found')
         AND (target ILIKE $2 OR target_secondary ILIKE $2)
         ORDER BY created_at DESC LIMIT 20`,
        [userId, q]
      )
    : await db.query(
        `SELECT * FROM scans
         WHERE user_id = $1 AND module = 'file' AND risk_level NOT IN ('Minimal Risk', 'No Suspicious Indicators Found')
         ORDER BY created_at DESC LIMIT 20`,
        [userId]
      );

  const urlRes = q
    ? await db.query(
        `SELECT * FROM scans
         WHERE user_id = $1 AND module = 'url' AND risk_level NOT IN ('Minimal Risk', 'No Suspicious Indicators Found')
         AND (target ILIKE $2 OR target_secondary ILIKE $2)
         ORDER BY created_at DESC LIMIT 20`,
        [userId, q]
      )
    : await db.query(
        `SELECT * FROM scans
         WHERE user_id = $1 AND module = 'url' AND risk_level NOT IN ('Minimal Risk', 'No Suspicious Indicators Found')
         ORDER BY created_at DESC LIMIT 20`,
        [userId]
      );

  const repeatedHashRes = q
    ? await db.query(
        `SELECT target_secondary AS sha256, COUNT(*)::int AS count,
                MAX(target) AS "latestTarget", MAX(risk_score)::int AS "maxScore",
                MAX(created_at) AS "lastSeen"
         FROM scans
         WHERE user_id = $1 AND module = 'file' AND target_secondary != '' AND target_secondary ILIKE $2
         GROUP BY target_secondary
         HAVING COUNT(*) >= 1
         ORDER BY count DESC, "lastSeen" DESC LIMIT 20`,
        [userId, q]
      )
    : await db.query(
        `SELECT target_secondary AS sha256, COUNT(*)::int AS count,
                MAX(target) AS "latestTarget", MAX(risk_score)::int AS "maxScore",
                MAX(created_at) AS "lastSeen"
         FROM scans
         WHERE user_id = $1 AND module = 'file' AND target_secondary != ''
         GROUP BY target_secondary
         HAVING COUNT(*) >= 2
         ORDER BY count DESC, "lastSeen" DESC LIMIT 20`,
        [userId]
      );

  const repeatedDomainRes = q
    ? await db.query(
        `SELECT target_secondary AS domain, COUNT(*)::int AS count,
                MAX(target) AS "latestUrl", MAX(risk_score)::int AS "maxScore",
                MAX(created_at) AS "lastSeen"
         FROM scans
         WHERE user_id = $1 AND module = 'url' AND target_secondary != '' AND target_secondary ILIKE $2
         GROUP BY target_secondary
         HAVING COUNT(*) >= 1
         ORDER BY count DESC, "lastSeen" DESC LIMIT 20`,
        [userId, q]
      )
    : await db.query(
        `SELECT target_secondary AS domain, COUNT(*)::int AS count,
                MAX(target) AS "latestUrl", MAX(risk_score)::int AS "maxScore",
                MAX(created_at) AS "lastSeen"
         FROM scans
         WHERE user_id = $1 AND module = 'url' AND target_secondary != ''
         GROUP BY target_secondary
         HAVING COUNT(*) >= 2
         ORDER BY count DESC, "lastSeen" DESC LIMIT 20`,
        [userId]
      );

  const commonIndicatorsRes = await db.query(
    `SELECT f.name, f.category, f.severity, f.module, COUNT(*)::int AS count
     FROM scan_findings f
     JOIN scans s ON s.id = f.scan_id
     WHERE s.user_id = $1 AND f.severity != 'info'
     GROUP BY f.name, f.category, f.severity, f.module
     ORDER BY count DESC LIMIT 15`,
    [userId]
  );

  const fileRows = fileRes.rows as Array<Record<string, unknown>>;
  const urlRows = urlRes.rows as Array<Record<string, unknown>>;
  const findingsMap = await getFindingsByScanIds(db, [
    ...fileRows.map((r) => String(r.id)),
    ...urlRows.map((r) => String(r.id)),
  ]);

  const scoreToRisk = (score: number): RiskLevel => computeRiskLevelFromScore(score);

  return {
    suspiciousFiles: fileRows.map((r) =>
      rowToScanRecord(r, findingsMap.get(String(r.id)) || [])
    ),
    suspiciousUrls: urlRows.map((r) =>
      rowToScanRecord(r, findingsMap.get(String(r.id)) || [])
    ),
    repeatedHashes: (repeatedHashRes.rows as Array<Record<string, unknown>>).map((r) => ({
      sha256: String(r.sha256),
      count: Number(r.count),
      latestTarget: String(r.latestTarget),
      highestRisk: scoreToRisk(Number(r.maxScore || 0)),
      lastSeen: toIso(r.lastSeen),
    })),
    repeatedDomains: (repeatedDomainRes.rows as Array<Record<string, unknown>>).map((r) => ({
      domain: String(r.domain),
      count: Number(r.count),
      latestUrl: String(r.latestUrl),
      highestRisk: scoreToRisk(Number(r.maxScore || 0)),
      lastSeen: toIso(r.lastSeen),
    })),
    commonIndicators: (commonIndicatorsRes.rows as Array<Record<string, unknown>>).map((r) => ({
      name: String(r.name),
      category: String(r.category),
      severity: String(r.severity) as FindingSeverity,
      count: Number(r.count),
      module: String(r.module) as ScanModule,
    })),
  };
}

// ==================== PER-USER SETTINGS ====================

export async function getSettingsForUser(
  userId?: string,
  db: QueryExecutor = getDb()
): Promise<AppSettings> {
  const globalRes = await db.query('SELECT key, value FROM app_settings');
  const map = new Map(
    (globalRes.rows as Array<{ key: string; value: string }>).map((r) => [r.key, r.value])
  );

  if (userId) {
    const userRes = await db.query(
      'SELECT key, value FROM user_settings WHERE user_id = $1',
      [userId]
    );
    for (const r of userRes.rows as Array<{ key: string; value: string }>) {
      map.set(r.key, r.value);
    }
  }

  return {
    theme: map.get('theme') === 'light' ? 'light' : 'dark',
    maxUploadMb: Math.min(
      config.maxUploadMbHardCap,
      Math.max(1, Number(map.get('maxUploadMb') || config.defaultMaxUploadMb))
    ),
    enableExternalIntel: map.get('enableExternalIntel') === 'true',
    enableRedirectInspection: map.get('enableRedirectInspection') !== 'false',
    retentionDays: Math.max(1, Number(map.get('retentionDays') || 90)),
    privacyMinimizeLogs: map.get('privacyMinimizeLogs') !== 'false',
    apiStatus: {
      virusTotalConfigured: Boolean(config.virusTotalApiKey),
      googleSafeBrowsingConfigured: Boolean(config.googleSafeBrowsingApiKey),
    },
  };
}

export async function updateSettingsForUser(
  userId: string,
  patch: Partial<Omit<AppSettings, 'apiStatus'>>,
  db: QueryExecutor = getDb()
): Promise<AppSettings> {
  const upsert = async (key: string, value: string) => {
    await db.query(
      `INSERT INTO user_settings (user_id, key, value) VALUES ($1, $2, $3)
       ON CONFLICT (user_id, key) DO UPDATE SET value = EXCLUDED.value`,
      [userId, key, value]
    );
  };

  if (patch.theme === 'dark' || patch.theme === 'light') {
    await upsert('theme', patch.theme);
  }
  if (typeof patch.maxUploadMb === 'number' && Number.isFinite(patch.maxUploadMb)) {
    const clamped = Math.min(
      config.maxUploadMbHardCap,
      Math.max(1, Math.round(patch.maxUploadMb))
    );
    await upsert('maxUploadMb', String(clamped));
  }
  if (typeof patch.enableExternalIntel === 'boolean') {
    await upsert('enableExternalIntel', String(patch.enableExternalIntel));
  }
  if (typeof patch.enableRedirectInspection === 'boolean') {
    await upsert('enableRedirectInspection', String(patch.enableRedirectInspection));
  }
  if (typeof patch.retentionDays === 'number' && Number.isFinite(patch.retentionDays)) {
    const clampedDays = Math.min(3650, Math.max(1, Math.round(patch.retentionDays)));
    await upsert('retentionDays', String(clampedDays));
  }
  if (typeof patch.privacyMinimizeLogs === 'boolean') {
    await upsert('privacyMinimizeLogs', String(patch.privacyMinimizeLogs));
  }
  return getSettingsForUser(userId, db);
}
