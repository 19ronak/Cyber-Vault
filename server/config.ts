import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import dotenv from 'dotenv';

dotenv.config({ quiet: true });

const ROOT_DIR = process.cwd();
const STORAGE_DIR = path.resolve((process.env.STORAGE_DIR || 'storage').trim());
const TEMP_UPLOAD_DIR = path.resolve(STORAGE_DIR, 'temporary');
const REPORTS_DIR = path.resolve(STORAGE_DIR, 'reports');

export function ensureStorageDirs(): void {
  for (const dir of [STORAGE_DIR, TEMP_UPLOAD_DIR, REPORTS_DIR]) {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }
}

const EPHEMERAL_SECRET = crypto.randomBytes(32).toString('hex');
const configuredSessionSecret = (process.env.SESSION_SECRET || '').trim();
if ((process.env.NODE_ENV || 'development') === 'production' && configuredSessionSecret.length < 32) {
  throw new Error('SESSION_SECRET must be configured with at least 32 characters in production.');
}

const EMAIL_ADDR_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function extractEmailFromHeader(raw: string): string {
  const trimmed = raw.trim();
  const angle = trimmed.match(/<([^<>]+)>/);
  const candidate = (angle ? angle[1] : trimmed).trim();
  return EMAIL_ADDR_RE.test(candidate) ? candidate : '';
}

function parseBoolEnv(raw: string | undefined): boolean {
  if (!raw) return false;
  return ['true', '1', 'yes', 'on'].includes(raw.trim().toLowerCase());
}

function parseOptionalBoolEnv(raw: string | undefined): boolean | undefined {
  if (!raw || !raw.trim()) return undefined;
  const normalized = raw.trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
  if (['false', '0', 'no', 'off'].includes(normalized)) return false;
  return undefined;
}

function parsePositiveIntEnv(raw: string | undefined, fallback: number, max: number): number {
  const num = Number(raw);
  if (!Number.isInteger(num) || num <= 0) return fallback;
  return Math.min(num, max);
}

function parseAllowedOrigins(raw: string | undefined): string[] {
  if (!raw || !raw.trim()) return [];
  const origins: string[] = [];
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim().replace(/\/+$/, '');
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        origins.push(parsed.origin.toLowerCase());
      }
    } catch {
      // Ignore malformed origin entries
    }
  }
  return Array.from(new Set(origins));
}

export interface MailRuntimeConfig {
  providerPreference: 'auto' | 'smtp' | 'resend' | 'brevo' | 'sendgrid';
  from: string;
  fromEmail: string;
  envPresent: {
    SMTP_HOST: boolean;
    SMTP_PORT: boolean;
    SMTP_SECURE: boolean;
    SMTP_USER: boolean;
    SMTP_PASS: boolean;
    SMTP_FROM: boolean;
    EMAIL_FROM: boolean;
    EMAIL_PROVIDER: boolean;
    RESEND_API_KEY: boolean;
    BREVO_API_KEY: boolean;
    SENDGRID_API_KEY: boolean;
  };
  smtp: {
    host: string;
    port: number;
    secure: boolean;
    requireTLS: boolean;
    user: string;
    pass: string;
    from: string;
    configWarnings: string[];
  };
  httpsProviders: {
    resendApiKey: string;
    brevoApiKey: string;
    sendgridApiKey: string;
  };
}

export function getMailRuntimeConfig(): MailRuntimeConfig {
  const host = (process.env.SMTP_HOST || '').trim();
  const rawPort = (process.env.SMTP_PORT || '').trim();
  const parsedPort = Number(rawPort || 587);
  const port = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 587;
  const rawSecureEnv = (process.env.SMTP_SECURE || '').trim();
  const parsedSecure = parseBoolEnv(rawSecureEnv);
  const user = (process.env.SMTP_USER || '').trim();
  const pass = (process.env.SMTP_PASS || '').trim();
  const explicitSmtpFrom = (process.env.SMTP_FROM || '').trim();
  const explicitEmailFrom = (process.env.EMAIL_FROM || '').trim();
  const resendApiKey = (process.env.RESEND_API_KEY || '').trim();
  const brevoApiKey = (process.env.BREVO_API_KEY || '').trim();
  const sendgridApiKey = (process.env.SENDGRID_API_KEY || '').trim();

  const rawPref = (process.env.EMAIL_PROVIDER || 'auto').trim().toLowerCase();
  const providerPreference =
    rawPref === 'smtp' || rawPref === 'resend' || rawPref === 'brevo' || rawPref === 'sendgrid'
      ? rawPref
      : 'auto';

  const configWarnings: string[] = [];

  let secure = parsedSecure;
  let requireTLS = false;
  if (port === 465) {
    if (rawSecureEnv && !parsedSecure) {
      configWarnings.push('SMTP_PORT is 465, which requires implicit TLS; forcing secure=true.');
    }
    secure = true;
    requireTLS = false;
  } else if (port === 587) {
    if (parsedSecure) {
      configWarnings.push(
        'SMTP_SECURE=true was specified with port 587; port 587 requires STARTTLS (secure=false, requireTLS=true). Auto-adjusted for STARTTLS.'
      );
    }
    secure = false;
    requireTLS = true;
  } else if (port === 2525) {
    requireTLS = !secure;
  }

  let resolvedFrom = explicitEmailFrom || explicitSmtpFrom;
  if (!resolvedFrom && EMAIL_ADDR_RE.test(user)) {
    resolvedFrom = `CyberVault Security <${user}>`;
  }
  const fromEmail = extractEmailFromHeader(resolvedFrom);
  if (resolvedFrom && !fromEmail) {
    configWarnings.push('Configured SMTP_FROM / EMAIL_FROM is not a valid email address.');
  }
  if (fromEmail.endsWith('.local')) {
    configWarnings.push(
      'Sender address uses a .local domain, which external mail providers reject. Set SMTP_FROM or EMAIL_FROM to a valid verified sender.'
    );
  }
  if (host && ((user && !pass) || (!user && pass))) {
    configWarnings.push(
      'Partial SMTP credentials detected: both SMTP_USER and SMTP_PASS must be set together.'
    );
  }
  if (host && !user && !pass) {
    configWarnings.push(
      'SMTP_HOST is set without SMTP_USER/SMTP_PASS authentication credentials.'
    );
  }

  return {
    providerPreference,
    from: resolvedFrom,
    fromEmail,
    envPresent: {
      SMTP_HOST: Boolean(host),
      SMTP_PORT: Boolean(rawPort),
      SMTP_SECURE: Boolean(rawSecureEnv),
      SMTP_USER: Boolean(user),
      SMTP_PASS: Boolean(pass),
      SMTP_FROM: Boolean(explicitSmtpFrom),
      EMAIL_FROM: Boolean(explicitEmailFrom),
      EMAIL_PROVIDER: Boolean((process.env.EMAIL_PROVIDER || '').trim()),
      RESEND_API_KEY: Boolean(resendApiKey),
      BREVO_API_KEY: Boolean(brevoApiKey),
      SENDGRID_API_KEY: Boolean(sendgridApiKey),
    },
    smtp: {
      host,
      port,
      secure,
      requireTLS,
      user,
      pass,
      from: resolvedFrom,
      configWarnings,
    },
    httpsProviders: {
      resendApiKey,
      brevoApiKey,
      sendgridApiKey,
    },
  };
}

export interface DatabaseRuntimeConfig {
  url: string;
  ssl: boolean | undefined;
  sslRejectUnauthorized: boolean | undefined;
  sslCa: string;
  poolMax: number;
  idleTimeoutMs: number;
  connectionTimeoutMs: number;
}

export function getDatabaseRuntimeConfig(): DatabaseRuntimeConfig {
  const rawCa = (process.env.DATABASE_SSL_CA || '').trim();
  // Support escaped newlines for single-line PEM values in hosting dashboards
  const sslCa = rawCa.includes('\\n') ? rawCa.replace(/\\n/g, '\n') : rawCa;
  return {
    url: (process.env.DATABASE_URL || '').trim(),
    ssl: parseOptionalBoolEnv(process.env.DATABASE_SSL),
    sslRejectUnauthorized: parseOptionalBoolEnv(process.env.DATABASE_SSL_REJECT_UNAUTHORIZED),
    sslCa,
    poolMax: parsePositiveIntEnv(process.env.DATABASE_POOL_MAX, 10, 50),
    idleTimeoutMs: parsePositiveIntEnv(process.env.DATABASE_IDLE_TIMEOUT_MS, 30_000, 300_000),
    connectionTimeoutMs: parsePositiveIntEnv(process.env.DATABASE_CONNECTION_TIMEOUT_MS, 10_000, 60_000),
  };
}

function resolveServerPort(): number {
  const portArgIdx = process.argv.indexOf('--port');
  if (portArgIdx !== -1 && process.argv[portArgIdx + 1]) {
    const cliPort = Number(process.argv[portArgIdx + 1]);
    if (Number.isInteger(cliPort) && cliPort > 0 && cliPort <= 65535) {
      return cliPort;
    }
  }
  const envPort = Number(process.env.PORT || 0);
  const nginxPort = Number(process.env.NGINX_PORT || 0);
  if (envPort > 0 && nginxPort > 0 && envPort === nginxPort) {
    return Number(process.env.DEFAULT_APP_PORT || 3000) || 3000;
  }
  return envPort > 0 ? envPort : 3000;
}

export const config = {
  port: resolveServerPort(),
  rootDir: ROOT_DIR,
  storageDir: STORAGE_DIR,
  tempUploadDir: TEMP_UPLOAD_DIR,
  reportsDir: REPORTS_DIR,
  appUrl: (process.env.APP_URL || '').trim().replace(/\/+$/, ''),
  get corsAllowedOrigins(): string[] {
    const origins = parseAllowedOrigins(process.env.CORS_ALLOWED_ORIGINS);
    const appOrigin = parseAllowedOrigins(process.env.APP_URL);
    return Array.from(new Set([...origins, ...appOrigin]));
  },
  get database(): DatabaseRuntimeConfig {
    return getDatabaseRuntimeConfig();
  },
  sessionSecret: configuredSessionSecret || EPHEMERAL_SECRET,
  maxUploadMbHardCap: 50,
  defaultMaxUploadMb: Math.min(
    50,
    Math.max(1, Number(process.env.MAX_UPLOAD_MB || 25) || 25)
  ),
  virusTotalApiKey: (process.env.VIRUSTOTAL_API_KEY || '').trim(),
  googleSafeBrowsingApiKey: (process.env.GOOGLE_SAFE_BROWSING_API_KEY || '').trim(),
  get clamav() {
    const rawPort = Number(process.env.CLAMAV_PORT || 3310);
    const rawTimeout = Number(process.env.CLAMAV_TIMEOUT_MS || 15000);
    return {
      host: (process.env.CLAMAV_HOST || '').trim(),
      port: Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : 3310,
      socketPath: (process.env.CLAMAV_SOCKET || '').trim(),
      timeoutMs: Number.isFinite(rawTimeout) && rawTimeout >= 1000 ? Math.min(rawTimeout, 60000) : 15000,
    };
  },
  get yara() {
    return {
      rulesDir: (process.env.YARA_RULES_DIR || '').trim(),
    };
  },
  get smtp() {
    return getMailRuntimeConfig().smtp;
  },
  nodeEnv: process.env.NODE_ENV || 'development',
};
