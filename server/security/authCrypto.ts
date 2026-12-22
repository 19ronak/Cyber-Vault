import crypto from 'node:crypto';
import type { Request } from 'express';
import { hashSync as argon2HashSync, verifySync as argon2VerifySync } from '@node-rs/argon2';
import { config } from '../config.ts';

const ARGON2_OPTIONS = {
  algorithm: 2, // Algorithm.Argon2id (avoid ambient const enum access under isolatedModules)
  memoryCost: 19456, // 19 MiB (OWASP baseline recommendation)
  timeCost: 2,
  parallelism: 1,
  outputLen: 32,
};

const SCRYPT_MAXMEM = 64 * 1024 * 1024;

export interface PasswordValidationResult {
  valid: boolean;
  errors: string[];
}

export function validatePasswordPolicy(password: string): PasswordValidationResult {
  const errors: string[] = [];
  if (typeof password !== 'string' || password.length < 12) {
    errors.push('Password must be at least 12 characters long.');
  }
  if (typeof password === 'string' && password.length > 128) {
    errors.push('Password must not exceed 128 characters.');
  }
  if (!/[A-Z]/.test(password || '')) {
    errors.push('Include at least one uppercase letter.');
  }
  if (!/[a-z]/.test(password || '')) {
    errors.push('Include at least one lowercase letter.');
  }
  if (!/[0-9]/.test(password || '')) {
    errors.push('Include at least one number.');
  }
  if (!/[^A-Za-z0-9]/.test(password || '')) {
    errors.push('Include at least one special character.');
  }
  return { valid: errors.length === 0, errors };
}

export function normalizeEmail(raw: string): string {
  return String(raw || '').trim().toLowerCase();
}

export function isValidEmailFormat(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254;
}

export function hashPassword(password: string): string {
  return argon2HashSync(password, ARGON2_OPTIONS);
}

export function needsPasswordRehash(storedHash: string): boolean {
  return !storedHash || !storedHash.startsWith('$argon2id$');
}

function verifyLegacyScrypt(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  // ['', 'scrypt', N, r, p, saltHex, hashHex]
  if (parts.length !== 7) return false;
  const N = Number(parts[2]);
  const r = Number(parts[3]);
  const p = Number(parts[4]);
  const salt = Buffer.from(parts[5], 'hex');
  const expected = Buffer.from(parts[6], 'hex');
  if (!salt.length || !expected.length || !N || !r || !p) return false;

  const derived = crypto.scryptSync(password, salt, expected.length, {
    N,
    r,
    p,
    maxmem: SCRYPT_MAXMEM,
  });
  return (
    derived.length === expected.length &&
    crypto.timingSafeEqual(derived, expected)
  );
}

export function verifyPassword(password: string, storedHash: string): boolean {
  try {
    if (!storedHash || typeof password !== 'string') {
      return false;
    }
    if (storedHash.startsWith('$argon2')) {
      return argon2VerifySync(storedHash, password);
    }
    if (storedHash.startsWith('$scrypt$')) {
      return verifyLegacyScrypt(password, storedHash);
    }
    return false;
  } catch {
    return false;
  }
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function generateNumericOtp(digits = 6): string {
  const min = 10 ** (digits - 1);
  const max = 10 ** digits;
  return String(crypto.randomInt(min, max));
}

export function hashSecretValue(value: string): string {
  return crypto
    .createHmac('sha256', config.sessionSecret)
    .update(value)
    .digest('hex');
}

export function hashTokenSha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  try {
    const bufA = Buffer.from(a, 'hex');
    const bufB = Buffer.from(b, 'hex');
    return bufA.length > 0 && bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
  } catch {
    return false;
  }
}

export function parseUserAgent(uaRaw: string | undefined): string {
  const ua = String(uaRaw || '').trim();
  if (!ua) return 'Unknown Client';

  let browser = 'Browser';
  if (/Edg\//i.test(ua)) browser = 'Microsoft Edge';
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Safari\//i.test(ua) && !/Chrome/i.test(ua)) browser = 'Safari';
  else if (/curl\//i.test(ua)) browser = 'cURL';
  else if (/node|undici/i.test(ua)) browser = 'API Client';

  let os = 'Unknown OS';
  if (/Windows NT/i.test(ua)) os = 'Windows';
  else if (/Macintosh|Mac OS X/i.test(ua)) os = 'macOS';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPad|iOS/i.test(ua)) os = 'iOS';
  else if (/Linux/i.test(ua)) os = 'Linux';

  return `${browser} on ${os}`;
}

export function extractClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

export function extractApproxLocation(req: Request): string {
  const city = typeof req.headers['x-appengine-city'] === 'string'
    ? req.headers['x-appengine-city']
    : typeof req.headers['x-vercel-ip-city'] === 'string'
      ? req.headers['x-vercel-ip-city']
      : '';
  const region = typeof req.headers['x-appengine-region'] === 'string'
    ? req.headers['x-appengine-region']
    : '';
  const country = typeof req.headers['cf-ipcountry'] === 'string'
    ? req.headers['cf-ipcountry']
    : typeof req.headers['x-appengine-country'] === 'string'
      ? req.headers['x-appengine-country']
      : typeof req.headers['x-vercel-ip-country'] === 'string'
        ? req.headers['x-vercel-ip-country']
        : '';

  const parts = [city, region, country]
    .map((p) => p.trim())
    .filter((p) => p && p !== 'XX' && p !== 'ZZ');

  if (parts.length > 0) {
    return parts.join(', ');
  }
  return 'Unavailable (not reliably determinable from network headers)';
}
