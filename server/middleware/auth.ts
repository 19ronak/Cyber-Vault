import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import { config } from '../config.ts';
import {
  DatabaseNotConfiguredError,
  findValidSessionByTokenHash,
  isDatabaseConfigured,
  touchSession,
  type DbUserRow,
} from '../db/database.ts';
import { hashTokenSha256 } from '../security/authCrypto.ts';

export const SESSION_COOKIE_NAME = 'cv_session';
export const CSRF_COOKIE_NAME = 'cv_csrf';

export interface ActiveSessionContext {
  sessionId: string;
  userId: string;
  csrfToken: string;
  rememberMe: boolean;
  expiresAt: string;
}

declare global {
  namespace Express {
    interface Request {
      authSession?: ActiveSessionContext;
      authUser?: DbUserRow;
    }
  }
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(rawVal);
    } catch {
      result[key] = rawVal;
    }
  }
  return result;
}

export function isSecureRequest(req: Request): boolean {
  const protoHeader = req.headers['x-forwarded-proto'];
  const proto = Array.isArray(protoHeader) ? protoHeader[0] : protoHeader;
  return Boolean(req.secure || (proto && proto.split(',')[0].trim() === 'https'));
}

export function setSessionCookies(
  req: Request,
  res: Response,
  sessionToken: string,
  csrfToken: string,
  rememberMe: boolean
): void {
  const secure = isSecureRequest(req);
  const maxAgeMs = rememberMe ? 30 * 24 * 3600_000 : 24 * 3600_000;
  const cookieAttrs = secure
    ? {
        secure: true,
        sameSite: 'none' as const,
        partitioned: true,
        path: '/',
        maxAge: maxAgeMs,
      }
    : {
        secure: false,
        sameSite: 'lax' as const,
        path: '/',
        maxAge: maxAgeMs,
      };

  res.cookie(SESSION_COOKIE_NAME, sessionToken, {
    ...cookieAttrs,
    httpOnly: true,
  });

  res.cookie(CSRF_COOKIE_NAME, csrfToken, {
    ...cookieAttrs,
    httpOnly: false,
  });
}

export function clearSessionCookies(req: Request, res: Response): void {
  const secure = isSecureRequest(req);
  const baseAttrs = secure
    ? {
        secure: true,
        sameSite: 'none' as const,
        partitioned: true,
        path: '/',
      }
    : {
        secure: false,
        sameSite: 'lax' as const,
        path: '/',
      };
  res.clearCookie(SESSION_COOKIE_NAME, { ...baseAttrs, httpOnly: true });
  res.clearCookie(CSRF_COOKIE_NAME, { ...baseAttrs, httpOnly: false });
}

export function requireDatabase(_req: Request, res: Response, next: NextFunction): void {
  if (!isDatabaseConfigured()) {
    res.status(503).json({
      error:
        'PostgreSQL database is not configured. Set DATABASE_URL to connect to Supabase PostgreSQL.',
    });
    return;
  }
  next();
}

export async function attachSession(
  req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!isDatabaseConfigured()) {
      next();
      return;
    }
    const cookies = parseCookies(req.headers.cookie);
    const rawSession = cookies[SESSION_COOKIE_NAME];
    if (!rawSession || rawSession.length < 16) {
      next();
      return;
    }
    const tokenHash = hashTokenSha256(rawSession);
    const found = await findValidSessionByTokenHash(tokenHash);
    if (!found) {
      next();
      return;
    }
    req.authSession = {
      sessionId: found.sessionId,
      userId: found.userId,
      csrfToken: found.csrfToken,
      rememberMe: found.rememberMe,
      expiresAt: found.expiresAt,
    };
    req.authUser = found.user;
    await touchSession(found.sessionId);
  } catch (err) {
    if (!(err instanceof DatabaseNotConfiguredError)) {
      console.error('[CyberVault Auth] Failed to resolve session:', (err as Error).message);
    }
  }
  next();
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!isDatabaseConfigured()) {
    res.status(503).json({
      error:
        'PostgreSQL database is not configured. Set DATABASE_URL to connect to Supabase PostgreSQL.',
    });
    return;
  }
  if (!req.authUser || !req.authSession) {
    res.status(401).json({
      error: 'Authentication required. Please sign in to continue.',
    });
    return;
  }
  next();
}

function getExpectedOriginHosts(req: Request): string[] {
  const hosts: string[] = [];
  const xfHost = req.headers['x-forwarded-host'];
  if (typeof xfHost === 'string' && xfHost.trim()) {
    hosts.push(xfHost.split(',')[0].trim().toLowerCase());
  }
  if (typeof req.headers.host === 'string' && req.headers.host.trim()) {
    hosts.push(req.headers.host.trim().toLowerCase());
  }
  return hosts;
}

export function csrfProtection(req: Request, res: Response, next: NextFunction): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  // Only enforce session CSRF checks when authenticated via session cookie
  if (!req.authSession) {
    next();
    return;
  }

  const originHeader = req.headers.origin;
  if (typeof originHeader === 'string' && originHeader.trim()) {
    try {
      const parsedOrigin = new URL(originHeader);
      const originHost = parsedOrigin.host.toLowerCase();
      const originExact = parsedOrigin.origin.toLowerCase();
      const expectedHosts = getExpectedOriginHosts(req);
      const allowlistedOrigins = config.corsAllowedOrigins;

      const hostMatches = expectedHosts.includes(originHost);
      const originAllowlisted = allowlistedOrigins.includes(originExact);

      if ((expectedHosts.length > 0 || allowlistedOrigins.length > 0) && !hostMatches && !originAllowlisted) {
        res.status(403).json({
          error: 'Cross-origin request rejected by CSRF protection.',
        });
        return;
      }
    } catch {
      res.status(403).json({
        error: 'Malformed Origin header rejected by CSRF protection.',
      });
      return;
    }
  }

  const headerTokenRaw = req.headers['x-csrf-token'];
  const headerToken = Array.isArray(headerTokenRaw) ? headerTokenRaw[0] : headerTokenRaw;
  if (!headerToken) {
    res.status(403).json({
      error: 'Missing CSRF security token. Refresh your session and try again.',
    });
    return;
  }

  const a = Buffer.from(headerToken, 'utf8');
  const b = Buffer.from(req.authSession.csrfToken, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    res.status(403).json({
      error: 'Invalid CSRF security token. Refresh your session and try again.',
    });
    return;
  }

  next();
}

export function createAuthRateLimiter(maxRequests = 40) {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    max: maxRequests,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: 'Too many authentication requests from this address. Please wait before trying again.',
    },
  });
}
