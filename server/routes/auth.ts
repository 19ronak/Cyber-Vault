import crypto from 'node:crypto';
import express from 'express';
import { config } from '../config.ts';
import {
  changeUserPasswordTransaction,
  clearLoginFailures,
  completeEmailVerification,
  completePasswordResetTransaction,
  createNotification,
  createPendingUserWithVerification,
  createSession,
  DatabaseNotConfiguredError,
  deleteUserAccountTransaction,
  findUserByEmail,
  findUserById,
  findVerificationByTokenHash,
  getLatestActiveVerificationToken,
  getLatestPasswordResetOtp,
  getLoginAttemptStatus,
  incrementResetOtpAttempt,
  incrementVerificationAttempt,
  issuePasswordResetOtp,
  issueVerificationToken,
  listLoginActivity,
  listUserSessions,
  markResetOtpVerified,
  recordLoginActivity,
  recordLoginFailure,
  replaceUnverifiedUserRegistration,
  revokeOtherSessions,
  revokeSessionById,
  toPublicUser,
  updateUserPasswordHash,
  updateUserProfile,
  wasRecentLoginEmailSent,
} from '../db/database.ts';
import {
  constantTimeEqualHex,
  extractApproxLocation,
  extractClientIp,
  generateNumericOtp,
  generateOpaqueToken,
  hashPassword,
  hashSecretValue,
  hashTokenSha256,
  isValidEmailFormat,
  needsPasswordRehash,
  normalizeEmail,
  parseUserAgent,
  validatePasswordPolicy,
  verifyPassword,
} from '../security/authCrypto.ts';
import {
  clearSessionCookies,
  createAuthRateLimiter,
  csrfProtection,
  requireAuth,
  requireDatabase,
  setSessionCookies,
} from '../middleware/auth.ts';
import {
  isSmtpConfigured,
  runEmailDiagnostics,
  sendAccountDeletedEmail,
  sendLoginNotificationEmail,
  sendPasswordChangedEmail,
  sendPasswordResetConfirmedEmail,
  sendPasswordResetOtpEmail,
  sendVerificationEmail,
} from '../services/email/mailer.ts';
import type { EmailDeliveryInfo } from '../../src/types/security.ts';

// Dummy Argon2id hash for constant-work timing when user lookup misses
const DUMMY_PASSWORD_HASH = hashPassword('CyberVault-Dummy-Check#2026!');

// In-memory 60s cooldown maps keyed by normalized email to prevent abuse & timing/existence leaks
const resendCooldownMap = new Map<string, number>();
const resetCooldownMap = new Map<string, number>();
const COOLDOWN_MS = 60_000;

export interface AuthRouterOptions {
  authRateLimitMax?: number;
}

function handleAuthError(res: express.Response, fallbackPrefix: string, err: unknown): void {
  if (err instanceof DatabaseNotConfiguredError) {
    res.status(503).json({ error: err.message });
    return;
  }
  res.status(500).json({
    error: `${fallbackPrefix}: ${(err as Error).message}`,
  });
}

function buildVerifyLink(req: express.Request, token: string): string {
  const configured = config.appUrl;
  let base = configured;
  if (!base) {
    const protoHeader = req.headers['x-forwarded-proto'];
    const proto = Array.isArray(protoHeader)
      ? protoHeader[0]
      : protoHeader || req.protocol || 'http';
    const host =
      (typeof req.headers['x-forwarded-host'] === 'string' &&
        req.headers['x-forwarded-host'].split(',')[0].trim()) ||
      req.headers.host ||
      `localhost:${config.port}`;
    base = `${proto.split(',')[0].trim()}://${host}`;
  }
  return `${base.replace(/\/+$/, '')}/verify-email?token=${encodeURIComponent(token)}`;
}

function defaultUnconfiguredDelivery(): EmailDeliveryInfo {
  const configured = isSmtpConfigured();
  return {
    status: configured ? 'sent' : 'unconfigured',
    configured,
    message: configured
      ? 'If eligible, a verification message has been dispatched.'
      : 'Outbound email delivery is not configured on this server (configure SMTP_HOST or an HTTPS email provider such as RESEND_API_KEY).',
  };
}

export function createAuthRouter(options: AuthRouterOptions = {}): express.Router {
  const router = express.Router();
  const authLimiter = createAuthRateLimiter(options.authRateLimitMax ?? 60);

  router.get('/me', (req, res) => {
    res.json({
      authenticated: Boolean(req.authUser && req.authSession),
      user: req.authUser ? toPublicUser(req.authUser) : null,
      csrfToken: req.authSession?.csrfToken || null,
      smtpConfigured: isSmtpConfigured(),
    });
  });

  router.post('/register', requireDatabase, authLimiter, async (req, res) => {
    try {
      const fullName = String(req.body?.fullName || '').trim();
      const email = normalizeEmail(req.body?.email || '');
      const password = String(req.body?.password || '');
      const acceptTerms = req.body?.acceptTerms === true;

      if (fullName.length < 2 || fullName.length > 100) {
        return res.status(400).json({
          error: 'Full name must be between 2 and 100 characters.',
        });
      }
      if (!isValidEmailFormat(email)) {
        return res.status(400).json({
          error: 'Please enter a valid email address.',
        });
      }
      if (!acceptTerms) {
        return res.status(400).json({
          error: 'You must accept the CyberVault Terms & Security Policy to register.',
        });
      }
      const pwCheck = validatePasswordPolicy(password);
      if (!pwCheck.valid) {
        return res.status(400).json({
          error: pwCheck.errors[0],
          passwordErrors: pwCheck.errors,
        });
      }

      const existing = await findUserByEmail(email);
      if (existing && existing.emailVerified) {
        // Anti-enumeration: never disclose that email is already registered/verified
        return res.status(200).json({
          ok: true,
          verificationRequired: true,
          email,
          message:
            'If this email is eligible for registration, a verification code has been issued.',
          emailDelivery: defaultUnconfiguredDelivery(),
        });
      }

      const now = new Date().toISOString();
      const passwordHash = hashPassword(password);
      const otpCode = generateNumericOtp(6);
      const linkToken = generateOpaqueToken(24);
      const verificationId = `ver_${crypto.randomUUID()}`;
      const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
      const codeHash = hashSecretValue(otpCode);
      const tokenHash = hashTokenSha256(linkToken);

      if (existing && !existing.emailVerified) {
        await replaceUnverifiedUserRegistration({
          userId: existing.id,
          fullName,
          passwordHash,
          verificationId,
          targetEmail: email,
          codeHash,
          tokenHash,
          expiresAt,
          now,
        });
      } else {
        await createPendingUserWithVerification({
          userId: `usr_${crypto.randomUUID()}`,
          fullName,
          email,
          passwordHash,
          verificationId,
          codeHash,
          tokenHash,
          expiresAt,
          now,
        });
      }

      resendCooldownMap.set(email, Date.now());
      const delivery = await sendVerificationEmail({
        to: email,
        fullName,
        otpCode,
        verificationUrl: buildVerifyLink(req, linkToken),
        purpose: 'register',
      });

      return res.status(201).json({
        ok: true,
        verificationRequired: true,
        email,
        message:
          delivery.status === 'sent'
            ? 'Account created. Enter the 6-digit verification code sent to your email address.'
            : 'Account created, awaiting email verification.',
        emailDelivery: delivery,
      });
    } catch (err) {
      return handleAuthError(res, 'Registration could not be completed', err);
    }
  });

  router.post('/verify-email', requireDatabase, authLimiter, async (req, res) => {
    try {
      const rawToken = typeof req.body?.token === 'string' ? req.body.token.trim() : '';
      const email = normalizeEmail(req.body?.email || '');
      const otp = String(req.body?.otp || '').trim();
      const now = new Date().toISOString();

      let tokenRow: Record<string, unknown> | null = null;
      let user = null;

      if (rawToken) {
        tokenRow = await findVerificationByTokenHash(hashTokenSha256(rawToken));
        if (!tokenRow) {
          return res.status(400).json({
            error: 'Verification link is invalid or has already been used.',
          });
        }
        user = await findUserById(String(tokenRow.user_id));
      } else {
        if (!isValidEmailFormat(email) || !/^\d{6}$/.test(otp)) {
          return res.status(400).json({
            error: 'Provide your email address and the 6-digit verification code.',
          });
        }
        user = await findUserByEmail(email);
        if (user) {
          tokenRow = await getLatestActiveVerificationToken(user.id, 'register');
        }
      }

      if (!user || !tokenRow) {
        return res.status(400).json({
          error: 'Invalid or expired verification code.',
        });
      }

      if (String(tokenRow.expires_at) <= now) {
        await incrementVerificationAttempt(String(tokenRow.id), true);
        return res.status(400).json({
          error: 'Verification code has expired. Request a new code to continue.',
        });
      }

      const attempts = Number(tokenRow.attempts || 0);
      const maxAttempts = Number(tokenRow.max_attempts || 5);
      if (attempts >= maxAttempts) {
        await incrementVerificationAttempt(String(tokenRow.id), true);
        return res.status(400).json({
          error: 'Maximum verification attempts reached. Request a new verification code.',
        });
      }

      if (!rawToken) {
        const otpMatch = constantTimeEqualHex(
          hashSecretValue(otp),
          String(tokenRow.code_hash)
        );
        if (!otpMatch) {
          const exhausted = attempts + 1 >= maxAttempts;
          await incrementVerificationAttempt(String(tokenRow.id), exhausted);
          return res.status(400).json({
            error: exhausted
              ? 'Too many incorrect attempts. Please request a new verification code.'
              : 'Invalid verification code. Please check the digits and try again.',
          });
        }
      }

      const purpose = String(tokenRow.purpose) === 'email_change' ? 'email_change' : 'register';
      await completeEmailVerification({
        tokenId: String(tokenRow.id),
        userId: user.id,
        purpose,
        targetEmail: String(tokenRow.target_email),
        now,
      });

      const updatedUser = await findUserById(user.id);
      if (!updatedUser) {
        return res.status(404).json({ error: 'Account could not be loaded after verification.' });
      }

      await createNotification({
        userId: updatedUser.id,
        title:
          purpose === 'email_change'
            ? 'Email address confirmed'
            : 'Workspace email verified',
        message:
          purpose === 'email_change'
            ? `Your primary account email was updated to ${updatedUser.email}.`
            : 'Your CyberVault account is verified and ready for threat investigations.',
        severity: 'success',
        category: 'account',
        linkPath: '/settings?tab=security',
      });

      // Automatically establish an authenticated session on registration verification
      let csrfToken = req.authSession?.csrfToken || null;
      if (!req.authSession || req.authUser?.id !== updatedUser.id) {
        const sessionToken = generateOpaqueToken(32);
        csrfToken = generateOpaqueToken(24);
        const sessionId = `ses_${crypto.randomUUID()}`;
        const deviceLabel = parseUserAgent(req.headers['user-agent']);
        const ipAddress = extractClientIp(req);
        await createSession({
          id: sessionId,
          userId: updatedUser.id,
          tokenHash: hashTokenSha256(sessionToken),
          csrfToken,
          userAgent: String(req.headers['user-agent'] || ''),
          ipAddress,
          deviceLabel,
          rememberMe: false,
          expiresAt: new Date(Date.now() + 24 * 3600_000).toISOString(),
          now,
        });
        setSessionCookies(req, res, sessionToken, csrfToken, false);
      }

      return res.json({
        verified: true,
        authenticated: true,
        user: toPublicUser(updatedUser),
        csrfToken,
      });
    } catch (err) {
      return handleAuthError(res, 'Verification failed', err);
    }
  });

  router.post('/resend-verification', requireDatabase, authLimiter, async (req, res) => {
    try {
      const email = normalizeEmail(req.body?.email || '');
      if (!isValidEmailFormat(email)) {
        return res.status(400).json({ error: 'Please provide a valid email address.' });
      }

      const lastSentAt = resendCooldownMap.get(email) || 0;
      const elapsed = Date.now() - lastSentAt;
      if (elapsed < COOLDOWN_MS) {
        const remainingSec = Math.ceil((COOLDOWN_MS - elapsed) / 1000);
        return res.status(429).json({
          error: `Please wait ${remainingSec} seconds before requesting another verification email.`,
          cooldownSeconds: remainingSec,
        });
      }
      resendCooldownMap.set(email, Date.now());

      const user = await findUserByEmail(email);
      if (!user || user.emailVerified) {
        return res.json({
          ok: true,
          message:
            'If an unverified account matches that address, a new verification code has been issued.',
          emailDelivery: defaultUnconfiguredDelivery(),
        });
      }

      const now = new Date().toISOString();
      const otpCode = generateNumericOtp(6);
      const linkToken = generateOpaqueToken(24);
      await issueVerificationToken({
        id: `ver_${crypto.randomUUID()}`,
        userId: user.id,
        targetEmail: user.email,
        purpose: 'register',
        codeHash: hashSecretValue(otpCode),
        tokenHash: hashTokenSha256(linkToken),
        expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
        now,
      });

      const delivery = await sendVerificationEmail({
        to: user.email,
        fullName: user.fullName,
        otpCode,
        verificationUrl: buildVerifyLink(req, linkToken),
        purpose: 'register',
      });

      return res.json({
        ok: true,
        message:
          delivery.status === 'sent'
            ? 'A new verification code has been sent to your email.'
            : delivery.status === 'failed'
              ? delivery.message
              : 'Verification code regenerated, but outbound email is not configured on this server.',
        emailDelivery: delivery,
      });
    } catch (err) {
      return handleAuthError(res, 'Failed to resend verification email', err);
    }
  });

  router.post('/login', requireDatabase, authLimiter, async (req, res) => {
    try {
      const email = normalizeEmail(req.body?.email || '');
      const password = String(req.body?.password || '');
      const rememberMe = req.body?.rememberMe === true;

      if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required.' });
      }

      const attemptKey = `login:${email}`;
      const attemptStatus = await getLoginAttemptStatus(attemptKey);
      if (attemptStatus.locked) {
        return res.status(429).json({
          error:
            'Too many failed sign-in attempts. For account safety, sign-in is temporarily locked for 15 minutes.',
        });
      }

      const user = await findUserByEmail(email);
      const passwordOk = user
        ? verifyPassword(password, user.passwordHash)
        : verifyPassword(password, DUMMY_PASSWORD_HASH) && false;

      if (!user || !passwordOk) {
        await recordLoginFailure(attemptKey, 5, 15);
        return res.status(401).json({
          error: 'Invalid email or password.',
        });
      }

      if (!user.emailVerified) {
        return res.status(403).json({
          error: 'Please verify your email address before signing in.',
          requiresVerification: true,
          email: user.email,
        });
      }

      await clearLoginFailures(attemptKey);

      // Transparently migrate legacy scrypt password hashes to Argon2id on sign-in
      if (needsPasswordRehash(user.passwordHash)) {
        await updateUserPasswordHash(user.id, hashPassword(password));
      }

      const now = new Date().toISOString();
      const sessionToken = generateOpaqueToken(32);
      const csrfToken = generateOpaqueToken(24);
      const sessionId = `ses_${crypto.randomUUID()}`;
      const deviceLabel = parseUserAgent(req.headers['user-agent']);
      const ipAddress = extractClientIp(req);
      const locationSummary = extractApproxLocation(req);
      const expiresAt = new Date(
        Date.now() + (rememberMe ? 30 * 24 * 3600_000 : 24 * 3600_000)
      ).toISOString();

      await createSession({
        id: sessionId,
        userId: user.id,
        tokenHash: hashTokenSha256(sessionToken),
        csrfToken,
        userAgent: String(req.headers['user-agent'] || ''),
        ipAddress,
        deviceLabel,
        rememberMe,
        expiresAt,
        now,
      });

      setSessionCookies(req, res, sessionToken, csrfToken, rememberMe);

      let emailDelivery: EmailDeliveryInfo;
      if (!user.loginNotificationsEnabled) {
        emailDelivery = {
          status: 'disabled',
          configured: isSmtpConfigured(),
          message: 'Login notification emails are disabled in your security settings.',
        };
      } else if (await wasRecentLoginEmailSent(user.id, ipAddress, deviceLabel, 15)) {
        emailDelivery = {
          status: 'throttled',
          configured: isSmtpConfigured(),
          message: 'Recent alert already sent for this device and IP within 15 minutes.',
        };
      } else {
        const resEmail = await sendLoginNotificationEmail({
          to: user.email,
          fullName: user.fullName,
          email: user.email,
          timestamp: now,
          device: deviceLabel,
          location: locationSummary,
        });
        emailDelivery = resEmail;
      }

      await recordLoginActivity({
        userId: user.id,
        email: user.email,
        ipAddress,
        userAgent: String(req.headers['user-agent'] || ''),
        deviceLabel,
        locationSummary,
        status: 'success',
        emailNotificationStatus: emailDelivery.status,
        now,
      });

      await createNotification({
        userId: user.id,
        title: 'New login detected',
        message: `Signed in from ${deviceLabel} (${ipAddress}).`,
        severity: 'info',
        category: 'security',
        linkPath: '/settings?tab=security',
        createdAt: now,
      });

      return res.json({
        authenticated: true,
        user: toPublicUser(user),
        csrfToken,
        emailDelivery,
      });
    } catch (err) {
      return handleAuthError(res, 'Sign-in failed', err);
    }
  });

  router.post('/logout', csrfProtection, async (req, res) => {
    try {
      if (req.authSession && req.authUser) {
        await revokeSessionById(req.authSession.sessionId, req.authUser.id);
      }
      clearSessionCookies(req, res);
      return res.json({ ok: true, authenticated: false });
    } catch (err) {
      return handleAuthError(res, 'Sign-out failed', err);
    }
  });

  router.post('/forgot-password', requireDatabase, authLimiter, async (req, res) => {
    try {
      const email = normalizeEmail(req.body?.email || '');
      if (!isValidEmailFormat(email)) {
        return res.status(400).json({ error: 'Please enter a valid email address.' });
      }

      const lastSent = resetCooldownMap.get(email) || 0;
      const elapsed = Date.now() - lastSent;
      if (elapsed < COOLDOWN_MS) {
        const remainingSec = Math.ceil((COOLDOWN_MS - elapsed) / 1000);
        return res.status(429).json({
          error: `Please wait ${remainingSec} seconds before requesting another recovery code.`,
          cooldownSeconds: remainingSec,
        });
      }
      resetCooldownMap.set(email, Date.now());

      const user = await findUserByEmail(email);
      if (!user) {
        return res.json({
          ok: true,
          message:
            'If an account is associated with this email, a 6-digit recovery code has been sent.',
          emailDelivery: defaultUnconfiguredDelivery(),
        });
      }

      const now = new Date().toISOString();
      const otpCode = generateNumericOtp(6);
      await issuePasswordResetOtp({
        id: `rst_${crypto.randomUUID()}`,
        userId: user.id,
        otpHash: hashSecretValue(otpCode),
        expiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
        now,
      });

      const delivery = await sendPasswordResetOtpEmail({
        to: user.email,
        fullName: user.fullName,
        otpCode,
      });

      return res.json({
        ok: true,
        message:
          delivery.status === 'sent'
            ? 'If an account is associated with this email, a 6-digit recovery code has been sent.'
            : delivery.status === 'failed'
              ? delivery.message
              : 'Recovery code generated, but outbound email is not configured on this server.',
        emailDelivery: delivery,
      });
    } catch (err) {
      return handleAuthError(res, 'Password recovery request failed', err);
    }
  });

  router.post('/verify-reset-otp', requireDatabase, authLimiter, async (req, res) => {
    try {
      const email = normalizeEmail(req.body?.email || '');
      const otp = String(req.body?.otp || '').trim();
      if (!isValidEmailFormat(email) || !/^\d{6}$/.test(otp)) {
        return res.status(400).json({
          error: 'Enter your email address and the 6-digit recovery code.',
        });
      }

      const user = await findUserByEmail(email);
      const otpRow = user ? await getLatestPasswordResetOtp(user.id) : null;
      const now = new Date().toISOString();

      if (!user || !otpRow) {
        return res.status(400).json({ error: 'Invalid or expired recovery code.' });
      }
      if (String(otpRow.expires_at) <= now) {
        await incrementResetOtpAttempt(String(otpRow.id), true);
        return res.status(400).json({
          error: 'Recovery code has expired (valid for 5 minutes). Request a new code.',
        });
      }

      const attempts = Number(otpRow.attempts || 0);
      const maxAttempts = Number(otpRow.max_attempts || 5);
      if (attempts >= maxAttempts) {
        await incrementResetOtpAttempt(String(otpRow.id), true);
        return res.status(400).json({
          error: 'Maximum OTP verification attempts exceeded. Request a new code.',
        });
      }

      const matched = constantTimeEqualHex(
        hashSecretValue(otp),
        String(otpRow.otp_hash)
      );
      if (!matched) {
        const exhausted = attempts + 1 >= maxAttempts;
        await incrementResetOtpAttempt(String(otpRow.id), exhausted);
        return res.status(400).json({
          error: exhausted
            ? 'Too many incorrect codes. Please request a new recovery code.'
            : 'Invalid recovery code.',
        });
      }

      const resetToken = generateOpaqueToken(24);
      await markResetOtpVerified(
        String(otpRow.id),
        hashTokenSha256(resetToken),
        now
      );

      return res.json({ verified: true, resetToken });
    } catch (err) {
      return handleAuthError(res, 'Recovery verification failed', err);
    }
  });

  router.post('/reset-password', requireDatabase, authLimiter, async (req, res) => {
    try {
      const email = normalizeEmail(req.body?.email || '');
      const resetToken = String(req.body?.resetToken || '').trim();
      const newPassword = String(req.body?.newPassword || '');

      if (!isValidEmailFormat(email) || !resetToken) {
        return res.status(400).json({ error: 'Invalid password reset request.' });
      }
      const pwCheck = validatePasswordPolicy(newPassword);
      if (!pwCheck.valid) {
        return res.status(400).json({
          error: pwCheck.errors[0],
          passwordErrors: pwCheck.errors,
        });
      }

      const user = await findUserByEmail(email);
      const otpRow = user ? await getLatestPasswordResetOtp(user.id) : null;
      const now = new Date().toISOString();

      if (
        !user ||
        !otpRow ||
        !otpRow.verified_at ||
        !otpRow.reset_grant_hash ||
        String(otpRow.expires_at) <= now
      ) {
        return res.status(400).json({
          error: 'Password reset session expired or invalid. Request a new recovery code.',
        });
      }

      const grantOk = constantTimeEqualHex(
        hashTokenSha256(resetToken),
        String(otpRow.reset_grant_hash)
      );
      if (!grantOk) {
        return res.status(400).json({ error: 'Invalid password reset authorization token.' });
      }

      const newPasswordHash = hashPassword(newPassword);
      await completePasswordResetTransaction({
        otpId: String(otpRow.id),
        userId: user.id,
        newPasswordHash,
        now,
      });

      const delivery = await sendPasswordResetConfirmedEmail({
        to: user.email,
        fullName: user.fullName,
        timestamp: now,
      });

      await createNotification({
        userId: user.id,
        title: 'Password reset completed',
        message: 'Your password was reset via recovery code and all previous sessions were signed out.',
        severity: 'warning',
        category: 'security',
        linkPath: '/settings?tab=security',
        createdAt: now,
      });

      return res.json({
        ok: true,
        message: 'Password updated successfully. You can now sign in with your new password.',
        emailDelivery: delivery,
      });
    } catch (err) {
      return handleAuthError(res, 'Password reset failed', err);
    }
  });

  // ==================== AUTHENTICATED ACCOUNT MANAGEMENT ====================

  router.patch('/profile', requireAuth, csrfProtection, async (req, res) => {
    try {
      const user = req.authUser!;
      const fullName =
        typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : undefined;
      const loginNotificationsEnabled =
        typeof req.body?.loginNotificationsEnabled === 'boolean'
          ? req.body.loginNotificationsEnabled
          : undefined;
      const requestedEmail =
        typeof req.body?.email === 'string' ? normalizeEmail(req.body.email) : undefined;
      const currentPassword = String(req.body?.currentPassword || '');

      if (fullName !== undefined && (fullName.length < 2 || fullName.length > 100)) {
        return res.status(400).json({ error: 'Full name must be between 2 and 100 characters.' });
      }

      let updated = await updateUserProfile(user.id, {
        fullName,
        loginNotificationsEnabled,
      });
      if (!updated) {
        return res.status(404).json({ error: 'Account not found.' });
      }

      let emailChangeInitiated = false;
      let emailDelivery: EmailDeliveryInfo | undefined;

      if (requestedEmail && requestedEmail !== user.email) {
        if (!isValidEmailFormat(requestedEmail)) {
          return res.status(400).json({ error: 'Enter a valid new email address.' });
        }
        if (!currentPassword || !verifyPassword(currentPassword, user.passwordHash)) {
          return res.status(403).json({
            error: 'Current password verification is required to change your email address.',
          });
        }
        const existingOwner = await findUserByEmail(requestedEmail);
        if (existingOwner && existingOwner.id !== user.id) {
          return res.status(409).json({
            error: 'That email address cannot be assigned to this account.',
          });
        }

        const now = new Date().toISOString();
        const otpCode = generateNumericOtp(6);
        const linkToken = generateOpaqueToken(24);
        await issueVerificationToken({
          id: `ver_${crypto.randomUUID()}`,
          userId: user.id,
          targetEmail: requestedEmail,
          purpose: 'email_change',
          codeHash: hashSecretValue(otpCode),
          tokenHash: hashTokenSha256(linkToken),
          expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
          now,
          setPendingEmail: true,
        });

        emailDelivery = await sendVerificationEmail({
          to: requestedEmail,
          fullName: updated.fullName,
          otpCode,
          verificationUrl: buildVerifyLink(req, linkToken),
          purpose: 'email_change',
        });
        emailChangeInitiated = true;
        updated = (await findUserById(user.id)) || updated;
      }

      return res.json({
        user: toPublicUser(updated),
        emailChangeInitiated,
        emailDelivery,
      });
    } catch (err) {
      return handleAuthError(res, 'Failed to update profile', err);
    }
  });

  router.post('/verify-email-change', requireAuth, csrfProtection, async (req, res) => {
    try {
      const user = req.authUser!;
      const otp = String(req.body?.otp || '').trim();
      if (!/^\d{6}$/.test(otp)) {
        return res.status(400).json({ error: 'Enter the 6-digit email confirmation code.' });
      }
      const tokenRow = await getLatestActiveVerificationToken(user.id, 'email_change');
      const now = new Date().toISOString();
      if (!tokenRow) {
        return res.status(400).json({ error: 'No pending email change request found.' });
      }
      if (String(tokenRow.expires_at) <= now) {
        await incrementVerificationAttempt(String(tokenRow.id), true);
        return res.status(400).json({ error: 'Confirmation code expired. Submit the new email again.' });
      }
      const attempts = Number(tokenRow.attempts || 0);
      const maxAttempts = Number(tokenRow.max_attempts || 5);
      if (attempts >= maxAttempts) {
        await incrementVerificationAttempt(String(tokenRow.id), true);
        return res.status(400).json({ error: 'Maximum verification attempts exceeded.' });
      }
      if (!constantTimeEqualHex(hashSecretValue(otp), String(tokenRow.code_hash))) {
        await incrementVerificationAttempt(String(tokenRow.id), attempts + 1 >= maxAttempts);
        return res.status(400).json({ error: 'Invalid confirmation code.' });
      }

      await completeEmailVerification({
        tokenId: String(tokenRow.id),
        userId: user.id,
        purpose: 'email_change',
        targetEmail: String(tokenRow.target_email),
        now,
      });
      const updatedUser = await findUserById(user.id);
      if (!updatedUser) {
        return res.status(404).json({ error: 'Account not found.' });
      }
      await createNotification({
        userId: updatedUser.id,
        title: 'Primary email updated',
        message: `Your account email was updated to ${updatedUser.email}.`,
        severity: 'success',
        category: 'account',
        linkPath: '/settings?tab=profile',
        createdAt: now,
      });

      return res.json({ verified: true, user: toPublicUser(updatedUser) });
    } catch (err) {
      return handleAuthError(res, 'Email confirmation failed', err);
    }
  });

  router.post('/change-password', requireAuth, csrfProtection, async (req, res) => {
    try {
      const user = req.authUser!;
      const session = req.authSession!;
      const currentPassword = String(req.body?.currentPassword || '');
      const newPassword = String(req.body?.newPassword || '');

      if (!currentPassword || !verifyPassword(currentPassword, user.passwordHash)) {
        return res.status(403).json({ error: 'Current password is incorrect.' });
      }
      const pwCheck = validatePasswordPolicy(newPassword);
      if (!pwCheck.valid) {
        return res.status(400).json({
          error: pwCheck.errors[0],
          passwordErrors: pwCheck.errors,
        });
      }
      if (verifyPassword(newPassword, user.passwordHash)) {
        return res.status(400).json({
          error: 'New password must be different from your current password.',
        });
      }

      const now = new Date().toISOString();
      const newSessionToken = generateOpaqueToken(32);
      const newCsrfToken = generateOpaqueToken(24);
      const newPasswordHash = hashPassword(newPassword);

      await changeUserPasswordTransaction({
        userId: user.id,
        newPasswordHash,
        currentSessionId: session.sessionId,
        newSessionTokenHash: hashTokenSha256(newSessionToken),
        newCsrfToken,
        now,
      });

      setSessionCookies(req, res, newSessionToken, newCsrfToken, session.rememberMe);

      const deviceLabel = parseUserAgent(req.headers['user-agent']);
      const delivery = await sendPasswordChangedEmail({
        to: user.email,
        fullName: user.fullName,
        timestamp: now,
        device: deviceLabel,
      });

      const notification = await createNotification({
        userId: user.id,
        title: 'Password successfully changed',
        message: 'Your account password was updated and all other active sessions were signed out.',
        severity: 'warning',
        category: 'security',
        linkPath: '/settings?tab=security',
        createdAt: now,
      });

      const refreshedUser = (await findUserById(user.id)) || user;

      return res.json({
        ok: true,
        csrfToken: newCsrfToken,
        user: toPublicUser(refreshedUser),
        emailDelivery: delivery,
        notification,
      });
    } catch (err) {
      return handleAuthError(res, 'Password update failed', err);
    }
  });

  router.get('/sessions', requireAuth, async (req, res) => {
    try {
      const sessions = await listUserSessions(req.authUser!.id, req.authSession!.sessionId);
      return res.json({ sessions });
    } catch (err) {
      return handleAuthError(res, 'Failed to list sessions', err);
    }
  });

  router.delete('/sessions/:id', requireAuth, csrfProtection, async (req, res) => {
    try {
      const targetId = req.params.id;
      const isCurrent = targetId === req.authSession!.sessionId;
      const revoked = await revokeSessionById(targetId, req.authUser!.id);
      if (!revoked) {
        return res.status(404).json({ error: 'Session not found.' });
      }
      if (isCurrent) {
        clearSessionCookies(req, res);
      }
      return res.json({ revoked: true, currentRevoked: isCurrent });
    } catch (err) {
      return handleAuthError(res, 'Failed to revoke session', err);
    }
  });

  router.post('/sessions/revoke-others', requireAuth, csrfProtection, async (req, res) => {
    try {
      const revokedCount = await revokeOtherSessions(
        req.authUser!.id,
        req.authSession!.sessionId
      );
      return res.json({ revokedCount });
    } catch (err) {
      return handleAuthError(res, 'Failed to revoke other sessions', err);
    }
  });

  router.get('/login-activity', requireAuth, async (req, res) => {
    try {
      const activity = await listLoginActivity(req.authUser!.id, 25);
      return res.json({ activity });
    } catch (err) {
      return handleAuthError(res, 'Failed to load login activity', err);
    }
  });

  router.post('/delete-account', requireAuth, csrfProtection, async (req, res) => {
    try {
      const user = req.authUser!;
      const password = String(req.body?.password || '');
      const confirmation = String(req.body?.confirmation || '').trim();

      if (confirmation !== 'DELETE') {
        return res.status(400).json({
          error: 'Type DELETE exactly to confirm permanent account deletion.',
        });
      }
      if (!password || !verifyPassword(password, user.passwordHash)) {
        return res.status(403).json({ error: 'Password verification failed.' });
      }

      const targetEmail = user.email;
      const fullName = user.fullName;
      const now = new Date().toISOString();

      await deleteUserAccountTransaction(user.id);
      clearSessionCookies(req, res);

      const emailDelivery = await sendAccountDeletedEmail({
        to: targetEmail,
        fullName,
        timestamp: now,
      });

      return res.json({
        deleted: true,
        emailDelivery,
      });
    } catch (err) {
      return handleAuthError(res, 'Account deletion failed', err);
    }
  });

  router.get('/email-diagnostics', requireAuth, authLimiter, async (_req, res) => {
    try {
      const report = await runEmailDiagnostics();
      return res.json({ report });
    } catch (err) {
      return handleAuthError(res, 'Email diagnostic check failed', err);
    }
  });

  router.post(
    '/email-diagnostics/test',
    requireAuth,
    csrfProtection,
    authLimiter,
    async (req, res) => {
      try {
        // Always restrict live diagnostic test sends to the authenticated user's own email
        const report = await runEmailDiagnostics({
          sendTestTo: req.authUser!.email,
        });
        return res.json({ report });
      } catch (err) {
        return handleAuthError(res, 'Email diagnostic test send failed', err);
      }
    }
  );

  return router;
}
