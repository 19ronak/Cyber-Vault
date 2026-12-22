import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import type pg from 'pg';
import type { Server } from 'node:http';
import { createCyberVaultApp } from '../../server.ts';
import { getMailRuntimeConfig } from '../config.ts';
import { closeDbForTests, createDatabasePool, initializeDatabase } from '../db/database.ts';
import { hashPassword, needsPasswordRehash, verifyPassword } from '../security/authCrypto.ts';
import {
  deliverEmail,
  runEmailDiagnostics,
  setCustomMailTransportForTests,
} from '../services/email/mailer.ts';
import {
  authedFetch,
  registerAndVerifyUser,
  TestMailbox,
  type TestSessionAgent,
} from './testAuthHelper.ts';
import {
  cleanupTestUsersByEmails,
  getTestDatabaseUrl,
  setupTestPostgres,
  teardownTestPostgres,
} from './testDbHelper.ts';

let server: Server | null = null;
let baseUrl = '';
let pgPool: pg.Pool | null = null;
const mailbox = new TestMailbox();
const TEST_EMAILS = [
  'weak@cybervault.test',
  'verifyflow@cybervault.test',
  'lockout@cybervault.test',
  'alice@cybervault.test',
  'bob@cybervault.test',
  'lifecycle@cybervault.test',
  'diaguser@cybervault.test',
  'failmail@cybervault.test',
  'argon2test@cybervault.test',
  'persist-restart@cybervault.test',
];

async function startTestHttpServer(): Promise<{ server: Server; url: string }> {
  const app = createCyberVaultApp({ scanRateLimitMax: 200, authRateLimitMax: 200 });
  let url = '';
  const httpServer = await new Promise<Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      if (addr && typeof addr === 'object') {
        url = `http://127.0.0.1:${addr.port}`;
      }
      resolve(s);
    });
  });
  return { server: httpServer, url };
}

before(async () => {
  mailbox.install();
  pgPool = await setupTestPostgres();
  if (!pgPool) {
    console.warn(
      '[auth.test] TEST_DATABASE_URL / DATABASE_URL not set — live PostgreSQL auth tests will be skipped.'
    );
    return;
  }
  await cleanupTestUsersByEmails(pgPool, TEST_EMAILS);
  const started = await startTestHttpServer();
  server = started.server;
  baseUrl = started.url;
});

after(async () => {
  mailbox.uninstall();
  if (server) {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
  }
  await teardownTestPostgres(pgPool, TEST_EMAILS);
});

describe('CyberVault Authentication, Isolation, Security Alerts & Account Lifecycle', () => {
  it('blocks unauthenticated access to protected endpoints', async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');
    const unauthDash = await fetch(`${baseUrl}/api/dashboard`);
    assert.equal(unauthDash.status, 401);

    const unauthScans = await fetch(`${baseUrl}/api/scans`);
    assert.equal(unauthScans.status, 401);

    const unauthNotif = await fetch(`${baseUrl}/api/notifications`);
    assert.equal(unauthNotif.status, 401);
  });

  it('enforces strong password policy on registration', async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');
    const weakRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Weak User',
        email: 'weak@cybervault.test',
        password: 'password123',
        acceptTerms: true,
      }),
    });
    assert.equal(weakRes.status, 400);
  });

  it('prevents sign-in before verification, enforces brute-force lockout, and protects against email enumeration', async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');
    const email = 'verifyflow@cybervault.test';
    const password = 'VerifyFlow#2026!';
    const reg = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: 'Verify Flow',
        email,
        password,
        acceptTerms: true,
      }),
    });
    assert.equal(reg.status, 201);
    const regData = (await reg.json()) as { emailDelivery: { status: string }; otp?: string };
    assert.equal(regData.emailDelivery.status, 'sent');
    assert.equal(regData.otp, undefined);

    // Unverified login blocked even with valid password
    const unverifiedLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(unverifiedLogin.status, 403);

    // Wrong password returns same generic error as unknown email
    const badPw = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: 'WrongPassword#99!' }),
    });
    assert.equal(badPw.status, 401);
    const badPwBody = (await badPw.json()) as { error: string };
    assert.equal(badPwBody.error, 'Invalid email or password.');

    const unknownRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'nobody@cybervault.test', password: 'WrongPassword#99!' }),
    });
    assert.equal(unknownRes.status, 401);
    const unknownBody = (await unknownRes.json()) as { error: string };
    assert.equal(unknownBody.error, badPwBody.error);

    // Brute force lockout after 5 failures on test user
    for (let i = 0; i < 5; i++) {
      await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'lockout@cybervault.test', password: 'Bad#Password1' }),
      });
    }
    const lockedRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'lockout@cybervault.test', password: 'Bad#Password1' }),
    });
    assert.equal(lockedRes.status, 429);
  });

  it('isolates user scans, PDF reports, notifications, and enforces CSRF tokens', async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');
    const userA = await registerAndVerifyUser(baseUrl, mailbox, {
      fullName: 'Alice Analyst',
      email: 'alice@cybervault.test',
      password: 'AliceSecure#2026!',
    });
    const userB = await registerAndVerifyUser(baseUrl, mailbox, {
      fullName: 'Bob Analyst',
      email: 'bob@cybervault.test',
      password: 'BobSecure#2026!',
    });

    // Missing CSRF rejected on mutating authenticated request
    const missingCsrf = await fetch(`${baseUrl}/api/linkshield/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: userA.cookieHeader,
      },
      body: JSON.stringify({ url: 'https://example.com', enableRedirectInspection: false }),
    });
    assert.equal(missingCsrf.status, 403);

    // Alice runs a scan
    const scanRes = await authedFetch(baseUrl, userA, '/api/linkshield/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: 'https://example.com/alice-private',
        enableRedirectInspection: false,
        enableExternalIntel: false,
      }),
    });
    assert.equal(scanRes.status, 201);
    const { scans } = (await scanRes.json()) as { scans: Array<{ id: string }> };
    const aliceScanId = scans[0].id;

    // Bob cannot view, download PDF for, or delete Alice's scan
    const bobGet = await authedFetch(baseUrl, userB, `/api/scans/${aliceScanId}`);
    assert.equal(bobGet.status, 404);

    const bobPdf = await authedFetch(baseUrl, userB, `/api/scans/${aliceScanId}/report.pdf`);
    assert.equal(bobPdf.status, 404);

    const bobDel = await authedFetch(baseUrl, userB, `/api/scans/${aliceScanId}`, {
      method: 'DELETE',
    });
    assert.equal(bobDel.status, 404);

    const bobList = await authedFetch(baseUrl, userB, '/api/scans');
    const bobListData = (await bobList.json()) as { items: any[] };
    assert.equal(bobListData.items.some((s) => s.id === aliceScanId), false);
  });

  it('supports login email alerts, throttling, password change revoking other sessions, OTP reset, and account deletion', async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');
    const email = 'lifecycle@cybervault.test';
    const initialPw = 'LifecycleInitial#2026!';
    const session1 = await registerAndVerifyUser(baseUrl, mailbox, {
      fullName: 'Lifecycle Analyst',
      email,
      password: initialPw,
    });

    // First explicit login triggers login notification email & notification item
    const loginRes1 = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0 Chrome/120.0 Windows NT 10.0',
      },
      body: JSON.stringify({ email, password: initialPw }),
    });
    assert.equal(loginRes1.status, 200);
    const l1Body = (await loginRes1.json()) as {
      csrfToken: string;
      emailDelivery: { status: string };
    };
    assert.equal(l1Body.emailDelivery.status, 'sent');
    const session2: TestSessionAgent = {
      cookieHeader: (loginRes1.headers.getSetCookie?.() || [])
        .map((c) => c.split(';')[0])
        .join('; '),
      csrfToken: l1Body.csrfToken,
      email,
    };

    // Second immediate login from same device/IP is throttled within 15 minutes
    const loginRes2 = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0 Chrome/120.0 Windows NT 10.0',
      },
      body: JSON.stringify({ email, password: initialPw }),
    });
    assert.equal(loginRes2.status, 200);
    const l2Body = (await loginRes2.json()) as { emailDelivery: { status: string } };
    assert.equal(l2Body.emailDelivery.status, 'throttled');

    // Change password in session2 -> revokes session1, rotates session2 CSRF token
    const newPw = 'LifecycleRotated#2026!';
    const changeRes = await authedFetch(baseUrl, session2, '/api/auth/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ currentPassword: initialPw, newPassword: newPw }),
    });
    assert.equal(changeRes.status, 200);
    const changeBody = (await changeRes.json()) as {
      csrfToken: string;
      emailDelivery: { status: string };
    };
    assert.equal(changeBody.emailDelivery.status, 'sent');
    session2.csrfToken = changeBody.csrfToken;

    // session1 must now be revoked
    const oldSessionCheck = await authedFetch(baseUrl, session1, '/api/dashboard');
    assert.equal(oldSessionCheck.status, 401);

    // session2 remains valid
    const activeSessionCheck = await authedFetch(baseUrl, session2, '/api/dashboard');
    assert.equal(activeSessionCheck.status, 200);

    // Forgot password -> OTP verify -> Reset password (revokes session2)
    const forgotRes = await fetch(`${baseUrl}/api/auth/forgot-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    assert.equal(forgotRes.status, 200);
    const resetOtp = mailbox.extractSixDigitOtp(mailbox.latestFor(email));
    assert.match(resetOtp, /^\d{6}$/);

    const verifyOtpRes = await fetch(`${baseUrl}/api/auth/verify-reset-otp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, otp: resetOtp }),
    });
    assert.equal(verifyOtpRes.status, 200);
    const { resetToken } = (await verifyOtpRes.json()) as { resetToken: string };

    const resetPw = 'LifecycleRecovered#2026!';
    const completeResetRes = await fetch(`${baseUrl}/api/auth/reset-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, resetToken, newPassword: resetPw }),
    });
    assert.equal(completeResetRes.status, 200);

    // session2 was revoked by password reset
    const postResetCheck = await authedFetch(baseUrl, session2, '/api/dashboard');
    assert.equal(postResetCheck.status, 401);

    // Sign in with recovered password and verify account deletion purge
    const relogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: resetPw }),
    });
    assert.equal(relogin.status, 200);
    const reloginData = (await relogin.json()) as { csrfToken: string };
    const finalAgent: TestSessionAgent = {
      cookieHeader: (relogin.headers.getSetCookie?.() || [])
        .map((c) => c.split(';')[0])
        .join('; '),
      csrfToken: reloginData.csrfToken,
      email,
    };

    const deleteRes = await authedFetch(baseUrl, finalAgent, '/api/auth/delete-account', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: resetPw, confirmation: 'DELETE' }),
    });
    assert.equal(deleteRes.status, 200);

    // Subsequent sign-in must fail cleanly
    const deletedLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: resetPw }),
    });
    assert.equal(deletedLogin.status, 401);
  });

  it('normalizes SMTP STARTTLS port 587, derives SMTP_FROM from SMTP_USER, and flags invalid .local senders', () => {
    const mailKeys = [
      'SMTP_HOST',
      'SMTP_PORT',
      'SMTP_SECURE',
      'SMTP_USER',
      'SMTP_PASS',
      'SMTP_FROM',
      'EMAIL_FROM',
      'EMAIL_PROVIDER',
      'RESEND_API_KEY',
      'BREVO_API_KEY',
      'SENDGRID_API_KEY',
    ] as const;
    const saved = Object.fromEntries(mailKeys.map((k) => [k, process.env[k]]));

    try {
      for (const k of mailKeys) delete process.env[k];
      process.env.SMTP_HOST = 'smtp.example.com';
      process.env.SMTP_PORT = '587';
      process.env.SMTP_SECURE = 'true';
      process.env.SMTP_USER = 'alerts@example.com';
      process.env.SMTP_PASS = 'app-password-secret';

      const cfg587 = getMailRuntimeConfig();
      assert.equal(cfg587.smtp.port, 587);
      assert.equal(cfg587.smtp.secure, false);
      assert.equal(cfg587.smtp.requireTLS, true);
      assert.equal(cfg587.fromEmail, 'alerts@example.com');
      assert.ok(cfg587.smtp.configWarnings.some((w) => w.includes('STARTTLS')));

      process.env.SMTP_PORT = '465';
      process.env.SMTP_SECURE = 'false';
      process.env.SMTP_FROM = 'no-reply@cybervault.local';
      const cfg465 = getMailRuntimeConfig();
      assert.equal(cfg465.smtp.secure, true);
      assert.equal(cfg465.smtp.requireTLS, false);
      assert.ok(cfg465.smtp.configWarnings.some((w) => w.includes('.local')));
    } finally {
      for (const k of mailKeys) {
        if (saved[k] === undefined) delete process.env[k];
        else process.env[k] = saved[k];
      }
    }
  });

  it('redacts SMTP secrets on real 535 auth failures and supports HTTPS email APIs without leaking credentials', async () => {
    const mailKeys = [
      'SMTP_HOST',
      'SMTP_PORT',
      'SMTP_SECURE',
      'SMTP_USER',
      'SMTP_PASS',
      'SMTP_FROM',
      'EMAIL_FROM',
      'EMAIL_PROVIDER',
      'RESEND_API_KEY',
      'BREVO_API_KEY',
      'SENDGRID_API_KEY',
    ] as const;
    const saved = Object.fromEntries(mailKeys.map((k) => [k, process.env[k]]));
    const originalFetch = globalThis.fetch;

    // Spin up a minimal local SMTP server on 127.0.0.1 that rejects AUTH with 535
    const smtpClients = new Set<net.Socket>();
    const smtpServer = net.createServer((socket) => {
      smtpClients.add(socket);
      socket.on('close', () => smtpClients.delete(socket));
      socket.on('error', () => {
        // A client may close immediately after receiving the deliberate 535.
      });
      socket.write('220 mock-smtp.local ESMTP\r\n');

      // SMTP commands can be split across TCP packets or coalesced in one
      // packet. Buffer complete CRLF-terminated lines instead of assuming
      // one data event equals one command.
      let pending = '';
      socket.on('data', (chunk) => {
        pending += chunk.toString('utf8');
        while (true) {
          const lineEnd = pending.indexOf('\r\n');
          if (lineEnd < 0) break;
          const line = pending.slice(0, lineEnd);
          pending = pending.slice(lineEnd + 2);
          const command = line.split(/\s+/, 1)[0].toUpperCase();

          if (command === 'EHLO' || command === 'HELO') {
            socket.write('250-mock-smtp.local\r\n250 AUTH PLAIN LOGIN\r\n');
          } else if (command === 'AUTH') {
            socket.write('535 5.7.8 Authentication rejected for secret SuperSecretSmtpPass123\r\n');
          } else if (command === 'QUIT') {
            socket.write('221 Bye\r\n');
            socket.end();
            return;
          } else {
            socket.write('250 OK\r\n');
          }
        }
      });
    });

    await new Promise<void>((resolve) => smtpServer.listen(0, '127.0.0.1', resolve));
    const addr = smtpServer.address() as net.AddressInfo;

    try {
      setCustomMailTransportForTests(null);
      for (const k of mailKeys) delete process.env[k];

      // 1. Unconfigured returns honest unconfigured state
      const unconf = await deliverEmail({
        to: 'user@example.com',
        subject: 'Test',
        text: 'Hello',
        html: '<p>Hello</p>',
      });
      assert.equal(unconf.status, 'unconfigured');
      assert.equal(unconf.configured, false);

      // 2. Real local SMTP socket rejecting with 535 returns failed + redacts secret password
      process.env.SMTP_HOST = '127.0.0.1';
      process.env.SMTP_PORT = String(addr.port);
      process.env.SMTP_SECURE = 'false';
      process.env.SMTP_USER = 'alerts@example.com';
      process.env.SMTP_PASS = 'SuperSecretSmtpPass123';
      process.env.SMTP_FROM = 'alerts@example.com';

      const smtpFail = await deliverEmail({
        to: 'recipient@example.com',
        subject: 'SMTP Failure Test',
        text: 'Hello',
        html: '<p>Hello</p>',
      });
      assert.equal(smtpFail.status, 'failed');
      assert.equal(smtpFail.provider, 'smtp');
      assert.equal(smtpFail.responseCode, 535);
      assert.equal(smtpFail.message.includes('SuperSecretSmtpPass123'), false);

      // 3. Diagnostic report exposes booleans only and never includes secret strings
      const diag = await runEmailDiagnostics();
      const diagJson = JSON.stringify(diag);
      assert.equal(diag.env.SMTP_HOST, true);
      assert.equal(diag.env.SMTP_PASS, true);
      assert.equal(diagJson.includes('SuperSecretSmtpPass123'), false);
      assert.equal(diagJson.includes('alerts@example.com'), false);

      // 4. Resend HTTPS API acceptance & error reporting
      delete process.env.SMTP_HOST;
      delete process.env.SMTP_PORT;
      delete process.env.SMTP_USER;
      delete process.env.SMTP_PASS;
      process.env.RESEND_API_KEY = 're_test_secret_key_9999';
      process.env.EMAIL_FROM = 'CyberVault <security@example.com>';

      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ id: 'resend_msg_1' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })) as typeof fetch;

      const resendOk = await deliverEmail({
        to: 'recipient@example.com',
        subject: 'Resend OK',
        text: 'Hello',
        html: '<p>Hello</p>',
      });
      assert.equal(resendOk.status, 'sent');
      assert.equal(resendOk.provider, 'resend');

      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ message: 'Invalid API key re_test_secret_key_9999' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        })) as typeof fetch;

      const resendFail = await deliverEmail({
        to: 'recipient@example.com',
        subject: 'Resend Fail',
        text: 'Hello',
        html: '<p>Hello</p>',
      });
      assert.equal(resendFail.status, 'failed');
      assert.equal(resendFail.provider, 'resend');
      assert.equal(resendFail.responseCode, 401);
      assert.equal(resendFail.message.includes('re_test_secret_key_9999'), false);
    } finally {
      globalThis.fetch = originalFetch;
      for (const socket of smtpClients) socket.destroy();
      await new Promise<void>((resolve) => smtpServer.close(() => resolve()));
      for (const k of mailKeys) {
        if (saved[k] === undefined) delete process.env[k];
        else process.env[k] = saved[k];
      }
      mailbox.install();
    }
  });

  it('exposes authenticated email diagnostic endpoints and surfaces delivery failures truthfully in verification, reset OTP, and login flows', async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');
    const diagUnauth = await fetch(`${baseUrl}/api/auth/email-diagnostics`);
    assert.equal(diagUnauth.status, 401);

    const email = 'diaguser@cybervault.test';
    const password = 'DiagUserSecure#2026!';
    const agent = await registerAndVerifyUser(baseUrl, mailbox, {
      fullName: 'Diag User',
      email,
      password,
    });

    const diagGet = await authedFetch(baseUrl, agent, '/api/auth/email-diagnostics');
    assert.equal(diagGet.status, 200);
    const diagBody = (await diagGet.json()) as {
      report: { configured: boolean; activeTransport: string };
    };
    assert.equal(diagBody.report.configured, true);
    assert.equal(diagBody.report.activeTransport, 'custom');

    const diagTestNoCsrf = await fetch(`${baseUrl}/api/auth/email-diagnostics/test`, {
      method: 'POST',
      headers: { Cookie: agent.cookieHeader },
    });
    assert.equal(diagTestNoCsrf.status, 403);

    const diagTest = await authedFetch(baseUrl, agent, '/api/auth/email-diagnostics/test', {
      method: 'POST',
    });
    assert.equal(diagTest.status, 200);
    const testBody = (await diagTest.json()) as {
      report: { checks: { testSend?: { status: string } } };
    };
    assert.equal(testBody.report.checks.testSend?.status, 'pass');
    assert.match(mailbox.latestFor(email)?.subject || '', /Diagnostic/i);

    // Simulate failing mail transport and verify endpoints never claim success
    try {
      setCustomMailTransportForTests({
        sendMail: async () => {
          throw new Error('535 Authentication failed');
        },
      });

      const failReg = await fetch(`${baseUrl}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: 'Fail Mail User',
          email: 'failmail@cybervault.test',
          password: 'FailMailSecure#2026!',
          acceptTerms: true,
        }),
      });
      assert.equal(failReg.status, 201);
      const failRegJson = (await failReg.json()) as { emailDelivery: { status: string; message: string } };
      assert.equal(failRegJson.emailDelivery.status, 'failed');
      assert.match(failRegJson.emailDelivery.message, /failed/i);

      const failReset = await fetch(`${baseUrl}/api/auth/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      });
      assert.equal(failReset.status, 200);
      const failResetJson = (await failReset.json()) as { emailDelivery: { status: string } };
      assert.equal(failResetJson.emailDelivery.status, 'failed');

      const failLogin = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });
      assert.equal(failLogin.status, 200);
      const failLoginJson = (await failLogin.json()) as { emailDelivery: { status: string } };
      assert.equal(failLoginJson.emailDelivery.status, 'failed');
    } finally {
      mailbox.install();
    }
  });

  it('hashes new passwords with Argon2id and transparently rehashes legacy scrypt hashes on login', async (t) => {
    const email = 'argon2test@cybervault.test';
    const password = 'Argon2Migration#2026!';

    const directHash = hashPassword(password);
    assert.ok(directHash.startsWith('$argon2id$'), `Expected $argon2id$ hash, got ${directHash.slice(0, 20)}`);
    assert.equal(verifyPassword(password, directHash), true);
    assert.equal(verifyPassword('WrongPassword#123!', directHash), false);
    assert.equal(needsPasswordRehash(directHash), false);

    if (!pgPool) return;

    // Register & verify user first (creates Argon2id hash in PostgreSQL)
    await registerAndVerifyUser(baseUrl, mailbox, {
      fullName: 'Argon2 Analyst',
      email,
      password,
    });

    const rowAfterReg = await pgPool.query<{ password_hash: string }>(
      'SELECT password_hash FROM users WHERE email = $1',
      [email]
    );
    assert.ok(rowAfterReg.rows[0]?.password_hash.startsWith('$argon2id$'));

    // Replace stored hash with legacy $scrypt$ hash and verify login transparently upgrades it
    const salt = crypto.randomBytes(16);
    const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
    const legacyScryptHash = `$scrypt$16384$8$1$${salt.toString('hex')}$${derived.toString('hex')}`;
    assert.equal(needsPasswordRehash(legacyScryptHash), true);
    assert.equal(verifyPassword(password, legacyScryptHash), true);

    await pgPool.query('UPDATE users SET password_hash = $1 WHERE email = $2', [
      legacyScryptHash,
      email,
    ]);

    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(loginRes.status, 200);

    const rowAfterLogin = await pgPool.query<{ password_hash: string }>(
      'SELECT password_hash FROM users WHERE email = $1',
      [email]
    );
    assert.ok(
      rowAfterLogin.rows[0]?.password_hash.startsWith('$argon2id$'),
      'Expected legacy scrypt password hash to be transparently upgraded to Argon2id on login'
    );
  });

  it('persists registered user accounts, settings, and scans across full backend restarts and re-migrations', async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');

    const email = 'persist-restart@cybervault.test';
    const password = 'PersistRestart#2026!';
    const agent = await registerAndVerifyUser(baseUrl, mailbox, {
      fullName: 'Persist Analyst',
      email,
      password,
    });

    const settingsRes = await authedFetch(baseUrl, agent, '/api/settings', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ retentionDays: 180, theme: 'light' }),
    });
    assert.equal(settingsRes.status, 200);

    const scanRes = await authedFetch(baseUrl, agent, '/api/linkshield/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: 'https://example.com/persistence-check',
        enableRedirectInspection: false,
        enableExternalIntel: false,
      }),
    });
    assert.equal(scanRes.status, 201);

    // Simulate full server shutdown + redeployment restart against same DATABASE_URL
    if (server) {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
    await closeDbForTests();

    pgPool = createDatabasePool(getTestDatabaseUrl());
    await initializeDatabase();
    const restarted = await startTestHttpServer();
    server = restarted.server;
    baseUrl = restarted.url;

    // Existing account must still authenticate cleanly after restart
    const loginAfterRestart = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(loginAfterRestart.status, 200);
    const loginData = (await loginAfterRestart.json()) as { csrfToken: string };
    const newAgent: TestSessionAgent = {
      cookieHeader: (loginAfterRestart.headers.getSetCookie?.() || [])
        .map((c) => c.split(';')[0])
        .join('; '),
      csrfToken: loginData.csrfToken,
      email,
    };

    const persistedSettings = (await (
      await authedFetch(baseUrl, newAgent, '/api/settings')
    ).json()) as { retentionDays: number; theme: string };
    assert.equal(persistedSettings.retentionDays, 180);
    assert.equal(persistedSettings.theme, 'light');

    const persistedScans = (await (
      await authedFetch(baseUrl, newAgent, '/api/scans')
    ).json()) as { total: number };
    assert.ok(persistedScans.total >= 1);
  });
});
