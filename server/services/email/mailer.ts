import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import nodemailer, { type Transporter } from 'nodemailer';
import { getMailRuntimeConfig, type MailRuntimeConfig } from '../../config.ts';
import type { EmailDiagnosticReport } from '../../../src/types/security.ts';

export interface MailMessage {
  to: string;
  subject: string;
  text: string;
  html: string;
}

export interface MailTransportAdapter {
  sendMail(message: MailMessage): Promise<void>;
}

export interface EmailDeliveryResult {
  status: 'sent' | 'unconfigured' | 'failed';
  configured: boolean;
  provider?: string;
  message: string;
  errorCode?: string;
  responseCode?: number;
}

interface SanitizedMailError {
  code?: string;
  errno?: string | number;
  syscall?: string;
  command?: string;
  responseCode?: number;
  message: string;
  userMessage: string;
}

let customMailTransport: MailTransportAdapter | null = null;
let cachedTransporterKey = '';
let cachedTransporter: Transporter | null = null;

export function setCustomMailTransportForTests(
  transport: MailTransportAdapter | null
): void {
  customMailTransport = transport;
}

function getConfiguredHttpsProviders(
  mailCfg: MailRuntimeConfig
): Array<'resend' | 'brevo' | 'sendgrid'> {
  const list: Array<'resend' | 'brevo' | 'sendgrid'> = [];
  if (mailCfg.httpsProviders.resendApiKey) list.push('resend');
  if (mailCfg.httpsProviders.brevoApiKey) list.push('brevo');
  if (mailCfg.httpsProviders.sendgridApiKey) list.push('sendgrid');
  return list;
}

function isSmtpReady(mailCfg: MailRuntimeConfig): boolean {
  const { host, user, pass } = mailCfg.smtp;
  if (!host || !mailCfg.fromEmail) return false;
  if ((user && !pass) || (!user && pass)) return false;
  return true;
}

function isHttpsProviderReady(mailCfg: MailRuntimeConfig): boolean {
  return getConfiguredHttpsProviders(mailCfg).length > 0 && Boolean(mailCfg.fromEmail);
}

export function isSmtpConfigured(): boolean {
  if (customMailTransport) return true;
  const mailCfg = getMailRuntimeConfig();
  return isSmtpReady(mailCfg) || isHttpsProviderReady(mailCfg);
}

function getTransporter(mailCfg: MailRuntimeConfig): Transporter | null {
  if (!mailCfg.smtp.host) return null;

  const passDigest = mailCfg.smtp.pass
    ? crypto.createHash('sha256').update(mailCfg.smtp.pass).digest('hex').slice(0, 16)
    : 'none';
  const nextKey = [
    mailCfg.smtp.host,
    mailCfg.smtp.port,
    mailCfg.smtp.secure,
    mailCfg.smtp.requireTLS,
    mailCfg.smtp.user,
    passDigest,
  ].join('|');

  if (cachedTransporter && cachedTransporterKey === nextKey) {
    return cachedTransporter;
  }

  cachedTransporterKey = nextKey;
  cachedTransporter = nodemailer.createTransport({
    host: mailCfg.smtp.host,
    port: mailCfg.smtp.port,
    secure: mailCfg.smtp.secure,
    requireTLS: mailCfg.smtp.requireTLS,
    auth:
      mailCfg.smtp.user && mailCfg.smtp.pass
        ? { user: mailCfg.smtp.user, pass: mailCfg.smtp.pass }
        : undefined,
    connectionTimeout: 8000,
    greetingTimeout: 8000,
    socketTimeout: 12000,
    tls: {
      minVersion: 'TLSv1.2',
      servername: mailCfg.smtp.host,
    },
  });

  return cachedTransporter;
}

function redactSecrets(raw: string, mailCfg: MailRuntimeConfig): string {
  let clean = String(raw || 'Unknown mail transport error.');
  for (const secret of [
    mailCfg.smtp.pass,
    mailCfg.httpsProviders.resendApiKey,
    mailCfg.httpsProviders.brevoApiKey,
    mailCfg.httpsProviders.sendgridApiKey,
  ]) {
    if (secret && secret.length >= 4) {
      clean = clean.split(secret).join('[REDACTED]');
    }
  }
  return clean.slice(0, 400);
}

function sanitizeSmtpError(err: unknown, mailCfg: MailRuntimeConfig): SanitizedMailError {
  const e = (err || {}) as {
    code?: string;
    errno?: string | number;
    syscall?: string;
    command?: string;
    responseCode?: number;
    message?: string;
  };

  const code = e.code ? String(e.code) : undefined;
  const responseCode = typeof e.responseCode === 'number' ? e.responseCode : undefined;
  const command = e.command ? String(e.command) : undefined;
  const syscall = e.syscall ? String(e.syscall) : undefined;
  const errno = e.errno;
  const message = redactSecrets(e.message || 'Unknown error', mailCfg);
  const lower = message.toLowerCase();

  let userMessage = 'Email delivery failed while communicating with the mail provider.';

  if (code === 'EAUTH' || responseCode === 535 || responseCode === 534 || responseCode === 530) {
    userMessage = `SMTP authentication rejected (${responseCode || code}). Check SMTP_USER and SMTP_PASS (use an app password if 2FA is active).`;
  } else if (
    code === 'ETIMEDOUT' ||
    lower.includes('timeout') ||
    lower.includes('timed out')
  ) {
    userMessage =
      'Outbound SMTP connection timed out. Use SMTP_PORT=587 with STARTTLS, or configure an HTTPS email provider (RESEND_API_KEY / BREVO_API_KEY / SENDGRID_API_KEY).';
  } else if (code === 'ECONNREFUSED') {
    userMessage =
      'SMTP server refused the connection. Verify SMTP_HOST and SMTP_PORT (recommended: 587 with SMTP_SECURE=false).';
  } else if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || code === 'EDNS') {
    userMessage = 'SMTP hostname could not be resolved via DNS. Verify SMTP_HOST.';
  } else if (
    lower.includes('wrong version number') ||
    lower.includes('tls') ||
    lower.includes('ssl') ||
    code === 'ESOCKET'
  ) {
    userMessage =
      'TLS/STARTTLS handshake with the SMTP server failed. Ensure SMTP_PORT=587 uses SMTP_SECURE=false (STARTTLS), or port 465 uses SMTP_SECURE=true.';
  } else if (
    code === 'EENVELOPE' ||
    responseCode === 550 ||
    responseCode === 553 ||
    responseCode === 501
  ) {
    userMessage = `Mail provider rejected the sender or recipient address (${responseCode || code}). Verify SMTP_FROM / EMAIL_FROM matches a verified domain or SMTP_USER.`;
  } else if (responseCode && responseCode >= 400) {
    userMessage = `SMTP server returned error ${responseCode}${command ? ` on ${command}` : ''}. Check server logs for details.`;
  }

  return {
    code,
    errno,
    syscall,
    command,
    responseCode,
    message,
    userMessage,
  };
}

function escapeHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function wrapHtmlEmail(title: string, bodyHtml: string): string {
  return `<!doctype html>
<html>
  <body style="margin:0;padding:24px;background:#0a0a0b;color:#f4f4f5;font-family:Arial,Helvetica,sans-serif;">
    <div style="max-width:560px;margin:0 auto;background:#111113;border:1px solid #242429;padding:28px;">
      <div style="font-size:13px;letter-spacing:0.12em;color:#a3e635;font-weight:700;margin-bottom:8px;">CYBERVAULT SECURITY</div>
      <h1 style="margin:0 0 16px 0;font-size:20px;color:#ffffff;">${escapeHtml(title)}</h1>
      <div style="font-size:14px;line-height:1.6;color:#d4d4d8;">
        ${bodyHtml}
      </div>
      <hr style="border:none;border-top:1px solid #242429;margin:24px 0;" />
      <p style="margin:0;font-size:12px;color:#71717a;">
        CyberVault Digital Forensics Platform. If you did not expect this message, secure your account immediately.
      </p>
    </div>
  </body>
</html>`;
}

async function sendViaResendHttps(
  msg: MailMessage,
  mailCfg: MailRuntimeConfig
): Promise<EmailDeliveryResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${mailCfg.httpsProviders.resendApiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: mailCfg.from,
        to: [msg.to],
        subject: msg.subject,
        text: msg.text,
        html: msg.html,
      }),
    });

    const data = (await res.json().catch(() => ({}))) as { id?: string; message?: string; name?: string };
    if (!res.ok || !data?.id) {
      const safeMsg = redactSecrets(data?.message || `HTTP ${res.status}`, mailCfg);
      console.error('[CyberVault Mailer] Resend HTTPS API error:', {
        provider: 'resend',
        responseCode: res.status,
        errorName: data?.name,
        message: safeMsg,
      });
      return {
        status: 'failed',
        configured: true,
        provider: 'resend',
        responseCode: res.status,
        message:
          res.status === 401 || res.status === 403
            ? `Resend API rejected authentication or sender (${res.status}). Check RESEND_API_KEY and verified EMAIL_FROM.`
            : `Resend API rejected email (${res.status}): ${safeMsg}`,
      };
    }

    return {
      status: 'sent',
      configured: true,
      provider: 'resend',
      message: 'Email accepted by Resend HTTPS API.',
    };
  } catch (err) {
    const safeMsg = redactSecrets((err as Error)?.message || 'Network error', mailCfg);
    console.error('[CyberVault Mailer] Resend HTTPS network error:', {
      provider: 'resend',
      code: (err as { code?: string })?.code,
      message: safeMsg,
    });
    return {
      status: 'failed',
      configured: true,
      provider: 'resend',
      errorCode: (err as { code?: string })?.code || 'HTTPS_NETWORK_ERROR',
      message: 'Failed to reach Resend HTTPS email API.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function sendViaBrevoHttps(
  msg: MailMessage,
  mailCfg: MailRuntimeConfig
): Promise<EmailDeliveryResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  const nameMatch = mailCfg.from.match(/^([^<]+)<[^>]+>$/);
  const senderName = nameMatch ? nameMatch[1].trim() : 'CyberVault Security';
  try {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'api-key': mailCfg.httpsProviders.brevoApiKey,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        sender: { name: senderName, email: mailCfg.fromEmail },
        to: [{ email: msg.to }],
        subject: msg.subject,
        textContent: msg.text,
        htmlContent: msg.html,
      }),
    });

    const data = (await res.json().catch(() => ({}))) as { messageId?: string; message?: string; code?: string };
    if (!res.ok) {
      const safeMsg = redactSecrets(data?.message || `HTTP ${res.status}`, mailCfg);
      console.error('[CyberVault Mailer] Brevo HTTPS API error:', {
        provider: 'brevo',
        responseCode: res.status,
        code: data?.code,
        message: safeMsg,
      });
      return {
        status: 'failed',
        configured: true,
        provider: 'brevo',
        responseCode: res.status,
        errorCode: data?.code,
        message: `Brevo API rejected email (${res.status}): ${safeMsg}`,
      };
    }

    return {
      status: 'sent',
      configured: true,
      provider: 'brevo',
      message: 'Email accepted by Brevo HTTPS API.',
    };
  } catch (err) {
    const safeMsg = redactSecrets((err as Error)?.message || 'Network error', mailCfg);
    console.error('[CyberVault Mailer] Brevo HTTPS network error:', {
      provider: 'brevo',
      code: (err as { code?: string })?.code,
      message: safeMsg,
    });
    return {
      status: 'failed',
      configured: true,
      provider: 'brevo',
      errorCode: (err as { code?: string })?.code || 'HTTPS_NETWORK_ERROR',
      message: 'Failed to reach Brevo HTTPS email API.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function sendViaSendGridHttps(
  msg: MailMessage,
  mailCfg: MailRuntimeConfig
): Promise<EmailDeliveryResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  const nameMatch = mailCfg.from.match(/^([^<]+)<[^>]+>$/);
  const senderName = nameMatch ? nameMatch[1].trim() : 'CyberVault Security';
  try {
    const res = await fetch('https://api.sendgrid.com/v3/mail/send', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${mailCfg.httpsProviders.sendgridApiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        personalizations: [{ to: [{ email: msg.to }] }],
        from: { email: mailCfg.fromEmail, name: senderName },
        subject: msg.subject,
        content: [
          { type: 'text/plain', value: msg.text },
          { type: 'text/html', value: msg.html },
        ],
      }),
    });

    if (!res.ok) {
      const errBody = await res.text().catch(() => '');
      const safeMsg = redactSecrets(errBody || `HTTP ${res.status}`, mailCfg);
      console.error('[CyberVault Mailer] SendGrid HTTPS API error:', {
        provider: 'sendgrid',
        responseCode: res.status,
        message: safeMsg,
      });
      return {
        status: 'failed',
        configured: true,
        provider: 'sendgrid',
        responseCode: res.status,
        message: `SendGrid API rejected email (${res.status}). Check SENDGRID_API_KEY and verified sender identity.`,
      };
    }

    return {
      status: 'sent',
      configured: true,
      provider: 'sendgrid',
      message: 'Email accepted by SendGrid HTTPS API.',
    };
  } catch (err) {
    const safeMsg = redactSecrets((err as Error)?.message || 'Network error', mailCfg);
    console.error('[CyberVault Mailer] SendGrid HTTPS network error:', {
      provider: 'sendgrid',
      code: (err as { code?: string })?.code,
      message: safeMsg,
    });
    return {
      status: 'failed',
      configured: true,
      provider: 'sendgrid',
      errorCode: (err as { code?: string })?.code || 'HTTPS_NETWORK_ERROR',
      message: 'Failed to reach SendGrid HTTPS email API.',
    };
  } finally {
    clearTimeout(timer);
  }
}

async function sendViaSmtp(
  msg: MailMessage,
  mailCfg: MailRuntimeConfig
): Promise<EmailDeliveryResult> {
  if (!mailCfg.fromEmail) {
    console.error('[CyberVault Mailer] Missing valid sender address (SMTP_FROM / EMAIL_FROM).');
    return {
      status: 'failed',
      configured: true,
      provider: 'smtp',
      errorCode: 'MISSING_SENDER',
      message: 'SMTP_FROM or EMAIL_FROM is missing or invalid. Configure a valid sender email address.',
    };
  }

  if ((mailCfg.smtp.user && !mailCfg.smtp.pass) || (!mailCfg.smtp.user && mailCfg.smtp.pass)) {
    console.error('[CyberVault Mailer] Incomplete SMTP credentials (SMTP_USER and SMTP_PASS must both be set).');
    return {
      status: 'failed',
      configured: true,
      provider: 'smtp',
      errorCode: 'INCOMPLETE_CREDENTIALS',
      message: 'Both SMTP_USER and SMTP_PASS must be set together for SMTP authentication.',
    };
  }

  const transporter = getTransporter(mailCfg);
  if (!transporter) {
    return {
      status: 'unconfigured',
      configured: false,
      message: 'SMTP_HOST is not configured.',
    };
  }

  try {
    const info = await transporter.sendMail({
      from: mailCfg.from,
      to: msg.to,
      subject: msg.subject,
      text: msg.text,
      html: msg.html,
    });

    const acceptedCount = Array.isArray(info.accepted) ? info.accepted.length : 0;
    const rejectedCount = Array.isArray(info.rejected) ? info.rejected.length : 0;

    if (acceptedCount === 0 || rejectedCount > 0) {
      console.error('[CyberVault Mailer] SMTP server rejected recipient:', {
        acceptedCount,
        rejectedCount,
        response: redactSecrets(String(info.response || ''), mailCfg),
      });
      return {
        status: 'failed',
        configured: true,
        provider: 'smtp',
        errorCode: 'RECIPIENT_REJECTED',
        message: 'SMTP server did not accept the recipient address.',
      };
    }

    return {
      status: 'sent',
      configured: true,
      provider: 'smtp',
      message: 'Email accepted by SMTP server.',
    };
  } catch (err) {
    const safeErr = sanitizeSmtpError(err, mailCfg);
    console.error('[CyberVault Mailer] SMTP delivery failed:', {
      code: safeErr.code,
      responseCode: safeErr.responseCode,
      command: safeErr.command,
      syscall: safeErr.syscall,
      errno: safeErr.errno,
      message: safeErr.message,
    });
    return {
      status: 'failed',
      configured: true,
      provider: 'smtp',
      errorCode: safeErr.code,
      responseCode: safeErr.responseCode,
      message: safeErr.userMessage,
    };
  }
}

export async function deliverEmail(msg: MailMessage): Promise<EmailDeliveryResult> {
  if (customMailTransport) {
    try {
      await customMailTransport.sendMail(msg);
      return {
        status: 'sent',
        configured: true,
        provider: 'custom',
        message: 'Email dispatched successfully.',
      };
    } catch (err) {
      return {
        status: 'failed',
        configured: true,
        provider: 'custom',
        message: `Email delivery failed: ${(err as Error).message}`,
      };
    }
  }

  const mailCfg = getMailRuntimeConfig();
  const httpsList = getConfiguredHttpsProviders(mailCfg);
  const smtpConfigured = Boolean(mailCfg.smtp.host);

  if (!smtpConfigured && httpsList.length === 0) {
    return {
      status: 'unconfigured',
      configured: false,
      message:
        'Outbound email delivery is not configured on this server (set SMTP_HOST or an HTTPS API provider such as RESEND_API_KEY).',
    };
  }

  if (!mailCfg.fromEmail) {
    console.error('[CyberVault Mailer] Email provider configured without a valid sender (SMTP_FROM / EMAIL_FROM).');
    return {
      status: 'failed',
      configured: true,
      errorCode: 'MISSING_SENDER',
      message: 'Sender email address is missing. Set SMTP_FROM or EMAIL_FROM.',
    };
  }

  const dispatchHttps = async (provider: 'resend' | 'brevo' | 'sendgrid'): Promise<EmailDeliveryResult> => {
    if (provider === 'resend') return sendViaResendHttps(msg, mailCfg);
    if (provider === 'brevo') return sendViaBrevoHttps(msg, mailCfg);
    return sendViaSendGridHttps(msg, mailCfg);
  };

  if (mailCfg.providerPreference === 'resend' && mailCfg.httpsProviders.resendApiKey) {
    return dispatchHttps('resend');
  }
  if (mailCfg.providerPreference === 'brevo' && mailCfg.httpsProviders.brevoApiKey) {
    return dispatchHttps('brevo');
  }
  if (mailCfg.providerPreference === 'sendgrid' && mailCfg.httpsProviders.sendgridApiKey) {
    return dispatchHttps('sendgrid');
  }
  if (mailCfg.providerPreference === 'smtp' && smtpConfigured) {
    return sendViaSmtp(msg, mailCfg);
  }

  // Auto mode:
  // If SMTP is configured, try SMTP first; if SMTP fails and an HTTPS API provider is also configured, fall back over HTTPS (port 443).
  if (smtpConfigured) {
    const smtpRes = await sendViaSmtp(msg, mailCfg);
    if (smtpRes.status === 'sent' || httpsList.length === 0) {
      return smtpRes;
    }
    console.warn(
      '[CyberVault Mailer] SMTP delivery failed; attempting fallback to HTTPS provider:',
      httpsList[0]
    );
    return dispatchHttps(httpsList[0]);
  }

  // Otherwise use first configured HTTPS API provider (Resend -> Brevo -> SendGrid).
  return dispatchHttps(httpsList[0]);
}

async function probeTcpConnect(
  host: string,
  port: number,
  timeoutMs = 5000
): Promise<{ ok: boolean; latencyMs?: number; errorCode?: string; message: string }> {
  const start = Date.now();
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port, timeout: timeoutMs });
    let settled = false;

    const finish = (res: { ok: boolean; latencyMs?: number; errorCode?: string; message: string }) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(res);
    };

    socket.on('connect', () => {
      finish({
        ok: true,
        latencyMs: Date.now() - start,
        message: `TCP connection succeeded on port ${port} in ${Date.now() - start} ms.`,
      });
    });
    socket.on('timeout', () => {
      finish({
        ok: false,
        latencyMs: Date.now() - start,
        errorCode: 'ETIMEDOUT',
        message: `TCP connection to port ${port} timed out after ${timeoutMs} ms (outbound port may be blocked).`,
      });
    });
    socket.on('error', (err) => {
      const e = err as { code?: string; message?: string };
      finish({
        ok: false,
        latencyMs: Date.now() - start,
        errorCode: e.code || 'ECONNECTION',
        message: `TCP connection error (${e.code || 'UNKNOWN'}): ${e.message || 'Connection failed'}`,
      });
    });
  });
}

export async function runEmailDiagnostics(options?: {
  sendTestTo?: string;
}): Promise<EmailDiagnosticReport> {
  const timestamp = new Date().toISOString();
  const mailCfg = getMailRuntimeConfig();
  const httpsConfigured = getConfiguredHttpsProviders(mailCfg);
  const smtpReady = isSmtpReady(mailCfg);
  const httpsReady = isHttpsProviderReady(mailCfg);
  const configured = Boolean(customMailTransport) || smtpReady || httpsReady;
  const recommendations: string[] = [];

  const tlsMode =
    mailCfg.smtp.port === 465
      ? 'implicit_tls'
      : mailCfg.smtp.requireTLS
        ? 'starttls'
        : 'plain_or_opportunistic';

  let activeTransport: EmailDiagnosticReport['activeTransport'] = 'unconfigured';
  if (customMailTransport) {
    activeTransport = 'custom';
  } else if (
    mailCfg.providerPreference !== 'auto' &&
    mailCfg.providerPreference !== 'smtp' &&
    httpsConfigured.includes(mailCfg.providerPreference)
  ) {
    activeTransport = mailCfg.providerPreference;
  } else if (mailCfg.smtp.host) {
    activeTransport = 'smtp';
  } else if (httpsConfigured.length > 0) {
    activeTransport = httpsConfigured[0];
  }

  // 1. Environment Check (never prints values)
  const envConfig: EmailDiagnosticReport['checks']['envConfig'] = !configured
    ? {
        status: 'fail',
        message:
          'No complete mail transport configured. Set SMTP_* variables (SMTP_HOST, SMTP_PORT=587, SMTP_USER, SMTP_PASS, SMTP_FROM) or an HTTPS API key (RESEND_API_KEY / BREVO_API_KEY / SENDGRID_API_KEY) with EMAIL_FROM.',
      }
    : mailCfg.smtp.configWarnings.length > 0
      ? {
          status: 'warn',
          message: mailCfg.smtp.configWarnings.join(' '),
        }
      : {
          status: 'pass',
          message: `Required environment variables are present (${activeTransport.toUpperCase()} active).`,
        };

  if (mailCfg.smtp.configWarnings.length > 0) {
    recommendations.push(...mailCfg.smtp.configWarnings);
  }

  // 2. DNS Resolution Check (SMTP host)
  let dnsResolution: EmailDiagnosticReport['checks']['dnsResolution'] = {
    status: 'skipped',
    message: 'Skipped because SMTP_HOST is not configured.',
  };
  let tcpConnection: EmailDiagnosticReport['checks']['tcpConnection'] = {
    status: 'skipped',
    message: 'Skipped because SMTP_HOST is not configured.',
  };
  let smtpAuthVerify: EmailDiagnosticReport['checks']['smtpAuthVerify'] = {
    status: 'skipped',
    message: 'Skipped because SMTP_HOST is not configured.',
  };

  if (mailCfg.smtp.host) {
    try {
      const addresses = await dns.lookup(mailCfg.smtp.host, { all: true });
      dnsResolution = {
        status: addresses.length > 0 ? 'pass' : 'fail',
        message:
          addresses.length > 0
            ? `SMTP host resolved cleanly (${addresses.length} DNS record(s) found).`
            : 'DNS lookup returned zero addresses.',
      };
    } catch (err) {
      const safeErr = sanitizeSmtpError(err, mailCfg);
      dnsResolution = {
        status: 'fail',
        errorCode: safeErr.code,
        message: `DNS resolution failed (${safeErr.code || 'DNS_ERROR'}).`,
      };
      recommendations.push('Verify SMTP_HOST spelling and network DNS availability.');
    }

    // 3. TCP Connection Check
    if (dnsResolution.status === 'pass') {
      const tcp = await probeTcpConnect(mailCfg.smtp.host, mailCfg.smtp.port, 5000);
      tcpConnection = {
        status: tcp.ok ? 'pass' : 'fail',
        latencyMs: tcp.latencyMs,
        errorCode: tcp.errorCode,
        message: tcp.message,
      };

      if (!tcp.ok) {
        recommendations.push(
          mailCfg.smtp.port === 465
            ? 'Port 465 timed out or refused connection. Try SMTP_PORT=587 with SMTP_SECURE=false (STARTTLS), or use RESEND_API_KEY over HTTPS (port 443).'
            : 'Outbound SMTP TCP connection failed. Check host/port or switch to an HTTPS email provider (RESEND_API_KEY / BREVO_API_KEY / SENDGRID_API_KEY).'
        );
      }
    }

    // 4. SMTP TLS + Auth Verification via nodemailer.verify()
    if (tcpConnection.status === 'pass') {
      const transporter = getTransporter(mailCfg);
      if (transporter) {
        try {
          await transporter.verify();
          smtpAuthVerify = {
            status: 'pass',
            message: 'SMTP TLS/STARTTLS handshake and authentication succeeded.',
          };
        } catch (err) {
          const safeErr = sanitizeSmtpError(err, mailCfg);
          console.error('[CyberVault Mailer] SMTP verify diagnostic failed:', {
            code: safeErr.code,
            responseCode: safeErr.responseCode,
            command: safeErr.command,
            message: safeErr.message,
          });
          smtpAuthVerify = {
            status: 'fail',
            errorCode: safeErr.code,
            responseCode: safeErr.responseCode,
            message: safeErr.userMessage,
          };
          recommendations.push(safeErr.userMessage);
        }
      }
    }
  }

  // 5. HTTPS Provider Reachability Check (port 443)
  let httpsApiReachability: EmailDiagnosticReport['checks']['httpsApiReachability'] = {
    status: 'skipped',
    message: 'No HTTPS email provider API key configured (RESEND_API_KEY / BREVO_API_KEY / SENDGRID_API_KEY).',
  };
  if (httpsConfigured.length > 0) {
    const primaryHttps = httpsConfigured[0];
    const apiHost =
      primaryHttps === 'resend'
        ? 'api.resend.com'
        : primaryHttps === 'brevo'
          ? 'api.brevo.com'
          : 'api.sendgrid.com';
    const tcp443 = await probeTcpConnect(apiHost, 443, 5000);
    httpsApiReachability = {
      status: tcp443.ok ? (mailCfg.fromEmail ? 'pass' : 'warn') : 'fail',
      latencyMs: tcp443.latencyMs,
      errorCode: tcp443.errorCode,
      message: tcp443.ok
        ? mailCfg.fromEmail
          ? `HTTPS endpoint (${primaryHttps}) reachable over port 443 in ${tcp443.latencyMs} ms.`
          : `HTTPS endpoint reachable, but EMAIL_FROM / SMTP_FROM is missing.`
        : `Could not connect to HTTPS email API on port 443 (${tcp443.errorCode || 'ERROR'}).`,
    };
  }

  // 6. Optional Live Test Delivery Check (never emits secrets)
  let testSend: EmailDiagnosticReport['checks']['testSend'] | undefined;
  if (options?.sendTestTo) {
    const result = await deliverEmail({
      to: options.sendTestTo,
      subject: 'CyberVault Email Delivery Diagnostic',
      text: `This diagnostic message confirms CyberVault email delivery is working as of ${timestamp}.`,
      html: wrapHtmlEmail(
        'Email Delivery Diagnostic Confirmed',
        `<p>This diagnostic message confirms outbound email delivery is active and accepted by your configured mail provider.</p>
         <p style="font-size:12px;color:#a1a1aa;">Timestamp: ${escapeHtml(timestamp)}</p>`
      ),
    });

    testSend = {
      status: result.status === 'sent' ? 'pass' : 'fail',
      errorCode: result.errorCode,
      responseCode: result.responseCode,
      message: result.message,
    };
    if (result.status !== 'sent') {
      recommendations.push(result.message);
    }
  }

  if (!configured && recommendations.length === 0) {
    recommendations.push(
      'Set SMTP_HOST, SMTP_PORT=587, SMTP_SECURE=false, SMTP_USER, SMTP_PASS, and SMTP_FROM in server secrets, or set RESEND_API_KEY + EMAIL_FROM for HTTPS delivery.'
    );
  }

  return {
    timestamp,
    configured,
    activeTransport,
    env: mailCfg.envPresent,
    smtpConfig: {
      port: mailCfg.smtp.port,
      tlsMode,
      hasValidFrom: Boolean(mailCfg.fromEmail && !mailCfg.fromEmail.endsWith('.local')),
      configWarnings: mailCfg.smtp.configWarnings,
    },
    httpsProvidersConfigured: httpsConfigured,
    checks: {
      envConfig,
      dnsResolution,
      tcpConnection,
      smtpAuthVerify,
      httpsApiReachability,
      ...(testSend ? { testSend } : {}),
    },
    recommendations: Array.from(new Set(recommendations)),
  };
}

export async function sendVerificationEmail(params: {
  to: string;
  fullName: string;
  otpCode: string;
  verificationUrl?: string;
  purpose: 'register' | 'email_change';
}): Promise<EmailDeliveryResult> {
  const actionLabel =
    params.purpose === 'email_change'
      ? 'Confirm Your New CyberVault Email Address'
      : 'Verify Your CyberVault Account';
  const linkSection = params.verificationUrl
    ? `\nVerification link:\n${params.verificationUrl}\n`
    : '';
  const linkHtml = params.verificationUrl
    ? `<p style="margin:16px 0;"><a href="${escapeHtml(params.verificationUrl)}" style="display:inline-block;padding:10px 18px;background:#a3e635;color:#09090b;text-decoration:none;font-weight:700;font-size:13px;">Verify Email Address</a></p>`
    : '';

  return deliverEmail({
    to: params.to,
    subject: actionLabel,
    text: `Hello ${params.fullName},\n\nUse the verification code below to confirm your email address on CyberVault. This code expires in 15 minutes and is single-use.\n\nVerification Code: ${params.otpCode}${linkSection}\nIf you did not initiate this request, you can safely ignore this message.\n\nRegards,\nCyberVault Security Team`,
    html: wrapHtmlEmail(
      actionLabel,
      `<p>Hello ${escapeHtml(params.fullName)},</p>
       <p>Use the single-use verification code below to verify your email address. It expires in <strong>15 minutes</strong>.</p>
       <div style="margin:18px 0;padding:14px 18px;background:#070708;border:1px solid #2c2c33;font-family:monospace;font-size:24px;letter-spacing:0.25em;color:#a3e635;text-align:center;">
         ${escapeHtml(params.otpCode)}
       </div>
       ${linkHtml}
       <p style="font-size:12px;color:#a1a1aa;">If you did not initiate this request, no action is required.</p>`
    ),
  });
}

export async function sendLoginNotificationEmail(params: {
  to: string;
  fullName: string;
  email: string;
  timestamp: string;
  device: string;
  location: string;
}): Promise<EmailDeliveryResult> {
  return deliverEmail({
    to: params.to,
    subject: 'New Login to Your CyberVault Account',
    text: `Hello ${params.fullName},\n\nA successful login to your CyberVault account was detected.\n\nLogin information:\n- Account: ${params.email}\n- Date and time: ${params.timestamp}\n- Device / Browser: ${params.device}\n- Approximate location: ${params.location}\n\nIf this was you, no action is required.\n\nIf you do not recognize this login, secure your account immediately by changing your password and revoking other active sessions.\n\nRegards,\nCyberVault Security Team`,
    html: wrapHtmlEmail(
      'New Login to Your CyberVault Account',
      `<p>Hello ${escapeHtml(params.fullName)},</p>
       <p>A successful login to your CyberVault account was detected.</p>
       <table style="width:100%;border-collapse:collapse;margin:16px 0;background:#070708;border:1px solid #242429;font-size:13px;">
         <tr><td style="padding:8px 12px;color:#a1a1aa;">Account</td><td style="padding:8px 12px;font-family:monospace;color:#fff;">${escapeHtml(params.email)}</td></tr>
         <tr><td style="padding:8px 12px;color:#a1a1aa;">Date and time</td><td style="padding:8px 12px;font-family:monospace;color:#fff;">${escapeHtml(params.timestamp)}</td></tr>
         <tr><td style="padding:8px 12px;color:#a1a1aa;">Device / Browser</td><td style="padding:8px 12px;color:#fff;">${escapeHtml(params.device)}</td></tr>
         <tr><td style="padding:8px 12px;color:#a1a1aa;">Approximate location</td><td style="padding:8px 12px;color:#fff;">${escapeHtml(params.location)}</td></tr>
       </table>
       <p>If this was you, no action is required.</p>
       <p style="color:#fbbf24;">If you do not recognize this login, secure your account immediately by changing your password and revoking other active sessions.</p>`
    ),
  });
}

export async function sendPasswordChangedEmail(params: {
  to: string;
  fullName: string;
  timestamp: string;
  device: string;
}): Promise<EmailDeliveryResult> {
  return deliverEmail({
    to: params.to,
    subject: 'Your CyberVault Password Was Changed',
    text: `Hello ${params.fullName},\n\nYour CyberVault account password was changed on ${params.timestamp} from ${params.device}.\n\nAll other active sessions have been revoked.\n\nIf you did not make this change, use password recovery immediately and review your account security settings.\n\nRegards,\nCyberVault Security Team`,
    html: wrapHtmlEmail(
      'Password Successfully Changed',
      `<p>Hello ${escapeHtml(params.fullName)},</p>
       <p>Your CyberVault account password was updated at <strong>${escapeHtml(params.timestamp)}</strong> (${escapeHtml(params.device)}).</p>
       <p>For your protection, all other active sessions were revoked.</p>
       <p style="color:#f87171;">If you did not authorize this change, initiate OTP recovery immediately.</p>`
    ),
  });
}

export async function sendPasswordResetOtpEmail(params: {
  to: string;
  fullName: string;
  otpCode: string;
}): Promise<EmailDeliveryResult> {
  return deliverEmail({
    to: params.to,
    subject: 'CyberVault Password Recovery Code',
    text: `Hello ${params.fullName},\n\nUse this single-use verification code to reset your CyberVault password. It expires in 5 minutes:\n\n${params.otpCode}\n\nIf you did not request a password reset, ignore this email; your password remains unchanged.\n\nRegards,\nCyberVault Security Team`,
    html: wrapHtmlEmail(
      'Password Recovery Verification Code',
      `<p>Hello ${escapeHtml(params.fullName)},</p>
       <p>Use the single-use code below to verify your identity and reset your CyberVault password. This code expires in <strong>5 minutes</strong>.</p>
       <div style="margin:18px 0;padding:14px 18px;background:#070708;border:1px solid #2c2c33;font-family:monospace;font-size:24px;letter-spacing:0.25em;color:#f59e0b;text-align:center;">
         ${escapeHtml(params.otpCode)}
       </div>
       <p style="font-size:12px;color:#a1a1aa;">If you did not request password recovery, you can safely ignore this message.</p>`
    ),
  });
}

export async function sendPasswordResetConfirmedEmail(params: {
  to: string;
  fullName: string;
  timestamp: string;
}): Promise<EmailDeliveryResult> {
  return deliverEmail({
    to: params.to,
    subject: 'CyberVault Password Reset Completed',
    text: `Hello ${params.fullName},\n\nYour CyberVault password reset was completed at ${params.timestamp}. All prior sessions have been revoked.\n\nRegards,\nCyberVault Security Team`,
    html: wrapHtmlEmail(
      'Password Reset Completed',
      `<p>Hello ${escapeHtml(params.fullName)},</p>
       <p>Your CyberVault password was reset on <strong>${escapeHtml(params.timestamp)}</strong>. All previous active sessions have been revoked.</p>`
    ),
  });
}

export async function sendAccountDeletedEmail(params: {
  to: string;
  fullName: string;
  timestamp: string;
}): Promise<EmailDeliveryResult> {
  return deliverEmail({
    to: params.to,
    subject: 'CyberVault Account Deletion Confirmation',
    text: `Hello ${params.fullName},\n\nYour CyberVault account and all associated scan records, files, reports, and notifications were permanently purged at ${params.timestamp}.\n\nRegards,\nCyberVault Security Team`,
    html: wrapHtmlEmail(
      'Account Deleted',
      `<p>Hello ${escapeHtml(params.fullName)},</p>
       <p>Your CyberVault account and associated investigation records, reports, and notifications were permanently deleted on <strong>${escapeHtml(params.timestamp)}</strong>.</p>`
    ),
  });
}
