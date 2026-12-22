import {
  setCustomMailTransportForTests,
  type MailMessage,
} from '../services/email/mailer.ts';

export interface CapturedEmail extends MailMessage {
  capturedAt: string;
}

export class TestMailbox {
  public messages: CapturedEmail[] = [];

  install(): void {
    this.messages = [];
    setCustomMailTransportForTests({
      sendMail: async (msg) => {
        this.messages.push({ ...msg, capturedAt: new Date().toISOString() });
      },
    });
  }

  uninstall(): void {
    setCustomMailTransportForTests(null);
  }

  latestFor(email: string): CapturedEmail | undefined {
    const target = email.toLowerCase();
    for (let i = this.messages.length - 1; i >= 0; i--) {
      if (this.messages[i].to.toLowerCase() === target) {
        return this.messages[i];
      }
    }
    return undefined;
  }

  extractSixDigitOtp(msg: CapturedEmail | undefined): string {
    if (!msg) return '';
    const match = msg.text.match(/\b(\d{6})\b/);
    return match ? match[1] : '';
  }
}

export interface TestSessionAgent {
  cookieHeader: string;
  csrfToken: string;
  email: string;
  userId?: string;
}

function updateCookiesFromResponse(currentCookie: string, res: Response): string {
  const jar = new Map<string, string>();
  if (currentCookie) {
    for (const part of currentCookie.split(';')) {
      const idx = part.indexOf('=');
      if (idx > 0) {
        jar.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
      }
    }
  }
  const setCookies = res.headers.getSetCookie?.() || [];
  for (const sc of setCookies) {
    const pair = sc.split(';')[0];
    const idx = pair.indexOf('=');
    if (idx > 0) {
      const k = pair.slice(0, idx).trim();
      const v = pair.slice(idx + 1).trim();
      if (!v) {
        jar.delete(k);
      } else {
        jar.set(k, v);
      }
    }
  }
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}

export async function registerAndVerifyUser(
  baseUrl: string,
  mailbox: TestMailbox,
  params: { fullName: string; email: string; password: string }
): Promise<TestSessionAgent> {
  // Never reuse a message from an earlier test or diagnostic send.
  mailbox.messages = [];
  const regRes = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fullName: params.fullName,
      email: params.email,
      password: params.password,
      acceptTerms: true,
    }),
  });
  const regBody = (await regRes.json().catch(() => ({}))) as {
    message?: string;
    emailDelivery?: { status?: string; message?: string };
  };
  // HTTP 200 is the anti-enumeration response for an already-verified account;
  // it does not create a fresh OTP and must not be treated as test registration.
  if (regRes.status !== 201) {
    throw new Error(
      `Register did not create a pending account (${regRes.status}): ${regBody.message || regBody.emailDelivery?.message || JSON.stringify(regBody)}`
    );
  }

  const mail = mailbox.latestFor(params.email);
  const otp = mailbox.extractSixDigitOtp(mail);
  if (!otp) {
    throw new Error(
      `No fresh verification OTP captured for ${params.email}; email delivery: ${JSON.stringify(regBody.emailDelivery || null)}`
    );
  }

  const verifyRes = await fetch(`${baseUrl}/api/auth/verify-email`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: params.email, otp }),
  });
  if (!verifyRes.ok) {
    throw new Error(`Verify email failed: ${await verifyRes.text()}`);
  }
  const cookieHeader = updateCookiesFromResponse('', verifyRes);
  const data = (await verifyRes.json()) as {
    csrfToken: string;
    user: { id: string };
  };

  return {
    cookieHeader,
    csrfToken: data.csrfToken,
    email: params.email,
    userId: data.user.id,
  };
}

export async function authedFetch(
  baseUrl: string,
  agent: TestSessionAgent,
  pathname: string,
  init: RequestInit = {}
): Promise<Response> {
  const headers = new Headers(init.headers || {});
  if (agent.cookieHeader) {
    headers.set('Cookie', agent.cookieHeader);
  }
  const method = (init.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && agent.csrfToken) {
    headers.set('X-CSRF-Token', agent.csrfToken);
  }

  const res = await fetch(`${baseUrl}${pathname}`, {
    ...init,
    headers,
  });
  agent.cookieHeader = updateCookiesFromResponse(agent.cookieHeader, res);
  return res;
}
