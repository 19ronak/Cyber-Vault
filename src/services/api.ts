import type {
  AppNotification,
  AppSettings,
  AuthUser,
  DashboardStats,
  EmailDeliveryInfo,
  EmailDiagnosticReport,
  FileSentryCapabilities,
  LoginActivityRecord,
  ScanRecord,
  ThreatIntelSummary,
  UserSessionInfo,
  YaraRuleSummary,
} from '../types/security';

export class ApiError extends Error {
  public status: number;
  public data: Record<string, unknown> | null;

  constructor(message: string, status: number, data: Record<string, unknown> | null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

const API_BASE_URL = String(import.meta.env.VITE_API_BASE_URL || '')
  .trim()
  .replace(/\/+$/, '');

export function resolveApiUrl(pathname: string): string {
  if (!API_BASE_URL || /^https?:\/\//i.test(pathname)) {
    return pathname;
  }
  return `${API_BASE_URL}${pathname.startsWith('/') ? '' : '/'}${pathname}`;
}

let memoryCsrfToken = '';

export function setCsrfToken(token: string | null | undefined): void {
  memoryCsrfToken = token ? String(token) : '';
}

function getCsrfTokenFromCookie(): string {
  if (typeof document === 'undefined') return '';
  for (const part of document.cookie.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    if (k === 'cv_csrf') {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return part.slice(idx + 1).trim();
      }
    }
  }
  return '';
}

export function getActiveCsrfToken(): string {
  return memoryCsrfToken || getCsrfTokenFromCookie();
}

export function normalizeScanRecord(scan: ScanRecord): ScanRecord {
  const safeFindings = Array.isArray(scan.findings)
    ? scan.findings.map((f) => ({
        ...f,
        confidence: f.confidence || 'medium',
        riskContribution: Number.isFinite(f.riskContribution) ? f.riskContribution : 0,
      }))
    : [];
  const safeThreatIntel = Array.isArray(scan.threatIntel) ? scan.threatIntel : [];
  const normalizedRiskLevel =
    scan.riskLevel === 'No Suspicious Indicators Found' ? 'Minimal Risk' : scan.riskLevel;

  const fallbackEvidenceCounts = {
    totalEvidenceFindings: safeFindings.length,
    riskContributingFindings: safeFindings.filter(
      (f) => f.severity !== 'info' && (f.riskContribution ?? 0) > 0
    ).length,
    informationalFindings: safeFindings.filter(
      (f) => f.severity === 'info' || (f.riskContribution ?? 0) <= 0
    ).length,
    criticalFindings: safeFindings.filter((f) => f.severity === 'critical').length,
    highFindings: safeFindings.filter((f) => f.severity === 'high').length,
    mediumFindings: safeFindings.filter((f) => f.severity === 'medium').length,
    lowFindings: safeFindings.filter((f) => f.severity === 'low').length,
    confirmedThreatIntelMatches: safeThreatIntel.filter((t) => t.status === 'malicious').length,
  };

  return {
    ...scan,
    riskLevel: normalizedRiskLevel,
    finalAssessment:
      scan.finalAssessment ||
      (normalizedRiskLevel === 'Inconclusive'
        ? 'Inconclusive'
        : normalizedRiskLevel === 'Minimal Risk'
          ? 'Clean'
          : 'Suspicious'),
    scanStatus: scan.scanStatus || 'completed',
    limitations: Array.isArray(scan.limitations) ? scan.limitations : undefined,
    evidenceCounts: scan.evidenceCounts || fallbackEvidenceCounts,
    stages: Array.isArray(scan.stages) ? scan.stages : [],
    findings: safeFindings,
    threatIntel: safeThreatIntel,
    fileDetails: scan.fileDetails
      ? {
          ...scan.fileDetails,
          metadata: scan.fileDetails.metadata || {},
          characteristics: scan.fileDetails.characteristics || {
            hasDoubleExtension: false,
            isExecutable: false,
            hasMacros: false,
            hasEmbeddedScripts: false,
            embeddedUrls: [],
            anomalies: [],
          },
          contentAnalysis: scan.fileDetails.contentAnalysis
            ? {
                ...scan.fileDetails.contentAnalysis,
                extractedUrls: Array.isArray(scan.fileDetails.contentAnalysis.extractedUrls)
                  ? scan.fileDetails.contentAnalysis.extractedUrls
                  : [],
                indicators: Array.isArray(scan.fileDetails.contentAnalysis.indicators)
                  ? scan.fileDetails.contentAnalysis.indicators
                  : [],
                mitigatingContext: Array.isArray(
                  scan.fileDetails.contentAnalysis.mitigatingContext
                )
                  ? scan.fileDetails.contentAnalysis.mitigatingContext
                  : [],
              }
            : undefined,
          malwareInspection: scan.fileDetails.malwareInspection
            ? {
                ...scan.fileDetails.malwareInspection,
                yara: {
                  ...scan.fileDetails.malwareInspection.yara,
                  ruleErrors: Array.isArray(scan.fileDetails.malwareInspection.yara?.ruleErrors)
                    ? scan.fileDetails.malwareInspection.yara.ruleErrors
                    : [],
                },
              }
            : undefined,
        }
      : undefined,
    urlDetails: scan.urlDetails
      ? {
          ...scan.urlDetails,
          networkOutcome: scan.urlDetails.networkOutcome || 'completed',
          networkOutcomeDetail: scan.urlDetails.networkOutcomeDetail || '',
          normalizationNotes: Array.isArray(scan.urlDetails.normalizationNotes)
            ? scan.urlDetails.normalizationNotes
            : [],
          fragmentParams: Array.isArray(scan.urlDetails.fragmentParams)
            ? scan.urlDetails.fragmentParams
            : [],
          embeddedRedirects: Array.isArray(scan.urlDetails.embeddedRedirects)
            ? scan.urlDetails.embeddedRedirects
            : [],
          queryParams: Array.isArray(scan.urlDetails.queryParams)
            ? scan.urlDetails.queryParams
            : [],
          phishingIndicators: Array.isArray(scan.urlDetails.phishingIndicators)
            ? scan.urlDetails.phishingIndicators
            : [],
          redirectChain: {
            checked: Boolean(scan.urlDetails.redirectChain?.checked),
            blocked: Boolean(scan.urlDetails.redirectChain?.blocked),
            blockedReason: scan.urlDetails.redirectChain?.blockedReason,
            outcome: scan.urlDetails.redirectChain?.outcome,
            redirectStatus: scan.urlDetails.redirectChain?.redirectStatus,
            errorCode: scan.urlDetails.redirectChain?.errorCode,
            hops: Array.isArray(scan.urlDetails.redirectChain?.hops)
              ? scan.urlDetails.redirectChain.hops
              : [],
            finalUrl: scan.urlDetails.redirectChain?.finalUrl || scan.target,
            totalRedirects: Number(scan.urlDetails.redirectChain?.totalRedirects || 0),
            durationMs: scan.urlDetails.redirectChain?.durationMs,
            note: scan.urlDetails.redirectChain?.note,
          },
        }
      : undefined,
  };
}

async function requestJson<T>(url: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase();
  const headers = new Headers(init.headers || {});
  if (method !== 'GET' && method !== 'HEAD') {
    const token = getActiveCsrfToken();
    if (token) {
      headers.set('X-CSRF-Token', token);
    }
  }

  const res = await fetch(resolveApiUrl(url), {
    ...init,
    headers,
    credentials: 'include',
  });
  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await res.json() : null;
  if (!res.ok) {
    throw new ApiError(
      data?.error || `Request failed (${res.status})`,
      res.status,
      data
    );
  }
  if (data && typeof data === 'object' && 'csrfToken' in data && data.csrfToken) {
    setCsrfToken(String(data.csrfToken));
  }
  return data as T;
}

export const api = {
  // Authentication & Security
  getMe(): Promise<{
    authenticated: boolean;
    user: AuthUser | null;
    csrfToken: string | null;
    smtpConfigured: boolean;
  }> {
    return requestJson('/api/auth/me');
  },

  register(payload: {
    fullName: string;
    email: string;
    password: string;
    acceptTerms: boolean;
  }): Promise<{
    ok: boolean;
    verificationRequired: boolean;
    email: string;
    message: string;
    emailDelivery: EmailDeliveryInfo;
  }> {
    return requestJson('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  verifyEmail(payload: {
    email?: string;
    otp?: string;
    token?: string;
  }): Promise<{
    verified: boolean;
    authenticated: boolean;
    user: AuthUser;
    csrfToken: string | null;
  }> {
    return requestJson('/api/auth/verify-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  resendVerification(email: string): Promise<{
    ok: boolean;
    message: string;
    emailDelivery: EmailDeliveryInfo;
  }> {
    return requestJson('/api/auth/resend-verification', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
  },

  login(payload: {
    email: string;
    password: string;
    rememberMe: boolean;
  }): Promise<{
    authenticated: boolean;
    user: AuthUser;
    csrfToken: string;
    emailDelivery: EmailDeliveryInfo;
  }> {
    return requestJson('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  async logout(): Promise<void> {
    await requestJson('/api/auth/logout', { method: 'POST' });
    setCsrfToken(null);
  },

  forgotPassword(email: string): Promise<{
    ok: boolean;
    message: string;
    emailDelivery: EmailDeliveryInfo;
  }> {
    return requestJson('/api/auth/forgot-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
  },

  verifyResetOtp(payload: {
    email: string;
    otp: string;
  }): Promise<{ verified: boolean; resetToken: string }> {
    return requestJson('/api/auth/verify-reset-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  resetPassword(payload: {
    email: string;
    resetToken: string;
    newPassword: string;
  }): Promise<{
    ok: boolean;
    message: string;
    emailDelivery: EmailDeliveryInfo;
  }> {
    return requestJson('/api/auth/reset-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  updateProfile(payload: {
    fullName?: string;
    email?: string;
    currentPassword?: string;
    loginNotificationsEnabled?: boolean;
  }): Promise<{
    user: AuthUser;
    emailChangeInitiated: boolean;
    emailDelivery?: EmailDeliveryInfo;
  }> {
    return requestJson('/api/auth/profile', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  verifyEmailChange(otp: string): Promise<{ verified: boolean; user: AuthUser }> {
    return requestJson('/api/auth/verify-email-change', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp }),
    });
  },

  changePassword(payload: {
    currentPassword: string;
    newPassword: string;
  }): Promise<{
    ok: boolean;
    csrfToken: string;
    user: AuthUser;
    emailDelivery: EmailDeliveryInfo;
    notification: AppNotification;
  }> {
    return requestJson('/api/auth/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  getSessions(): Promise<{ sessions: UserSessionInfo[] }> {
    return requestJson('/api/auth/sessions');
  },

  revokeSession(id: string): Promise<{ revoked: boolean; currentRevoked: boolean }> {
    return requestJson(`/api/auth/sessions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  revokeOtherSessions(): Promise<{ revokedCount: number }> {
    return requestJson('/api/auth/sessions/revoke-others', { method: 'POST' });
  },

  getLoginActivity(): Promise<{ activity: LoginActivityRecord[] }> {
    return requestJson('/api/auth/login-activity');
  },

  getEmailDiagnostics(): Promise<{ report: EmailDiagnosticReport }> {
    return requestJson('/api/auth/email-diagnostics');
  },

  sendDiagnosticTestEmail(): Promise<{ report: EmailDiagnosticReport }> {
    return requestJson('/api/auth/email-diagnostics/test', {
      method: 'POST',
    });
  },

  async deleteAccount(payload: {
    password: string;
    confirmation: string;
  }): Promise<{ deleted: boolean; emailDelivery: EmailDeliveryInfo }> {
    const res = await requestJson<{ deleted: boolean; emailDelivery: EmailDeliveryInfo }>(
      '/api/auth/delete-account',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }
    );
    setCsrfToken(null);
    return res;
  },

  // Workspace APIs
  async getDashboard(): Promise<DashboardStats> {
    const data = await requestJson<DashboardStats>('/api/dashboard');
    return {
      ...data,
      recentScans: (data.recentScans || []).map(normalizeScanRecord),
    };
  },

  getFileSentryCapabilities(): Promise<FileSentryCapabilities> {
    return requestJson('/api/filesentry/capabilities');
  },

  getYaraRules(): Promise<{ rules: YaraRuleSummary[] }> {
    return requestJson('/api/filesentry/rules');
  },

  async scanFiles(
    files: File[],
    enableExternalIntel: boolean
  ): Promise<{ scans: ScanRecord[] }> {
    const form = new FormData();
    for (const file of files) {
      form.append('files', file);
    }
    form.append('enableExternalIntel', String(enableExternalIntel));
    const data = await requestJson<{ scans: ScanRecord[] }>('/api/filesentry/scan', {
      method: 'POST',
      body: form,
    });
    return { scans: (data.scans || []).map(normalizeScanRecord) };
  },

  async rescanFile(id: string, enableExternalIntel: boolean): Promise<{ scan: ScanRecord }> {
    const data = await requestJson<{ scan: ScanRecord }>(
      `/api/filesentry/rescan/${encodeURIComponent(id)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enableExternalIntel }),
      }
    );
    return { scan: normalizeScanRecord(data.scan) };
  },

  async scanUrls(
    urls: string[],
    options: { enableExternalIntel: boolean; enableRedirectInspection: boolean }
  ): Promise<{ scans: ScanRecord[]; errors: Array<{ url: string; error: string }> }> {
    const data = await requestJson<{
      scans: ScanRecord[];
      errors: Array<{ url: string; error: string }>;
    }>('/api/linkshield/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        urls,
        enableExternalIntel: options.enableExternalIntel,
        enableRedirectInspection: options.enableRedirectInspection,
      }),
    });
    return {
      scans: (data.scans || []).map(normalizeScanRecord),
      errors: data.errors || [],
    };
  },

  async rescanUrl(id: string): Promise<{ scan: ScanRecord }> {
    const data = await requestJson<{ scan: ScanRecord }>(
      `/api/linkshield/rescan/${encodeURIComponent(id)}`,
      { method: 'POST' }
    );
    return { scan: normalizeScanRecord(data.scan) };
  },

  async listScans(params: Record<string, string | number | boolean | undefined>): Promise<{
    items: ScanRecord[];
    total: number;
    page: number;
    pageSize: number;
  }> {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '' && v !== 'all') {
        sp.set(k, String(v));
      }
    }
    const data = await requestJson<{
      items: ScanRecord[];
      total: number;
      page: number;
      pageSize: number;
    }>(`/api/scans?${sp.toString()}`);
    return {
      ...data,
      items: (data.items || []).map(normalizeScanRecord),
    };
  },

  async getScan(id: string): Promise<{ scan: ScanRecord }> {
    const data = await requestJson<{ scan: ScanRecord }>(
      `/api/scans/${encodeURIComponent(id)}`
    );
    return { scan: normalizeScanRecord(data.scan) };
  },

  deleteScan(id: string): Promise<{ deleted: boolean; id: string }> {
    return requestJson(`/api/scans/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  clearAllScans(): Promise<{ deletedCount: number }> {
    return requestJson('/api/scans', { method: 'DELETE' });
  },

  getReportPdfUrl(id: string): string {
    return resolveApiUrl(`/api/scans/${encodeURIComponent(id)}/report.pdf`);
  },

  async getThreatIntel(search = ''): Promise<ThreatIntelSummary> {
    const q = search.trim() ? `?search=${encodeURIComponent(search.trim())}` : '';
    const data = await requestJson<ThreatIntelSummary>(`/api/threat-intel${q}`);
    return {
      ...data,
      suspiciousFiles: (data.suspiciousFiles || []).map(normalizeScanRecord),
      suspiciousUrls: (data.suspiciousUrls || []).map(normalizeScanRecord),
    };
  },

  getSettings(): Promise<AppSettings> {
    return requestJson('/api/settings');
  },

  updateSettings(patch: Partial<Omit<AppSettings, 'apiStatus'>>): Promise<AppSettings> {
    return requestJson('/api/settings', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
  },

  purgeExpired(): Promise<{ deletedCount: number; retentionDays: number }> {
    return requestJson('/api/settings/purge', { method: 'POST' });
  },

  getNotifications(): Promise<{ notifications: AppNotification[] }> {
    return requestJson('/api/notifications');
  },

  markOneNotificationRead(id: string): Promise<{ ok: boolean }> {
    return requestJson(`/api/notifications/${encodeURIComponent(id)}/read`, {
      method: 'POST',
    });
  },

  dismissNotification(id: string): Promise<{ ok: boolean }> {
    return requestJson(`/api/notifications/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  markNotificationsRead(): Promise<{ ok: boolean }> {
    return requestJson('/api/notifications/read-all', { method: 'POST' });
  },
};
