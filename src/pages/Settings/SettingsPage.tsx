import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  KeyRound,
  Laptop,
  Loader2,
  MailCheck,
  RefreshCw,
  Save,
  Send,
  Shield,
  SlidersHorizontal,
  Trash2,
  User,
} from 'lucide-react';
import { api } from '../../services/api';
import { useAuth } from '../../context/AuthContext';
import { useNotifications } from '../../context/NotificationContext';
import {
  evaluatePasswordRules,
  PasswordStrengthField,
} from '../../components/PasswordStrengthField';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { formatDateTime } from '../../utils/format';
import type {
  AppSettings,
  EmailDiagnosticReport,
  LoginActivityRecord,
  UserSessionInfo,
} from '../../types/security';

type SettingsTab = 'profile' | 'security' | 'scanner' | 'danger';

export function SettingsPage({
  theme,
  onThemeChange,
}: {
  theme: 'dark' | 'light';
  onThemeChange: (t: 'dark' | 'light') => void;
}) {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const { user, setAuthenticatedUser, logout, smtpConfigured } = useAuth();
  const { refreshNotifications, pushToast } = useNotifications();

  const rawTab = searchParams.get('tab');
  const activeTab: SettingsTab =
    rawTab === 'security' || rawTab === 'scanner' || rawTab === 'danger'
      ? rawTab
      : 'profile';

  const setActiveTab = (tab: SettingsTab) => {
    setSearchParams({ tab }, { replace: true });
    setFeedback(null);
  };

  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error' | 'info';
    text: string;
  } | null>(null);

  // Profile state
  const [fullName, setFullName] = useState(user?.fullName || '');
  const [emailInput, setEmailInput] = useState(user?.email || '');
  const [emailChangePassword, setEmailChangePassword] = useState('');
  const [emailChangeOtp, setEmailChangeOtp] = useState('');
  const [loginNotificationsEnabled, setLoginNotificationsEnabled] = useState(
    user?.loginNotificationsEnabled ?? true
  );
  const [savingProfile, setSavingProfile] = useState(false);
  const [verifyingEmailChange, setVerifyingEmailChange] = useState(false);

  // Password change state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [changingPassword, setChangingPassword] = useState(false);

  // Sessions, login activity & email diagnostics
  const [sessions, setSessions] = useState<UserSessionInfo[]>([]);
  const [loginActivity, setLoginActivity] = useState<LoginActivityRecord[]>([]);
  const [loadingSecurity, setLoadingSecurity] = useState(false);
  const [emailDiag, setEmailDiag] = useState<EmailDiagnosticReport | null>(null);
  const [runningDiag, setRunningDiag] = useState(false);
  const [sendingTestEmail, setSendingTestEmail] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);

  // Scanner & retention settings
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [maxUploadMb, setMaxUploadMb] = useState(25);
  const [enableExternalIntel, setEnableExternalIntel] = useState(false);
  const [enableRedirectInspection, setEnableRedirectInspection] = useState(true);
  const [retentionDays, setRetentionDays] = useState(90);
  const [privacyMinimizeLogs, setPrivacyMinimizeLogs] = useState(true);
  const [savingScanner, setSavingScanner] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);

  // Delete Account modal state
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [deletePassword, setDeletePassword] = useState('');
  const [deleteConfirmText, setDeleteConfirmText] = useState('');
  const [deletingAccount, setDeletingAccount] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  useEffect(() => {
    if (user) {
      setFullName(user.fullName);
      setEmailInput(user.email);
      setLoginNotificationsEnabled(user.loginNotificationsEnabled);
    }
  }, [user]);

  useEffect(() => {
    api
      .getSettings()
      .then((s) => {
        setSettings(s);
        setMaxUploadMb(s.maxUploadMb);
        setEnableExternalIntel(s.enableExternalIntel);
        setEnableRedirectInspection(s.enableRedirectInspection);
        setRetentionDays(s.retentionDays);
        setPrivacyMinimizeLogs(s.privacyMinimizeLogs);
      })
      .catch(() => {
        // ignore
      });
  }, []);

  const loadSecurityTelemetry = async () => {
    setLoadingSecurity(true);
    try {
      const [sesRes, actRes] = await Promise.all([
        api.getSessions(),
        api.getLoginActivity(),
      ]);
      setSessions(sesRes.sessions);
      setLoginActivity(actRes.activity);
    } catch {
      // ignore
    } finally {
      setLoadingSecurity(false);
    }
  };

  useEffect(() => {
    if (activeTab === 'security') {
      void loadSecurityTelemetry();
    }
  }, [activeTab]);

  const handleSaveProfile = async (e: FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    setFeedback(null);
    try {
      const emailChanged =
        emailInput.trim().toLowerCase() !== (user?.email || '').toLowerCase();
      const res = await api.updateProfile({
        fullName,
        loginNotificationsEnabled,
        ...(emailChanged
          ? { email: emailInput.trim(), currentPassword: emailChangePassword }
          : {}),
      });
      setAuthenticatedUser(res.user);
      setEmailChangePassword('');
      if (res.emailChangeInitiated) {
        setFeedback({
          type: res.emailDelivery?.status === 'failed' ? 'error' : 'info',
          text:
            res.emailDelivery?.status === 'sent'
              ? `Verification code sent to ${res.user.pendingEmail}. Enter the 6-digit code below to complete your email change.`
              : `Email change requested for ${res.user.pendingEmail}. ${res.emailDelivery?.message || ''}`,
        });
      } else {
        setFeedback({ type: 'success', text: 'Profile preferences saved.' });
      }
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleConfirmEmailChange = async (e: FormEvent) => {
    e.preventDefault();
    setVerifyingEmailChange(true);
    setFeedback(null);
    try {
      const res = await api.verifyEmailChange(emailChangeOtp);
      setAuthenticatedUser(res.user);
      setEmailChangeOtp('');
      setEmailInput(res.user.email);
      await refreshNotifications(true);
      setFeedback({
        type: 'success',
        text: `Primary email address updated to ${res.user.email}.`,
      });
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    } finally {
      setVerifyingEmailChange(false);
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (!evaluatePasswordRules(newPassword).valid) {
      setFeedback({
        type: 'error',
        text: 'New password does not meet all security requirements.',
      });
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setFeedback({ type: 'error', text: 'New password confirmation does not match.' });
      return;
    }

    setChangingPassword(true);
    try {
      const res = await api.changePassword({ currentPassword, newPassword });
      setAuthenticatedUser(res.user, res.csrfToken);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      await refreshNotifications(true);
      await loadSecurityTelemetry();
      setFeedback({
        type: res.emailDelivery.status === 'failed' ? 'info' : 'success',
        text:
          res.emailDelivery.status === 'sent'
            ? 'Password updated. All other active sessions were signed out and a security alert was emailed.'
            : `Password updated and all other active sessions were signed out. (${res.emailDelivery.message})`,
      });
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    } finally {
      setChangingPassword(false);
    }
  };

  const handleRunEmailDiagnostics = async () => {
    setDiagError(null);
    setRunningDiag(true);
    try {
      const res = await api.getEmailDiagnostics();
      setEmailDiag(res.report);
    } catch (err) {
      setDiagError((err as Error).message || 'Could not run email diagnostics.');
    } finally {
      setRunningDiag(false);
    }
  };

  const handleSendDiagnosticTestEmail = async () => {
    setDiagError(null);
    setSendingTestEmail(true);
    try {
      const res = await api.sendDiagnosticTestEmail();
      setEmailDiag(res.report);
      const testStep = res.report.checks.testSend;
      if (testStep?.status === 'pass') {
        pushToast({
          title: 'Diagnostic email accepted',
          message: testStep.message,
          severity: 'success',
        });
      } else if (testStep) {
        pushToast({
          title: 'Diagnostic email failed',
          message: testStep.message,
          severity: 'warning',
        });
      }
    } catch (err) {
      setDiagError((err as Error).message || 'Could not dispatch diagnostic test email.');
    } finally {
      setSendingTestEmail(false);
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    try {
      const res = await api.revokeSession(sessionId);
      if (res.currentRevoked) {
        await logout();
        navigate('/login', { replace: true });
        return;
      }
      setSessions((prev) => prev.filter((s) => s.id !== sessionId));
      pushToast({
        title: 'Session revoked',
        message: 'The selected browser session has been signed out.',
        severity: 'info',
      });
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    }
  };

  const handleRevokeOtherSessions = async () => {
    try {
      const res = await api.revokeOtherSessions();
      await loadSecurityTelemetry();
      setFeedback({
        type: 'success',
        text: `Signed out ${res.revokedCount} other active session(s).`,
      });
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    }
  };

  const handleSaveScanner = async () => {
    setSavingScanner(true);
    setFeedback(null);
    try {
      const updated = await api.updateSettings({
        theme,
        maxUploadMb,
        enableExternalIntel,
        enableRedirectInspection,
        retentionDays,
        privacyMinimizeLogs,
      });
      setSettings(updated);
      setFeedback({ type: 'success', text: 'Scanner and retention preferences saved.' });
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    } finally {
      setSavingScanner(false);
    }
  };

  const handlePurge = async () => {
    try {
      const res = await api.purgeExpired();
      setFeedback({
        type: 'success',
        text: `Purged ${res.deletedCount} expired record(s) older than ${res.retentionDays} days.`,
      });
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    }
  };

  const handleClearAll = async () => {
    try {
      const res = await api.clearAllScans();
      setConfirmClear(false);
      await refreshNotifications(false);
      setFeedback({
        type: 'success',
        text: `Deleted ${res.deletedCount} investigation record(s) from your workspace.`,
      });
    } catch (err) {
      setFeedback({ type: 'error', text: (err as Error).message });
    }
  };

  const handleDeleteAccount = async (e: FormEvent) => {
    e.preventDefault();
    setDeleteError(null);
    setDeletingAccount(true);
    try {
      await api.deleteAccount({
        password: deletePassword,
        confirmation: deleteConfirmText.trim(),
      });
      setAuthenticatedUser(null, null);
      navigate('/login', { replace: true });
    } catch (err) {
      setDeleteError((err as Error).message || 'Could not delete account.');
    } finally {
      setDeletingAccount(false);
    }
  };

  const tabs: Array<{ id: SettingsTab; label: string; icon: typeof User }> = [
    { id: 'profile', label: 'Profile', icon: User },
    { id: 'security', label: 'Security & Password', icon: Shield },
    { id: 'scanner', label: 'Scanner & Retention', icon: SlidersHorizontal },
    { id: 'danger', label: 'Danger Zone', icon: AlertTriangle },
  ];

  return (
    <div className="space-y-8 max-w-5xl">
      <div className="pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <h2 className="text-2xl sm:text-3xl font-display font-bold tracking-tight text-zinc-950 dark:text-white">
          Account &amp; Workspace Settings
        </h2>
        <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400">
          Manage your profile, password, active sessions, security notifications, and inspection preferences.
        </p>
      </div>

      {/* Horizontal Navigation Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-zinc-200 dark:border-[#242429] pb-3">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded text-xs font-medium transition-colors cursor-pointer ${
                active
                  ? tab.id === 'danger'
                    ? 'bg-red-500/15 text-red-600 dark:text-red-400 border border-red-500/30'
                    : 'bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950'
                  : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-[#17171A]'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {feedback && (
        <div
          className={`rounded border px-4 py-3 text-xs flex items-start gap-2.5 ${
            feedback.type === 'error'
              ? 'border-red-500/35 bg-red-500/10 text-red-700 dark:text-red-300'
              : feedback.type === 'info'
                ? 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300'
                : 'border-lime-600/35 bg-lime-500/10 text-lime-800 dark:text-lime-300'
          }`}
        >
          <Check className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{feedback.text}</span>
        </div>
      )}

      {/* TAB 1: PROFILE */}
      {activeTab === 'profile' && (
        <div className="space-y-8">
          <form onSubmit={handleSaveProfile} className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Full Name
                </label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  required
                  className="w-full h-10 px-3.5 rounded border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-sm"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Email Address
                </label>
                <input
                  type="email"
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  required
                  className="w-full h-10 px-3.5 rounded border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-sm"
                />
              </div>
            </div>

            {emailInput.trim().toLowerCase() !== (user?.email || '').toLowerCase() && (
              <div className="p-4 rounded border border-amber-500/30 bg-amber-500/5 space-y-2 max-w-md">
                <label className="block text-xs font-medium text-zinc-800 dark:text-zinc-200">
                  Confirm current password to change email
                </label>
                <input
                  type="password"
                  value={emailChangePassword}
                  onChange={(e) => setEmailChangePassword(e.target.value)}
                  required
                  placeholder="Enter current password"
                  className="w-full h-9 px-3 rounded border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#0D0D0F] text-xs"
                />
                <p className="text-[11px] text-zinc-500">
                  A 6-digit verification code will be issued to the new email address before the change takes effect.
                </p>
              </div>
            )}

            <label className="flex items-start gap-3 text-xs text-zinc-700 dark:text-zinc-300 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={loginNotificationsEnabled}
                onChange={(e) => setLoginNotificationsEnabled(e.target.checked)}
                className="mt-0.5 rounded border-zinc-400 accent-lime-500"
              />
              <div>
                <div className="font-medium text-zinc-900 dark:text-zinc-100">
                  Email login security notifications
                </div>
                <p className="text-zinc-500 mt-0.5">
                  Send an email alert when your account signs in (throttled within 15 minutes for the same IP &amp; device).
                  {!smtpConfigured && ' (Requires server email delivery configuration.)'}
                </p>
              </div>
            </label>

            <div>
              <button
                type="submit"
                disabled={savingProfile}
                className="inline-flex items-center gap-2 px-4 py-2 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold hover:opacity-95 disabled:opacity-50 cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" />
                <span>{savingProfile ? 'Saving...' : 'Save Profile'}</span>
              </button>
            </div>
          </form>

          {user?.pendingEmail && (
            <form
              onSubmit={handleConfirmEmailChange}
              className="rounded-md border border-lime-600/35 bg-lime-500/5 p-5 space-y-3 max-w-lg"
            >
              <div className="flex items-center gap-2 text-xs font-semibold text-lime-700 dark:text-lime-400">
                <MailCheck className="w-4 h-4" />
                <span>Pending email verification: {user.pendingEmail}</span>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={emailChangeOtp}
                  onChange={(e) => setEmailChangeOtp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="6-digit code"
                  className="h-9 w-40 px-3 rounded border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#0D0D0F] font-mono text-sm tracking-widest"
                />
                <button
                  type="submit"
                  disabled={verifyingEmailChange || emailChangeOtp.length !== 6}
                  className="h-9 px-4 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                >
                  {verifyingEmailChange ? 'Verifying...' : 'Confirm Email'}
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {/* TAB 2: SECURITY & PASSWORD */}
      {activeTab === 'security' && (
        <div className="space-y-10">
          {/* Verification Status Banner */}
          <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-zinc-200 dark:border-[#242429]">
            <div className="flex items-center gap-3">
              <CheckCircle2 className="w-5 h-5 text-lime-600 dark:text-lime-400 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-zinc-900 dark:text-white">
                  Email Identity Verified
                </div>
                <div className="text-xs text-zinc-500 font-mono mt-0.5">
                  {user?.email} · Verified {user?.emailVerifiedAt ? formatDateTime(user.emailVerifiedAt) : 'Active'}
                </div>
              </div>
            </div>
            <span className="text-xs font-mono text-zinc-500">
              Login Email Alerts: {user?.loginNotificationsEnabled ? 'Enabled' : 'Disabled'}
            </span>
          </div>

          {/* Email Delivery Diagnostics */}
          <section className="space-y-4 pb-8 border-b border-zinc-200 dark:border-[#242429]">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h3 className="text-base font-display font-semibold text-zinc-900 dark:text-white">
                  Outbound Email Delivery Diagnostics
                </h3>
                <p className="text-xs text-zinc-500 mt-1">
                  Inspect server mail configuration, DNS resolution, port reachability, and test live acceptance to{' '}
                  <span className="font-mono text-zinc-700 dark:text-zinc-300">{user?.email}</span>.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleRunEmailDiagnostics()}
                  disabled={runningDiag || sendingTestEmail}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium text-zinc-800 dark:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-[#17171A] disabled:opacity-50 cursor-pointer"
                >
                  {runningDiag ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="w-3.5 h-3.5" />
                  )}
                  <span>{runningDiag ? 'Checking...' : 'Run Diagnostics'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleSendDiagnosticTestEmail()}
                  disabled={runningDiag || sendingTestEmail}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold hover:opacity-95 disabled:opacity-50 cursor-pointer"
                >
                  {sendingTestEmail ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Send className="w-3.5 h-3.5" />
                  )}
                  <span>{sendingTestEmail ? 'Sending...' : 'Send Test Email'}</span>
                </button>
              </div>
            </div>

            {diagError && (
              <div className="p-3 rounded border border-red-500/35 bg-red-500/10 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{diagError}</span>
              </div>
            )}

            {emailDiag && (
              <div className="rounded border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-4 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs pb-3 border-b border-zinc-200 dark:border-[#202026]">
                  <div className="flex flex-wrap items-center gap-3 font-mono">
                    <span className="text-zinc-700 dark:text-zinc-200">
                      Transport: <strong>{emailDiag.activeTransport.toUpperCase()}</strong>
                    </span>
                    <span className="text-zinc-500">·</span>
                    <span className="text-zinc-500">
                      SMTP Port {emailDiag.smtpConfig.port} ({emailDiag.smtpConfig.tlsMode})
                    </span>
                  </div>
                  <span className="text-[11px] font-mono text-zinc-500">
                    Checked {formatDateTime(emailDiag.timestamp)}
                  </span>
                </div>

                {/* Environment Variables Presence (booleans only) */}
                <div>
                  <div className="text-[11px] font-medium uppercase tracking-wider text-zinc-500 mb-2">
                    Server Environment Variables (Presence Only)
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2 text-[11px] font-mono">
                    {Object.entries(emailDiag.env).map(([envKey, isSet]) => (
                      <div
                        key={envKey}
                        className="flex items-center justify-between px-2.5 py-1.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-200 dark:border-[#202026]"
                      >
                        <span className="text-zinc-700 dark:text-zinc-300 truncate mr-2">
                          {envKey}
                        </span>
                        <span
                          className={
                            isSet
                              ? 'text-lime-700 dark:text-lime-400 font-semibold'
                              : 'text-zinc-400'
                          }
                        >
                          {isSet ? 'Set' : 'Unset'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Pipeline Check Steps */}
                <div className="space-y-2">
                  {[
                    { key: 'envConfig', label: 'Configuration', step: emailDiag.checks.envConfig },
                    { key: 'dnsResolution', label: 'SMTP DNS Lookup', step: emailDiag.checks.dnsResolution },
                    { key: 'tcpConnection', label: 'SMTP TCP Port', step: emailDiag.checks.tcpConnection },
                    { key: 'smtpAuthVerify', label: 'SMTP TLS & Auth', step: emailDiag.checks.smtpAuthVerify },
                    {
                      key: 'httpsApiReachability',
                      label: 'HTTPS API (Port 443)',
                      step: emailDiag.checks.httpsApiReachability,
                    },
                    ...(emailDiag.checks.testSend
                      ? [{ key: 'testSend', label: 'Live Test Dispatch', step: emailDiag.checks.testSend }]
                      : []),
                  ].map(({ key, label, step }) => (
                    <div
                      key={key}
                      className="flex flex-col sm:flex-row sm:items-center justify-between gap-1.5 px-3 py-2 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-200 dark:border-[#202026] text-xs"
                    >
                      <div className="flex items-center gap-2 font-medium text-zinc-900 dark:text-zinc-100 min-w-[160px]">
                        <span
                          className={`inline-block w-2 h-2 rounded-full ${
                            step.status === 'pass'
                              ? 'bg-lime-500'
                              : step.status === 'fail'
                                ? 'bg-red-500'
                                : step.status === 'warn'
                                  ? 'bg-amber-500'
                                  : 'bg-zinc-400'
                          }`}
                        />
                        <span>{label}</span>
                      </div>
                      <div className="flex-1 text-zinc-600 dark:text-zinc-400">{step.message}</div>
                      <div className="font-mono text-[11px] uppercase shrink-0 text-zinc-500">
                        {step.status}
                        {typeof step.latencyMs === 'number' ? ` · ${step.latencyMs}ms` : ''}
                        {step.errorCode ? ` · ${step.errorCode}` : ''}
                        {typeof step.responseCode === 'number' ? ` · ${step.responseCode}` : ''}
                      </div>
                    </div>
                  ))}
                </div>

                {emailDiag.recommendations.length > 0 && (
                  <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30 text-xs text-amber-800 dark:text-amber-300 space-y-1">
                    <div className="font-semibold">Recommended Actions</div>
                    <ul className="list-disc pl-4 space-y-0.5">
                      {emailDiag.recommendations.map((rec, i) => (
                        <li key={i}>{rec}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Change Password Form */}
          <section className="space-y-4 max-w-xl">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-zinc-500" />
              <h3 className="text-base font-display font-semibold text-zinc-900 dark:text-white">
                Change Password
              </h3>
            </div>
            <p className="text-xs text-zinc-500">
              Updating your password rotates your active session and automatically revokes all other signed-in devices.
            </p>
            <form onSubmit={handleChangePassword} className="space-y-4">
              <PasswordStrengthField
                id="sec-current-pw"
                label="Current Password"
                value={currentPassword}
                onChange={setCurrentPassword}
                autoComplete="current-password"
              />
              <PasswordStrengthField
                id="sec-new-pw"
                label="New Password"
                value={newPassword}
                onChange={setNewPassword}
                showStrength
              />
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Confirm New Password
                </label>
                <input
                  type="password"
                  value={confirmNewPassword}
                  onChange={(e) => setConfirmNewPassword(e.target.value)}
                  required
                  className="w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm"
                />
              </div>
              <button
                type="submit"
                disabled={changingPassword}
                className="inline-flex items-center gap-2 px-4 py-2 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
              >
                {changingPassword && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                <span>{changingPassword ? 'Updating...' : 'Update Password'}</span>
              </button>
            </form>
          </section>

          {/* Active Sessions */}
          <section className="space-y-4 pt-6 border-t border-zinc-200 dark:border-[#242429]">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-base font-display font-semibold text-zinc-900 dark:text-white">
                  Active Sessions ({sessions.length})
                </h3>
                <p className="text-xs text-zinc-500">
                  Devices currently holding an active HTTP-only session cookie.
                </p>
              </div>
              {sessions.length > 1 && (
                <button
                  type="button"
                  onClick={() => void handleRevokeOtherSessions()}
                  className="px-3 py-1.5 rounded border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium hover:bg-zinc-100 dark:hover:bg-[#17171A] cursor-pointer"
                >
                  Revoke All Other Sessions
                </button>
              )}
            </div>

            {loadingSecurity ? (
              <div className="text-xs text-zinc-500 py-4">Loading session telemetry...</div>
            ) : (
              <div className="overflow-x-auto rounded border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113]">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-200 dark:border-[#242429] text-zinc-500">
                    <tr>
                      <th className="py-2.5 px-4 font-medium">Client / Device</th>
                      <th className="py-2.5 px-4 font-medium">IP Address</th>
                      <th className="py-2.5 px-4 font-medium">Last Activity</th>
                      <th className="py-2.5 px-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-200/70 dark:divide-[#202026]">
                    {sessions.map((s) => (
                      <tr key={s.id}>
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-2">
                            <Laptop className="w-3.5 h-3.5 text-zinc-400" />
                            <span className="font-medium text-zinc-900 dark:text-zinc-100">
                              {s.deviceLabel}
                            </span>
                            {s.current && (
                              <span className="text-[11px] font-mono text-lime-700 dark:text-lime-400">
                                (Current)
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-zinc-600 dark:text-zinc-400">
                          {s.ipAddress}
                        </td>
                        <td className="py-3 px-4 font-mono text-zinc-500">
                          {formatDateTime(s.lastSeenAt)}
                        </td>
                        <td className="py-3 px-4 text-right">
                          <button
                            type="button"
                            onClick={() => void handleRevokeSession(s.id)}
                            className="text-red-600 dark:text-red-400 hover:underline font-medium cursor-pointer"
                          >
                            {s.current ? 'Sign out' : 'Revoke'}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Recent Login Activity Log */}
          <section className="space-y-4 pt-6 border-t border-zinc-200 dark:border-[#242429]">
            <div>
              <h3 className="text-base font-display font-semibold text-zinc-900 dark:text-white">
                Recent Sign-In Activity
              </h3>
              <p className="text-xs text-zinc-500">
                Audited sign-ins along with login alert email delivery status.
              </p>
            </div>
            <div className="overflow-x-auto rounded border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113]">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-zinc-200 dark:border-[#242429] text-zinc-500">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Timestamp</th>
                    <th className="py-2.5 px-4 font-medium">Device</th>
                    <th className="py-2.5 px-4 font-medium">IP &amp; Location</th>
                    <th className="py-2.5 px-4 font-medium">Email Alert</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-200/70 dark:divide-[#202026]">
                  {loginActivity.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-6 text-center text-zinc-500">
                        No sign-in activity recorded yet.
                      </td>
                    </tr>
                  ) : (
                    loginActivity.map((item) => (
                      <tr key={item.id}>
                        <td className="py-3 px-4 font-mono text-zinc-600 dark:text-zinc-400 whitespace-nowrap">
                          {formatDateTime(item.createdAt)}
                        </td>
                        <td className="py-3 px-4 text-zinc-800 dark:text-zinc-200">
                          {item.deviceLabel}
                        </td>
                        <td className="py-3 px-4 text-zinc-500">
                          <span className="font-mono">{item.ipAddress}</span>
                          <span className="mx-1.5">·</span>
                          <span>{item.locationSummary}</span>
                        </td>
                        <td
                          className={`py-3 px-4 font-mono capitalize ${
                            item.emailNotificationStatus === 'failed'
                              ? 'text-red-600 dark:text-red-400'
                              : item.emailNotificationStatus === 'sent'
                                ? 'text-lime-700 dark:text-lime-400'
                                : 'text-zinc-500'
                          }`}
                        >
                          {item.emailNotificationStatus}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* TAB 3: SCANNER & RETENTION PREFERENCES */}
      {activeTab === 'scanner' && (
        <div className="space-y-8">
          <section className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-zinc-200 dark:border-[#242429]">
            <div className="text-xs">
              <h3 className="text-base font-display font-semibold text-zinc-900 dark:text-white">
                Interface Theme
              </h3>
              <p className="mt-1 text-zinc-500">
                Switch between graphite dark workstation and light architectural contrast mode.
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 rounded border border-zinc-300 dark:border-[#242429] bg-zinc-100 dark:bg-[#0D0D0F] text-xs">
              <button
                type="button"
                onClick={() => onThemeChange('dark')}
                className={`px-3 py-1.5 rounded font-medium cursor-pointer ${
                  theme === 'dark'
                    ? 'bg-white dark:bg-[#1A1A1F] text-zinc-950 dark:text-white shadow-sm'
                    : 'text-zinc-600 dark:text-zinc-400'
                }`}
              >
                Dark
              </button>
              <button
                type="button"
                onClick={() => onThemeChange('light')}
                className={`px-3 py-1.5 rounded font-medium cursor-pointer ${
                  theme === 'light'
                    ? 'bg-white dark:bg-[#1A1A1F] text-zinc-950 dark:text-white shadow-sm'
                    : 'text-zinc-600 dark:text-zinc-400'
                }`}
              >
                Light
              </button>
            </div>
          </section>

          <section className="space-y-5">
            <h3 className="text-base font-display font-semibold text-zinc-900 dark:text-white">
              Inspection Defaults &amp; Retention
            </h3>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-5 max-w-2xl text-xs">
              <div>
                <label className="block font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">
                  Maximum FileSentry Upload Size (MB, max 50)
                </label>
                <input
                  type="number"
                  min={1}
                  max={50}
                  value={maxUploadMb}
                  onChange={(e) => setMaxUploadMb(Number(e.target.value))}
                  className="w-full h-10 px-3.5 rounded border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] font-mono"
                />
              </div>

              <div>
                <label className="block font-medium text-zinc-700 dark:text-zinc-300 mb-1.5">
                  Investigation History Retention (Days)
                </label>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(Number(e.target.value))}
                  className="w-full h-10 px-3.5 rounded border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] font-mono"
                />
              </div>
            </div>

            <div className="space-y-3 text-xs pt-1">
              <label className="flex items-center gap-2.5 text-zinc-700 dark:text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableRedirectInspection}
                  onChange={(e) => setEnableRedirectInspection(e.target.checked)}
                  className="rounded border-zinc-400 accent-lime-500"
                />
                <span>Trace HTTP redirect chains by default in LinkShield</span>
              </label>
              <label className="flex items-center gap-2.5 text-zinc-700 dark:text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enableExternalIntel}
                  onChange={(e) => setEnableExternalIntel(e.target.checked)}
                  className="rounded border-zinc-400 accent-lime-500"
                />
                <span>
                  Query external threat reputation lookups by default (sends file SHA-256 hash only, never file contents)
                </span>
              </label>
              <label className="flex items-center gap-2.5 text-zinc-700 dark:text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={privacyMinimizeLogs}
                  onChange={(e) => setPrivacyMinimizeLogs(e.target.checked)}
                  className="rounded border-zinc-400 accent-lime-500"
                />
                <span>Immediately purge uploaded temporary artifacts from disk after inspection</span>
              </label>
            </div>

            <div>
              <button
                type="button"
                onClick={handleSaveScanner}
                disabled={savingScanner}
                className="inline-flex items-center gap-2 px-4 py-2 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold disabled:opacity-50 cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" />
                <span>{savingScanner ? 'Saving...' : 'Save Preferences'}</span>
              </button>
            </div>
          </section>

          <section className="pt-6 border-t border-zinc-200 dark:border-[#242429] space-y-4">
            <h3 className="text-base font-display font-semibold text-zinc-900 dark:text-white">
              Workspace Data Maintenance
            </h3>
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <button
                type="button"
                onClick={handlePurge}
                className="px-4 py-2 rounded border border-zinc-300 dark:border-[#2C2C33] text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#1A1A1F] font-medium cursor-pointer"
              >
                Purge Records Older Than {settings?.retentionDays ?? retentionDays} Days
              </button>
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10 font-medium cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Clear All Scan History</span>
              </button>
            </div>
          </section>
        </div>
      )}

      {/* TAB 4: DANGER ZONE (DELETE ACCOUNT) */}
      {activeTab === 'danger' && (
        <section className="rounded-md border border-red-500/40 bg-red-500/5 p-6 space-y-4 max-w-2xl">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
            <div>
              <h3 className="text-base font-display font-semibold text-red-700 dark:text-red-300">
                Permanently Delete Account
              </h3>
              <p className="mt-1.5 text-xs text-zinc-700 dark:text-zinc-300 leading-relaxed">
                Deleting your CyberVault account immediately and permanently erases your profile, all FileSentry and LinkShield scan records, findings, generated reports, notifications, and active sessions. This action cannot be undone.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => {
              setDeleteError(null);
              setDeletePassword('');
              setDeleteConfirmText('');
              setDeleteModalOpen(true);
            }}
            className="inline-flex items-center gap-2 px-4 py-2 rounded bg-red-600 hover:bg-red-700 text-white text-xs font-semibold cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Delete My Account</span>
          </button>
        </section>
      )}

      <ConfirmDialog
        open={confirmClear}
        title="Clear All Scan History"
        description="Permanently delete every FileSentry and LinkShield record, finding, and scan alert stored in your account?"
        confirmLabel="Clear Everything"
        onConfirm={handleClearAll}
        onCancel={() => setConfirmClear(false)}
      />

      {deleteModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75">
          <form
            onSubmit={handleDeleteAccount}
            className="w-full max-w-md rounded-md border border-red-500/40 bg-white dark:bg-[#111113] p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center gap-2 text-red-600 dark:text-red-400">
              <AlertTriangle className="w-5 h-5" />
              <h3 className="font-display text-base font-semibold">
                Confirm Permanent Account Deletion
              </h3>
            </div>
            <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
              Enter your current password and type <strong className="font-mono text-zinc-900 dark:text-zinc-100">DELETE</strong> below to confirm irreversible deletion of your account and all investigation records.
            </p>

            {deleteError && (
              <div className="p-2.5 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-600 dark:text-red-300">
                {deleteError}
              </div>
            )}

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Current Password
              </label>
              <input
                type="password"
                value={deletePassword}
                onChange={(e) => setDeletePassword(e.target.value)}
                required
                className="w-full h-9 px-3 rounded border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] text-sm"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                Type <span className="font-mono">DELETE</span> to confirm
              </label>
              <input
                type="text"
                value={deleteConfirmText}
                onChange={(e) => setDeleteConfirmText(e.target.value)}
                placeholder="DELETE"
                required
                className="w-full h-9 px-3 rounded border border-zinc-300 dark:border-[#2C2C33] bg-zinc-50 dark:bg-[#070708] font-mono text-sm"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setDeleteModalOpen(false)}
                className="px-3.5 py-2 rounded border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={deletingAccount || deleteConfirmText.trim() !== 'DELETE'}
                className="px-4 py-2 rounded bg-red-600 hover:bg-red-700 text-white text-xs font-semibold disabled:opacity-50 cursor-pointer"
              >
                {deletingAccount ? 'Deleting...' : 'Permanently Delete'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
