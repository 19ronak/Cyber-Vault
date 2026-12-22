import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Loader2, MailCheck } from 'lucide-react';
import { AuthLayout } from '../../components/AuthLayout';
import {
  evaluatePasswordRules,
  PasswordStrengthField,
} from '../../components/PasswordStrengthField';
import { ApiError, api } from '../../services/api';
import type { EmailDeliveryInfo } from '../../types/security';

interface ForgotPasswordPageProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

type RecoveryStep = 'request' | 'otp' | 'reset' | 'done';

export function ForgotPasswordPage({ theme, onToggleTheme }: ForgotPasswordPageProps) {
  const [step, setStep] = useState<RecoveryStep>('request');
  const [email, setEmail] = useState('');
  const [otp, setOtp] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [delivery, setDelivery] = useState<EmailDeliveryInfo | null>(null);

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = window.setInterval(() => setCooldown((c) => Math.max(0, c - 1)), 1000);
    return () => window.clearInterval(t);
  }, [cooldown]);

  const handleRequestOtp = async (e?: FormEvent) => {
    e?.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.forgotPassword(email);
      setDelivery(res.emailDelivery);
      setCooldown(60);
      setStep('otp');
    } catch (err) {
      if (err instanceof ApiError && typeof err.data?.cooldownSeconds === 'number') {
        setCooldown(err.data.cooldownSeconds);
      }
      setError((err as Error).message || 'Could not initiate password recovery.');
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyOtp = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.verifyResetOtp({ email, otp });
      setResetToken(res.resetToken);
      setStep('reset');
    } catch (err) {
      setError((err as Error).message || 'Invalid or expired recovery code.');
    } finally {
      setLoading(false);
    }
  };

  const handleResetPassword = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!evaluatePasswordRules(newPassword).valid) {
      setError('Password does not meet all security requirements.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setLoading(true);
    try {
      const res = await api.resetPassword({ email, resetToken, newPassword });
      setDelivery(res.emailDelivery);
      setStep('done');
    } catch (err) {
      setError((err as Error).message || 'Failed to update password.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout
      title="Reset your password"
      subtitle="Verify ownership via a single-use 6-digit recovery code valid for 5 minutes."
      theme={theme}
      onToggleTheme={onToggleTheme}
    >
      {step === 'done' ? (
        <div className="py-3 text-center space-y-4">
          <div className="w-11 h-11 mx-auto rounded-full bg-lime-500/15 text-lime-500 flex items-center justify-center">
            <CheckCircle2 className="w-6 h-6" />
          </div>
          <div>
            <h2 className="font-display text-lg font-semibold">Password Updated</h2>
            <p className="mt-1 text-xs text-zinc-500">
              All previous active sessions have been signed out for safety.
            </p>
          </div>
          <Link
            to="/login"
            className="inline-flex items-center justify-center w-full h-10 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold text-sm"
          >
            Return to Sign In
          </Link>
        </div>
      ) : (
        <div className="space-y-4">
          {delivery && (
            <div
              className={`p-3 rounded border text-xs flex items-start gap-2 ${
                delivery.status === 'sent'
                  ? 'bg-lime-500/10 border-lime-500/30 text-lime-700 dark:text-lime-300'
                  : delivery.status === 'failed'
                    ? 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
                    : 'bg-amber-500/10 border-amber-500/30 text-amber-800 dark:text-amber-300'
              }`}
            >
              {delivery.status === 'sent' ? (
                <MailCheck className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span>{delivery.message}</span>
            </div>
          )}

          {error && (
            <div className="p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {step === 'request' && (
            <form onSubmit={handleRequestOtp} className="space-y-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="fp-email"
                  className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
                >
                  Account email address
                </label>
                <input
                  id="fp-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@company.com"
                  required
                  className="w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400"
                />
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full h-10 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold text-sm flex items-center justify-center gap-2 cursor-pointer"
              >
                {loading ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Sending recovery code...</span>
                  </>
                ) : (
                  <span>Send Recovery Code</span>
                )}
              </button>
            </form>
          )}

          {step === 'otp' && (
            <form onSubmit={handleVerifyOtp} className="space-y-4">
              <div className="text-xs text-zinc-500">
                Enter the 6-digit code sent to <strong className="text-zinc-900 dark:text-zinc-200">{email}</strong>.
              </div>
              <div className="space-y-1.5">
                <label
                  htmlFor="fp-otp"
                  className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
                >
                  6-digit recovery code
                </label>
                <input
                  id="fp-otp"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={otp}
                  onChange={(e) => setOtp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                  required
                  className="w-full h-11 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-center font-mono text-lg tracking-[0.35em] text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400"
                />
                <p className="text-[11px] text-zinc-500">
                  Single-use code · Valid for 5 minutes · Max 5 attempts.
                </p>
              </div>

              <button
                type="submit"
                disabled={loading || otp.length !== 6}
                className="w-full h-10 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold text-sm flex items-center justify-center gap-2 cursor-pointer"
              >
                {loading ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Verifying code...</span>
                  </>
                ) : (
                  <span>Verify Code</span>
                )}
              </button>

              <div className="flex items-center justify-between text-xs pt-1">
                <button
                  type="button"
                  disabled={loading || cooldown > 0}
                  onClick={() => handleRequestOtp()}
                  className="text-lime-700 dark:text-lime-400 font-medium hover:underline disabled:opacity-50 cursor-pointer"
                >
                  {cooldown > 0 ? `Resend in ${cooldown}s` : 'Resend code'}
                </button>
                <button
                  type="button"
                  onClick={() => setStep('request')}
                  className="text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 cursor-pointer"
                >
                  Use another email
                </button>
              </div>
            </form>
          )}

          {step === 'reset' && (
            <form onSubmit={handleResetPassword} className="space-y-4">
              <PasswordStrengthField
                id="fp-new-pw"
                label="New password"
                value={newPassword}
                onChange={setNewPassword}
                showStrength
              />

              <div className="space-y-1.5">
                <label
                  htmlFor="fp-confirm-pw"
                  className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
                >
                  Confirm new password
                </label>
                <input
                  id="fp-confirm-pw"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                  className="w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400"
                />
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full h-10 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold text-sm flex items-center justify-center gap-2 cursor-pointer"
              >
                {loading ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Updating password...</span>
                  </>
                ) : (
                  <span>Update Password</span>
                )}
              </button>
            </form>
          )}

          <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800/80 text-center text-xs">
            <Link
              to="/login"
              className="text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
            >
              Return to Sign In
            </Link>
          </div>
        </div>
      )}
    </AuthLayout>
  );
}
