import { useEffect, useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Loader2, MailCheck } from 'lucide-react';
import { AuthLayout } from '../../components/AuthLayout';
import { ApiError, api } from '../../services/api';
import { useAuth } from '../../context/AuthContext';
import { useNotifications } from '../../context/NotificationContext';
import type { EmailDeliveryInfo } from '../../types/security';

interface VerifyEmailPageProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

export function VerifyEmailPage({ theme, onToggleTheme }: VerifyEmailPageProps) {
  const [searchParams] = useSearchParams();
  const location = useLocation();
  const navigate = useNavigate();
  const { setAuthenticatedUser } = useAuth();
  const { refreshNotifications, pushToast } = useNotifications();

  const tokenParam = searchParams.get('token') || '';
  const initialEmail = searchParams.get('email') || '';
  const stateDelivery = (location.state as { emailDelivery?: EmailDeliveryInfo } | null)
    ?.emailDelivery;

  const [email, setEmail] = useState(initialEmail);
  const [otp, setOtp] = useState('');
  const [loading, setLoading] = useState(Boolean(tokenParam));
  const [resending, setResending] = useState(false);
  const [cooldown, setCooldown] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [delivery, setDelivery] = useState<EmailDeliveryInfo | null>(stateDelivery || null);
  const [verified, setVerified] = useState(false);

  useEffect(() => {
    if (cooldown <= 0) return;
    const t = window.setInterval(() => {
      setCooldown((c) => Math.max(0, c - 1));
    }, 1000);
    return () => window.clearInterval(t);
  }, [cooldown]);

  useEffect(() => {
    if (!tokenParam) return;
    let active = true;
    const verifyByLink = async () => {
      setLoading(true);
      try {
        const res = await api.verifyEmail({ token: tokenParam });
        if (!active) return;
        setVerified(true);
        setAuthenticatedUser(res.user, res.csrfToken);
        await refreshNotifications(false);
        pushToast({
          title: 'Email verified',
          message: 'Your CyberVault account is now active.',
          severity: 'success',
        });
        window.setTimeout(() => navigate('/dashboard', { replace: true }), 900);
      } catch (err) {
        if (!active) return;
        setError((err as Error).message || 'Verification link is invalid or expired.');
      } finally {
        if (active) setLoading(false);
      }
    };
    void verifyByLink();
    return () => {
      active = false;
    };
  }, [tokenParam, navigate, setAuthenticatedUser, refreshNotifications, pushToast]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.verifyEmail({ email, otp });
      setVerified(true);
      setAuthenticatedUser(res.user, res.csrfToken);
      await refreshNotifications(false);
      pushToast({
        title: 'Account verified',
        message: 'Welcome to CyberVault.',
        severity: 'success',
      });
      navigate('/dashboard', { replace: true });
    } catch (err) {
      setError((err as Error).message || 'Verification failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleResend = async () => {
    if (!email.trim()) {
      setError('Enter your registered email address before requesting a new code.');
      return;
    }
    setError(null);
    setResending(true);
    try {
      const res = await api.resendVerification(email);
      setDelivery(res.emailDelivery);
      setCooldown(60);
    } catch (err) {
      if (err instanceof ApiError && typeof err.data?.cooldownSeconds === 'number') {
        setCooldown(err.data.cooldownSeconds);
      }
      setError((err as Error).message || 'Failed to resend verification email.');
    } finally {
      setResending(false);
    }
  };

  return (
    <AuthLayout
      title="Verify your email address"
      subtitle="Enter the 6-digit verification code sent to your inbox to activate your account."
      theme={theme}
      onToggleTheme={onToggleTheme}
    >
      {verified ? (
        <div className="py-4 text-center space-y-3">
          <div className="w-11 h-11 mx-auto rounded-full bg-lime-500/15 text-lime-500 flex items-center justify-center">
            <CheckCircle2 className="w-6 h-6" />
          </div>
          <h2 className="font-display text-lg font-semibold">Email Verified</h2>
          <p className="text-xs text-zinc-500">
            Redirecting you to the CyberVault Security Command Center...
          </p>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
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

          <div className="space-y-1.5">
            <label
              htmlFor="ver-email"
              className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
            >
              Registered email
            </label>
            <input
              id="ver-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@company.com"
              required
              className="w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm text-zinc-900 dark:text-zinc-100 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="ver-otp"
              className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
            >
              6-digit verification code
            </label>
            <input
              id="ver-otp"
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
              Codes expire after 15 minutes and allow up to 5 verification attempts.
            </p>
          </div>

          <button
            type="submit"
            disabled={loading || otp.length !== 6}
            className="w-full h-10 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold text-sm hover:opacity-95 disabled:opacity-60 transition-opacity flex items-center justify-center gap-2 cursor-pointer"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Verifying...</span>
              </>
            ) : (
              <span>Verify & Continue</span>
            )}
          </button>

          <div className="flex items-center justify-between pt-2 text-xs">
            <button
              type="button"
              onClick={handleResend}
              disabled={resending || cooldown > 0}
              className="text-lime-700 dark:text-lime-400 font-medium hover:underline disabled:opacity-50 cursor-pointer"
            >
              {resending
                ? 'Sending...'
                : cooldown > 0
                  ? `Resend available in ${cooldown}s`
                  : 'Resend verification code'}
            </button>

            <Link
              to="/login"
              className="text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100"
            >
              Back to Sign In
            </Link>
          </div>
        </form>
      )}
    </AuthLayout>
  );
}
