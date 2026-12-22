import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertCircle, ArrowRight, Loader2 } from 'lucide-react';
import { AuthLayout } from '../../components/AuthLayout';
import { PasswordStrengthField } from '../../components/PasswordStrengthField';
import { ApiError, api } from '../../services/api';
import { useAuth } from '../../context/AuthContext';
import { useNotifications } from '../../context/NotificationContext';

interface LoginPageProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

export function LoginPage({ theme, onToggleTheme }: LoginPageProps) {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { setAuthenticatedUser } = useAuth();
  const { refreshNotifications, pushToast } = useNotifications();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [unverifiedEmail, setUnverifiedEmail] = useState<string | null>(null);

  const nextPath = searchParams.get('next');
  const safeNext =
    nextPath && nextPath.startsWith('/') && !nextPath.startsWith('//')
      ? nextPath
      : '/dashboard';

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setUnverifiedEmail(null);
    setLoading(true);
    try {
      const res = await api.login({ email, password, rememberMe });
      setAuthenticatedUser(res.user, res.csrfToken);
      await refreshNotifications(false);
      if (res.emailDelivery.status === 'failed') {
        pushToast({
          title: 'Signed in (login alert email failed)',
          message: res.emailDelivery.message,
          severity: 'warning',
          linkPath: '/settings?tab=security',
        });
      } else {
        pushToast({
          title: 'Signed in to CyberVault',
          message:
            res.emailDelivery.status === 'sent'
              ? `Login alert sent to ${res.user.email}.`
              : `Authenticated as ${res.user.fullName}.`,
          severity: 'success',
          linkPath: '/settings?tab=security',
        });
      }
      navigate(safeNext, { replace: true });
    } catch (err) {
      if (err instanceof ApiError && err.data?.requiresVerification) {
        setUnverifiedEmail(String(err.data.email || email));
      }
      setError((err as Error).message || 'Sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout
      title="Sign in to CyberVault"
      subtitle="Access your isolated FileSentry and LinkShield investigation workspaces."
      theme={theme}
      onToggleTheme={onToggleTheme}
    >
      <form onSubmit={handleSubmit} className="space-y-5">
        {error && (
          <div className="p-3.5 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-700 dark:text-red-300 space-y-2">
            <div className="flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
            {unverifiedEmail && (
              <Link
                to={`/verify-email?email=${encodeURIComponent(unverifiedEmail)}`}
                className="inline-flex items-center gap-1 font-medium underline underline-offset-2 text-red-700 dark:text-red-200"
              >
                Verify your email address now <ArrowRight className="w-3 h-3" />
              </Link>
            )}
          </div>
        )}

        <div className="space-y-1.5">
          <label
            htmlFor="login-email"
            className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
          >
            Email address
          </label>
          <input
            id="login-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="analyst@company.com"
            autoComplete="email"
            required
            className="w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400 transition-colors"
          />
        </div>

        <PasswordStrengthField
          id="login-password"
          label="Password"
          value={password}
          onChange={setPassword}
          autoComplete="current-password"
        />

        <div className="flex items-center justify-between text-xs pt-0.5">
          <label className="flex items-center gap-2 text-zinc-600 dark:text-zinc-400 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={rememberMe}
              onChange={(e) => setRememberMe(e.target.checked)}
              className="rounded border-zinc-300 dark:border-zinc-700 accent-lime-500"
            />
            <span>Remember me (30 days)</span>
          </label>

          <Link
            to="/forgot-password"
            className="font-medium text-lime-700 dark:text-lime-400 hover:underline underline-offset-2"
          >
            Forgot password?
          </Link>
        </div>

        <button
          type="submit"
          disabled={loading}
          className="w-full h-10 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold text-sm hover:opacity-95 disabled:opacity-60 transition-opacity flex items-center justify-center gap-2 cursor-pointer"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Authenticating...</span>
            </>
          ) : (
            <span>Sign In</span>
          )}
        </button>

        <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800/80 text-center text-xs text-zinc-600 dark:text-zinc-400">
          Need a workspace account?{' '}
          <Link
            to="/register"
            className="font-semibold text-zinc-900 dark:text-zinc-100 hover:text-lime-600 dark:hover:text-lime-400 underline underline-offset-2"
          >
            Create an account
          </Link>
        </div>
      </form>
    </AuthLayout>
  );
}
