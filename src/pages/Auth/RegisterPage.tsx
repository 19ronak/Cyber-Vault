import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, Info, Loader2 } from 'lucide-react';
import { AuthLayout } from '../../components/AuthLayout';
import {
  evaluatePasswordRules,
  PasswordStrengthField,
} from '../../components/PasswordStrengthField';
import { api } from '../../services/api';
import { useAuth } from '../../context/AuthContext';

interface RegisterPageProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

export function RegisterPage({ theme, onToggleTheme }: RegisterPageProps) {
  const navigate = useNavigate();
  const { smtpConfigured } = useAuth();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [acceptTerms, setAcceptTerms] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const pwEvaluation = evaluatePasswordRules(password);
  const passwordsMatch = password === confirmPassword;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!pwEvaluation.valid) {
      setError('Password does not meet all security requirements.');
      return;
    }
    if (!passwordsMatch) {
      setError('Password confirmation does not match.');
      return;
    }
    if (!acceptTerms) {
      setError('Please accept the Terms & Security Policy to continue.');
      return;
    }

    setLoading(true);
    try {
      const res = await api.register({
        fullName,
        email,
        password,
        acceptTerms,
      });
      navigate(`/verify-email?email=${encodeURIComponent(res.email)}`, {
        state: { emailDelivery: res.emailDelivery },
      });
    } catch (err) {
      setError((err as Error).message || 'Registration failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout
      title="Create your account"
      subtitle="Set up a private CyberVault analyst workspace protected by verified identity."
      theme={theme}
      onToggleTheme={onToggleTheme}
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {!smtpConfigured && (
          <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2">
            <Info className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              Outbound email delivery is not configured on this server. Verification
              codes cannot be emailed until a mail provider is configured.
            </span>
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
            htmlFor="reg-name"
            className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
          >
            Full name
          </label>
          <input
            id="reg-name"
            type="text"
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            placeholder="Alex Morgan"
            autoComplete="name"
            required
            className="w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400 transition-colors"
          />
        </div>

        <div className="space-y-1.5">
          <label
            htmlFor="reg-email"
            className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
          >
            Work or personal email
          </label>
          <input
            id="reg-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="alex@company.com"
            autoComplete="email"
            required
            className="w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400 transition-colors"
          />
        </div>

        <PasswordStrengthField
          id="reg-password"
          label="Password"
          value={password}
          onChange={setPassword}
          showStrength
        />

        <div className="space-y-1.5">
          <label
            htmlFor="reg-confirm"
            className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
          >
            Confirm password
          </label>
          <input
            id="reg-confirm"
            type="password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            placeholder="Repeat password"
            autoComplete="new-password"
            required
            className={`w-full h-10 px-3.5 rounded bg-zinc-50 dark:bg-[#0B0B0D] border text-sm text-zinc-900 dark:text-zinc-100 focus:outline-none transition-colors ${
              confirmPassword && !passwordsMatch
                ? 'border-red-500'
                : 'border-zinc-300 dark:border-zinc-800 focus:border-lime-600 dark:focus:border-lime-400'
            }`}
          />
          {confirmPassword && !passwordsMatch && (
            <p className="text-[11px] text-red-500">Passwords do not match.</p>
          )}
        </div>

        <label className="flex items-start gap-2.5 pt-1 text-xs text-zinc-600 dark:text-zinc-400 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={acceptTerms}
            onChange={(e) => setAcceptTerms(e.target.checked)}
            className="mt-0.5 rounded border-zinc-300 dark:border-zinc-700 accent-lime-500"
          />
          <span>
            I acknowledge that CyberVault performs static and network-guarded security
            inspections and agree to isolate uploaded samples to authorized files.
          </span>
        </label>

        <button
          type="submit"
          disabled={loading}
          className="w-full h-10 rounded bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 font-semibold text-sm hover:opacity-95 disabled:opacity-60 transition-opacity flex items-center justify-center gap-2 cursor-pointer"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Creating account...</span>
            </>
          ) : (
            <span>Create Account</span>
          )}
        </button>

        <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800/80 text-center text-xs text-zinc-600 dark:text-zinc-400">
          Already have an account?{' '}
          <Link
            to="/login"
            className="font-semibold text-zinc-900 dark:text-zinc-100 hover:text-lime-600 dark:hover:text-lime-400 underline underline-offset-2"
          >
            Sign in
          </Link>
        </div>
      </form>
    </AuthLayout>
  );
}
