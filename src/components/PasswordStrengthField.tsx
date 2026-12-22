import { Check, Eye, EyeOff, X } from 'lucide-react';
import { useState } from 'react';

export function evaluatePasswordRules(password: string) {
  const rules = [
    { key: 'length', label: 'At least 12 characters', met: password.length >= 12 },
    { key: 'upper', label: 'Uppercase letter (A–Z)', met: /[A-Z]/.test(password) },
    { key: 'lower', label: 'Lowercase letter (a–z)', met: /[a-z]/.test(password) },
    { key: 'digit', label: 'Number (0–9)', met: /[0-9]/.test(password) },
    {
      key: 'special',
      label: 'Special character (!@#$…)',
      met: /[^A-Za-z0-9]/.test(password),
    },
  ];
  const score = rules.filter((r) => r.met).length;
  return { rules, score, valid: score === rules.length };
}

interface PasswordStrengthFieldProps {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  showStrength?: boolean;
  autoComplete?: string;
  required?: boolean;
}

export function PasswordStrengthField({
  id,
  label,
  value,
  onChange,
  placeholder = '••••••••••••',
  showStrength = false,
  autoComplete = 'new-password',
  required = true,
}: PasswordStrengthFieldProps) {
  const [visible, setVisible] = useState(false);
  const { rules, score } = evaluatePasswordRules(value);

  const strengthLabel =
    score <= 2 ? 'Weak' : score <= 4 ? 'Moderate' : 'Strong';
  const barColor =
    score <= 2
      ? 'bg-red-500'
      : score <= 4
        ? 'bg-amber-500'
        : 'bg-lime-500';

  return (
    <div className="space-y-2">
      <label
        htmlFor={id}
        className="block text-xs font-medium text-zinc-700 dark:text-zinc-300"
      >
        {label}
      </label>
      <div className="relative">
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          autoComplete={autoComplete}
          required={required}
          className="w-full h-10 pl-3.5 pr-10 rounded bg-zinc-50 dark:bg-[#0B0B0D] border border-zinc-300 dark:border-zinc-800 text-sm text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 focus:outline-none focus:border-lime-600 dark:focus:border-lime-400 transition-colors"
        />
        <button
          type="button"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? 'Hide password' : 'Show password'}
          className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200 cursor-pointer"
        >
          {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
        </button>
      </div>

      {showStrength && value.length > 0 && (
        <div className="pt-1 space-y-2.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="text-zinc-500">Password strength</span>
            <span
              className={
                score <= 2
                  ? 'text-red-500 font-medium'
                  : score <= 4
                    ? 'text-amber-500 font-medium'
                    : 'text-lime-600 dark:text-lime-400 font-medium'
              }
            >
              {strengthLabel}
            </span>
          </div>
          <div className="grid grid-cols-5 gap-1">
            {[1, 2, 3, 4, 5].map((step) => (
              <div
                key={step}
                className={`h-1 rounded-full transition-colors ${
                  step <= score ? barColor : 'bg-zinc-200 dark:bg-zinc-800'
                }`}
              />
            ))}
          </div>
          <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]">
            {rules.map((rule) => (
              <li
                key={rule.key}
                className={`flex items-center gap-1.5 ${
                  rule.met
                    ? 'text-lime-700 dark:text-lime-400'
                    : 'text-zinc-500 dark:text-zinc-400'
                }`}
              >
                {rule.met ? (
                  <Check className="w-3 h-3 shrink-0" />
                ) : (
                  <X className="w-3 h-3 shrink-0 opacity-60" />
                )}
                <span>{rule.label}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
