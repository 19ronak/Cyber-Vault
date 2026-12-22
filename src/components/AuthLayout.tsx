import type { ReactNode } from 'react';
import { motion } from 'motion/react';
import { ShieldCheck, Moon, Sun } from 'lucide-react';

interface AuthLayoutProps {
  title: string;
  subtitle: string;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  children: ReactNode;
}

export function AuthLayout({
  title,
  subtitle,
  theme,
  onToggleTheme,
  children,
}: AuthLayoutProps) {
  return (
    <div className="min-h-screen bg-[#F4F4F2] dark:bg-[#09090B] text-zinc-900 dark:text-zinc-100 flex flex-col">
      <header className="w-full max-w-6xl mx-auto px-6 py-5 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded bg-zinc-900 dark:bg-zinc-100 text-lime-400 dark:text-zinc-950 flex items-center justify-center">
            <ShieldCheck className="w-4.5 h-4.5" />
          </div>
          <div>
            <div className="font-display text-sm font-semibold tracking-[0.14em] uppercase">
              CyberVault
            </div>
            <div className="text-[11px] text-zinc-500">
              Security Intelligence Platform
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label="Toggle color theme"
          className="h-9 px-3 rounded border border-zinc-300 dark:border-zinc-800 bg-white dark:bg-[#111113] text-xs font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-900 transition-colors flex items-center gap-2 cursor-pointer"
        >
          {theme === 'dark' ? (
            <>
              <Sun className="w-3.5 h-3.5 text-amber-400" />
              <span>Light</span>
            </>
          ) : (
            <>
              <Moon className="w-3.5 h-3.5 text-zinc-600" />
              <span>Dark</span>
            </>
          )}
        </button>
      </header>

      <main className="flex-1 flex items-center justify-center px-4 sm:px-6 py-8">
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.24, ease: 'easeOut' }}
          className="w-full max-w-[440px]"
        >
          <div className="mb-7">
            <h1 className="font-display text-2xl sm:text-[28px] font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">
              {title}
            </h1>
            <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
              {subtitle}
            </p>
          </div>

          <div className="bg-white dark:bg-[#111113] border border-zinc-200 dark:border-zinc-800/90 rounded-md p-6 sm:p-8 shadow-sm dark:shadow-none">
            {children}
          </div>
        </motion.div>
      </main>

      <footer className="py-5 px-6 text-center text-xs text-zinc-500">
        CyberVault — Isolated file forensics & URL threat investigation workspace
      </footer>
    </div>
  );
}
