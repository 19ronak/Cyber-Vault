import { useEffect, useState, type ReactNode } from 'react';
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useLocation,
} from 'react-router-dom';
import { Loader2 } from 'lucide-react';
import { AppShell } from './layouts/AppShell';
import { DashboardPage } from './pages/Dashboard/DashboardPage';
import { FileSentryPage } from './pages/FileSentry/FileSentryPage';
import { LinkShieldPage } from './pages/LinkShield/LinkShieldPage';
import { HistoryPage } from './pages/History/HistoryPage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligence/ThreatIntelligencePage';
import { ReportsPage } from './pages/Reports/ReportsPage';
import { SettingsPage } from './pages/Settings/SettingsPage';
import { HelpPage } from './pages/Help/HelpPage';
import { ScanDetailPage } from './pages/ScanDetail/ScanDetailPage';
import { OverviewPage } from './pages/Overview/OverviewPage';
import { LoginPage } from './pages/Auth/LoginPage';
import { RegisterPage } from './pages/Auth/RegisterPage';
import { VerifyEmailPage } from './pages/Auth/VerifyEmailPage';
import { ForgotPasswordPage } from './pages/Auth/ForgotPasswordPage';
import { AuthProvider, useAuth } from './context/AuthContext';
import { NotificationProvider } from './context/NotificationContext';
import { ErrorBoundary } from './components/ErrorBoundary';
import { api } from './services/api';

const THEME_STORAGE_KEY = 'cybervault_theme';

function readStoredTheme(): 'dark' | 'light' {
  try {
    return localStorage.getItem(THEME_STORAGE_KEY) === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center gap-3 bg-[#F4F4F2] text-zinc-900 dark:bg-[#0A0A0B] dark:text-zinc-100">
        <Loader2 className="w-5 h-5 animate-spin text-lime-600 dark:text-lime-400" />
        <span className="text-xs font-mono text-zinc-500">
          Verifying workspace session...
        </span>
      </div>
    );
  }

  if (!user) {
    const nextTarget = `${location.pathname}${location.search}`;
    return (
      <Navigate
        to={`/login?next=${encodeURIComponent(nextTarget)}`}
        replace
      />
    );
  }

  return <>{children}</>;
}

function PublicOnlyRoute({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F4F4F2] dark:bg-[#0A0A0B]">
        <Loader2 className="w-5 h-5 animate-spin text-lime-600 dark:text-lime-400" />
      </div>
    );
  }

  if (user) {
    return <Navigate to="/dashboard" replace />;
  }

  return <>{children}</>;
}

function AppRoutes() {
  const { user } = useAuth();
  const [theme, setTheme] = useState<'dark' | 'light'>(readStoredTheme);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage failure
    }
  }, [theme]);

  useEffect(() => {
    if (!user) return;
    let active = true;
    api
      .getSettings()
      .then((s) => {
        if (active && (s.theme === 'dark' || s.theme === 'light')) {
          setTheme(s.theme);
        }
      })
      .catch(() => {
        // retain local preference if settings call fails
      });
    return () => {
      active = false;
    };
  }, [user?.id]);

  const handleThemeChange = async (next: 'dark' | 'light') => {
    setTheme(next);
    if (!user) return;
    try {
      await api.updateSettings({ theme: next });
    } catch {
      // ignore persistence failure
    }
  };

  const toggleTheme = () => {
    void handleThemeChange(theme === 'dark' ? 'light' : 'dark');
  };

  return (
    <ErrorBoundary>
      <Routes>
        <Route
          path="/"
          element={<OverviewPage theme={theme} onToggleTheme={toggleTheme} />}
        />
        <Route
          path="/login"
          element={
            <PublicOnlyRoute>
              <LoginPage theme={theme} onToggleTheme={toggleTheme} />
            </PublicOnlyRoute>
          }
        />
        <Route
          path="/register"
          element={
            <PublicOnlyRoute>
              <RegisterPage theme={theme} onToggleTheme={toggleTheme} />
            </PublicOnlyRoute>
          }
        />
        <Route
          path="/verify-email"
          element={<VerifyEmailPage theme={theme} onToggleTheme={toggleTheme} />}
        />
        <Route
          path="/forgot-password"
          element={
            <PublicOnlyRoute>
              <ForgotPasswordPage theme={theme} onToggleTheme={toggleTheme} />
            </PublicOnlyRoute>
          }
        />

        <Route
          path="/*"
          element={
            <RequireAuth>
              <AppShell theme={theme} onToggleTheme={toggleTheme}>
                <Routes>
                  <Route path="/dashboard" element={<DashboardPage />} />
                  <Route path="/filesentry" element={<FileSentryPage />} />
                  <Route path="/linkshield" element={<LinkShieldPage />} />
                  <Route path="/history" element={<HistoryPage />} />
                  <Route
                    path="/threat-intel"
                    element={<ThreatIntelligencePage />}
                  />
                  <Route path="/reports" element={<ReportsPage />} />
                  <Route
                    path="/settings"
                    element={
                      <SettingsPage
                        theme={theme}
                        onThemeChange={handleThemeChange}
                      />
                    }
                  />
                  <Route path="/help" element={<HelpPage />} />
                  <Route path="/scans/:id" element={<ScanDetailPage />} />
                  <Route path="*" element={<Navigate to="/dashboard" replace />} />
                </Routes>
              </AppShell>
            </RequireAuth>
          }
        />
      </Routes>
    </ErrorBoundary>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <NotificationProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </NotificationProvider>
    </AuthProvider>
  );
}
