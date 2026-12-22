import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import type { AuthUser } from '../types/security';
import { api, setCsrfToken } from '../services/api';

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  smtpConfigured: boolean;
  refreshAuth: () => Promise<AuthUser | null>;
  setAuthenticatedUser: (user: AuthUser | null, csrfToken?: string | null) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [smtpConfigured, setSmtpConfigured] = useState(false);

  const refreshAuth = useCallback(async () => {
    try {
      const me = await api.getMe();
      setSmtpConfigured(me.smtpConfigured);
      if (me.authenticated && me.user) {
        if (me.csrfToken) setCsrfToken(me.csrfToken);
        setUser(me.user);
        return me.user;
      }
      setUser(null);
      setCsrfToken(null);
      return null;
    } catch {
      setUser(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAuth();
  }, [refreshAuth]);

  const setAuthenticatedUser = useCallback(
    (nextUser: AuthUser | null, csrfToken?: string | null) => {
      if (csrfToken !== undefined) {
        setCsrfToken(csrfToken);
      }
      setUser(nextUser);
      setLoading(false);
    },
    []
  );

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session state even if network fails
    } finally {
      setUser(null);
      setCsrfToken(null);
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        smtpConfigured,
        refreshAuth,
        setAuthenticatedUser,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
