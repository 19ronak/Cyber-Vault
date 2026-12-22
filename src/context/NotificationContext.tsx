import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import type { NavigateFunction } from 'react-router-dom';
import type { AppNotification } from '../types/security';
import { api } from '../services/api';
import { useAuth } from './AuthContext';

export interface ToastItem {
  id: string;
  title: string;
  message: string;
  severity: AppNotification['severity'];
  linkPath?: string;
  scanId?: string;
  notificationId?: string;
}

interface NotificationContextValue {
  notifications: AppNotification[];
  unreadCount: number;
  toasts: ToastItem[];
  refreshNotifications: (announceNewAsToasts?: boolean) => Promise<void>;
  pushToast: (toast: Omit<ToastItem, 'id'>) => void;
  dismissToast: (toastId: string) => void;
  markOneRead: (notificationId: string) => Promise<void>;
  dismissOne: (notificationId: string) => Promise<void>;
  markAllRead: () => Promise<void>;
  openNotification: (
    notification: { id?: string; scanId?: string; linkPath?: string },
    navigate: NavigateFunction
  ) => Promise<void>;
}

const NotificationContext = createContext<NotificationContextValue | null>(null);

export function NotificationProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const [notifications, setNotifications] = useState<AppNotification[]>([]);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const seenIdsRef = useRef<Set<string>>(new Set());
  const initializedForUserRef = useRef<string | null>(null);

  const dismissToast = useCallback((toastId: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== toastId));
  }, []);

  const pushToast = useCallback(
    (toast: Omit<ToastItem, 'id'>) => {
      const id = `toast_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [{ ...toast, id }, ...prev].slice(0, 4));
      window.setTimeout(() => {
        dismissToast(id);
      }, 6500);
    },
    [dismissToast]
  );

  const refreshNotifications = useCallback(
    async (announceNewAsToasts = true) => {
      if (!user) {
        setNotifications([]);
        seenIdsRef.current.clear();
        initializedForUserRef.current = null;
        return;
      }

      try {
        const res = await api.getNotifications();
        const list = res.notifications || [];
        const isFirstLoadForUser = initializedForUserRef.current !== user.id;

        if (isFirstLoadForUser) {
          seenIdsRef.current = new Set(list.map((n) => n.id));
          initializedForUserRef.current = user.id;
        } else if (announceNewAsToasts) {
          const fresh = list.filter((n) => !seenIdsRef.current.has(n.id));
          for (const item of fresh.slice(0, 3)) {
            seenIdsRef.current.add(item.id);
            pushToast({
              notificationId: item.id,
              title: item.title,
              message: item.message,
              severity: item.severity,
              linkPath: item.linkPath || (item.scanId ? `/scans/${item.scanId}` : undefined),
              scanId: item.scanId,
            });
          }
        }
        for (const item of list) {
          seenIdsRef.current.add(item.id);
        }
        setNotifications(list);
      } catch {
        // Ignore transient network errors
      }
    },
    [user, pushToast]
  );

  useEffect(() => {
    if (!user) {
      setNotifications([]);
      setToasts([]);
      seenIdsRef.current.clear();
      initializedForUserRef.current = null;
      return;
    }
    void refreshNotifications(false);
  }, [user?.id, refreshNotifications]);

  const markOneRead = useCallback(async (notificationId: string) => {
    setNotifications((prev) =>
      prev.map((n) => (n.id === notificationId ? { ...n, read: true } : n))
    );
    try {
      await api.markOneNotificationRead(notificationId);
    } catch {
      // keep optimistic update or ignore
    }
  }, []);

  const dismissOne = useCallback(async (notificationId: string) => {
    setNotifications((prev) => prev.filter((n) => n.id !== notificationId));
    try {
      await api.dismissNotification(notificationId);
    } catch {
      // ignore
    }
  }, []);

  const markAllRead = useCallback(async () => {
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
    try {
      await api.markNotificationsRead();
    } catch {
      // ignore
    }
  }, []);

  const openNotification = useCallback(
    async (
      notification: { id?: string; scanId?: string; linkPath?: string },
      navigate: NavigateFunction
    ) => {
      if (notification.id) {
        void markOneRead(notification.id);
      }

      if (notification.scanId) {
        try {
          await api.getScan(notification.scanId);
          navigate(`/scans/${notification.scanId}`);
        } catch {
          pushToast({
            title: 'Linked report unavailable',
            message: 'This scan record was removed or expired. Opening history instead.',
            severity: 'info',
            linkPath: '/history',
          });
          navigate('/history');
        }
        return;
      }

      if (notification.linkPath) {
        navigate(notification.linkPath);
      }
    },
    [markOneRead, pushToast]
  );

  const unreadCount = notifications.filter((n) => !n.read).length;

  return (
    <NotificationContext.Provider
      value={{
        notifications,
        unreadCount,
        toasts,
        refreshNotifications,
        pushToast,
        dismissToast,
        markOneRead,
        dismissOne,
        markAllRead,
        openNotification,
      }}
    >
      {children}
    </NotificationContext.Provider>
  );
}

export function useNotifications(): NotificationContextValue {
  const ctx = useContext(NotificationContext);
  if (!ctx) {
    throw new Error('useNotifications must be used inside NotificationProvider');
  }
  return ctx;
}
