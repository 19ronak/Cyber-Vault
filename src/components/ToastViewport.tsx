import { AnimatePresence, motion } from 'motion/react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Info,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useNotifications } from '../context/NotificationContext';

export function ToastViewport() {
  const { toasts, dismissToast, openNotification } = useNotifications();
  const navigate = useNavigate();

  return (
    <div
      aria-live="polite"
      className="fixed top-16 right-4 z-50 w-[min(360px,calc(100vw-2rem))] space-y-2.5 pointer-events-none"
    >
      <AnimatePresence initial={false}>
        {toasts.map((toast) => {
          const Icon =
            toast.severity === 'critical'
              ? ShieldAlert
              : toast.severity === 'warning'
                ? AlertTriangle
                : toast.severity === 'success'
                  ? CheckCircle2
                  : Info;

          const accentClass =
            toast.severity === 'critical'
              ? 'text-red-500 border-red-500/35'
              : toast.severity === 'warning'
                ? 'text-amber-500 border-amber-500/35'
                : toast.severity === 'success'
                  ? 'text-lime-600 dark:text-lime-400 border-lime-500/35'
                  : 'text-zinc-500 dark:text-zinc-300 border-zinc-300 dark:border-zinc-700';

          const isClickable = Boolean(toast.linkPath || toast.scanId);

          return (
            <motion.div
              key={toast.id}
              layout
              initial={{ opacity: 0, x: 24, scale: 0.98 }}
              animate={{ opacity: 1, x: 0, scale: 1 }}
              exit={{ opacity: 0, x: 24, scale: 0.98 }}
              transition={{ duration: 0.2, ease: 'easeOut' }}
              className={`pointer-events-auto rounded-md border bg-white/95 dark:bg-[#141417]/95 backdrop-blur-md shadow-xl p-3.5 ${accentClass}`}
            >
              <div className="flex items-start gap-3">
                <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                <div
                  className={`flex-1 min-w-0 ${isClickable ? 'cursor-pointer' : ''}`}
                  onClick={() => {
                    if (!isClickable) return;
                    dismissToast(toast.id);
                    void openNotification(
                      {
                        id: toast.notificationId,
                        scanId: toast.scanId,
                        linkPath: toast.linkPath,
                      },
                      navigate
                    );
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                      {toast.title}
                    </p>
                    {isClickable && (
                      <ChevronRight className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
                    )}
                  </div>
                  <p className="mt-1 text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed line-clamp-2">
                    {toast.message}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => dismissToast(toast.id)}
                  aria-label="Dismiss notification"
                  className="p-0.5 text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </motion.div>
          );
        })}
      </AnimatePresence>
    </div>
  );
}
