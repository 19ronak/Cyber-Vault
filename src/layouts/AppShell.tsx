import React, { useEffect, useRef, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import {
  Bell,
  Check,
  ChevronRight,
  FileSearch,
  FileText,
  Globe,
  HelpCircle,
  History,
  LayoutGrid,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  User,
  X,
} from 'lucide-react';
import { api } from '../services/api';
import { formatDateTime } from '../utils/format';
import { useAuth } from '../context/AuthContext';
import { useNotifications } from '../context/NotificationContext';
import { ToastViewport } from '../components/ToastViewport';

interface AppShellProps {
  children: React.ReactNode;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

const SIDEBAR_STORAGE_KEY = 'cybervault_sidebar_collapsed';

const NAV_GROUPS = [
  {
    heading: 'Workbench',
    items: [
      { to: '/dashboard', label: 'Dashboard', icon: LayoutGrid },
      { to: '/filesentry', label: 'FileSentry', icon: FileSearch },
      { to: '/linkshield', label: 'LinkShield', icon: Globe },
    ],
  },
  {
    heading: 'Investigations',
    items: [
      { to: '/history', label: 'Scan History', icon: History },
      { to: '/threat-intel', label: 'Threat Intelligence', icon: ShieldAlert },
      { to: '/reports', label: 'Reports', icon: FileText },
    ],
  },
  {
    heading: 'Account & System',
    items: [
      { to: '/settings', label: 'Settings', icon: Settings },
      { to: '/help', label: 'Help & Docs', icon: HelpCircle },
    ],
  },
];

interface BreadcrumbSegment {
  label: string;
  to?: string;
  mono?: boolean;
}

function CyberVaultMark() {
  return (
    <svg
      width="22"
      height="22"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M12 2L20 6.5V15.5L12 22L4 15.5V6.5L12 2Z"
        className="stroke-lime-600 dark:stroke-lime-400"
        strokeWidth="1.75"
      />
      <path
        d="M12 7L16 9.25V13.75L12 17L8 13.75V9.25L12 7Z"
        className="fill-lime-500/20 stroke-lime-600 dark:stroke-lime-400"
        strokeWidth="1.5"
      />
    </svg>
  );
}

export function AppShell({ children, theme, onToggleTheme }: AppShellProps) {
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'true';
    } catch {
      return false;
    }
  });
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [notifOpen, setNotifOpen] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [scanModuleCache, setScanModuleCache] = useState<Record<string, 'file' | 'url'>>({});

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const notifContainerRef = useRef<HTMLDivElement | null>(null);
  const userMenuRef = useRef<HTMLDivElement | null>(null);

  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const {
    notifications,
    unreadCount,
    markOneRead,
    dismissOne,
    markAllRead,
    openNotification,
  } = useNotifications();

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(SIDEBAR_STORAGE_KEY, String(next));
      } catch {
        // ignore storage restrictions
      }
      return next;
    });
  };

  // Resolve scan module dynamically on /scans/:id even on hard refresh
  const scanIdMatch = location.pathname.match(/^\/scans\/([^/]+)$/);
  const activeScanId = scanIdMatch ? decodeURIComponent(scanIdMatch[1]) : null;

  useEffect(() => {
    if (!activeScanId || scanModuleCache[activeScanId]) return;
    let active = true;
    api
      .getScan(activeScanId)
      .then((res) => {
        if (active && res.scan?.module) {
          setScanModuleCache((prev) => ({ ...prev, [activeScanId]: res.scan.module }));
        }
      })
      .catch(() => {
        // Fall back to ID prefix if lookup fails
      });
    return () => {
      active = false;
    };
  }, [activeScanId, scanModuleCache]);

  // Close menus on route change
  useEffect(() => {
    setMobileOpen(false);
    setNotifOpen(false);
    setUserMenuOpen(false);
  }, [location.pathname, location.search]);

  // Global keyboard shortcuts ('/' search, 'Escape' closes drawers & popovers)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileOpen(false);
        setNotifOpen(false);
        setUserMenuOpen(false);
      }
      if (
        e.key === '/' &&
        document.activeElement?.tagName !== 'INPUT' &&
        document.activeElement?.tagName !== 'TEXTAREA'
      ) {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Close dropdowns on outside click
  useEffect(() => {
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (notifOpen && notifContainerRef.current && !notifContainerRef.current.contains(target)) {
        setNotifOpen(false);
      }
      if (userMenuOpen && userMenuRef.current && !userMenuRef.current.contains(target)) {
        setUserMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    return () => document.removeEventListener('mousedown', onPointerDown);
  }, [notifOpen, userMenuOpen]);

  const getBreadcrumbs = (): { segments: BreadcrumbSegment[]; status: string } => {
    const p = location.pathname;
    if (p === '/dashboard') {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'Dashboard' },
        ],
        status: 'Command Center',
      };
    }
    if (p.startsWith('/filesentry')) {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'FileSentry' },
        ],
        status: 'Isolated Sandbox',
      };
    }
    if (p.startsWith('/linkshield')) {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'LinkShield' },
        ],
        status: 'Network Guarded',
      };
    }
    if (p.startsWith('/history')) {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'Scan History' },
        ],
        status: 'Archive',
      };
    }
    if (p.startsWith('/threat-intel')) {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'Threat Intelligence' },
        ],
        status: 'Correlated',
      };
    }
    if (p.startsWith('/reports')) {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'Reports' },
        ],
        status: 'PDF Export',
      };
    }
    if (p.startsWith('/settings')) {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'Settings' },
        ],
        status: 'Preferences',
      };
    }
    if (p.startsWith('/help')) {
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          { label: 'Help & Docs' },
        ],
        status: 'Methodology',
      };
    }
    if (activeScanId) {
      const mod =
        scanModuleCache[activeScanId] ||
        (activeScanId.startsWith('ls_') ? 'url' : activeScanId.startsWith('fs_') ? 'file' : null);
      const moduleSegment: BreadcrumbSegment =
        mod === 'url'
          ? { label: 'LinkShield', to: '/linkshield' }
          : mod === 'file'
            ? { label: 'FileSentry', to: '/filesentry' }
            : { label: 'Scan History', to: '/history' };
      return {
        segments: [
          { label: 'CyberVault', to: '/dashboard' },
          moduleSegment,
          { label: 'Investigation Report', to: '/history' },
          { label: activeScanId, mono: true },
        ],
        status: 'Evidence View',
      };
    }
    return {
      segments: [{ label: 'CyberVault', to: '/dashboard' }],
      status: 'Active',
    };
  };

  const { segments, status } = getBreadcrumbs();

  const handleGlobalSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) return;
    navigate(`/history?search=${encodeURIComponent(q)}`);
  };

  const handleSignOut = async () => {
    setUserMenuOpen(false);
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <div className="min-h-screen flex bg-[#F4F4F2] text-zinc-900 dark:bg-[#0A0A0B] dark:text-[#F4F4F5]">
      <ToastViewport />

      {/* Desktop Left Navigation Rail */}
      <aside
        className={`hidden lg:flex flex-col sticky top-0 h-screen border-r border-zinc-200 dark:border-[#202026] bg-white dark:bg-[#0D0D0F] transition-[width] duration-200 ease-out shrink-0 z-20 ${
          collapsed ? 'w-[68px]' : 'w-[236px]'
        }`}
      >
        <div
          className={`h-14 flex items-center border-b border-zinc-200 dark:border-[#202026] ${
            collapsed ? 'justify-center px-2' : 'justify-between px-4'
          }`}
        >
          {!collapsed ? (
            <NavLink
              to="/"
              className="flex items-center gap-2.5 text-zinc-900 dark:text-zinc-100 font-display font-bold tracking-tight whitespace-nowrap overflow-hidden"
            >
              <CyberVaultMark />
              <span className="text-[15px] tracking-tight">CyberVault</span>
            </NavLink>
          ) : (
            <NavLink
              to="/"
              aria-label="CyberVault Overview"
              className="flex items-center justify-center"
            >
              <CyberVaultMark />
            </NavLink>
          )}
          {!collapsed && (
            <button
              type="button"
              onClick={toggleCollapsed}
              className="p-1.5 rounded text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-[#17171A] transition-colors cursor-pointer"
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
            >
              <PanelLeftClose className="w-4 h-4" />
            </button>
          )}
        </div>

        {collapsed && (
          <div className="flex justify-center py-2 border-b border-zinc-200/70 dark:border-[#202026]">
            <button
              type="button"
              onClick={toggleCollapsed}
              className="p-1.5 rounded text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-[#17171A] transition-colors cursor-pointer"
              aria-label="Expand sidebar"
              title="Expand sidebar"
            >
              <PanelLeftOpen className="w-4 h-4" />
            </button>
          </div>
        )}

        <nav
          className="flex-1 py-4 px-2.5 space-y-6 overflow-y-auto overflow-x-visible"
          aria-label="Main navigation"
        >
          {NAV_GROUPS.map((group) => (
            <div key={group.heading}>
              {!collapsed && (
                <div className="px-2.5 pb-1.5 text-[11px] font-medium text-zinc-400 dark:text-zinc-500">
                  {group.heading}
                </div>
              )}
              <div className="space-y-1">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/dashboard'}
                      aria-label={item.label}
                      className={({ isActive }) =>
                        `group relative flex items-center ${
                          collapsed ? 'justify-center px-0' : 'gap-3 px-2.5'
                        } py-2.5 rounded text-[13px] font-medium transition-colors whitespace-nowrap ${
                          isActive
                            ? 'bg-zinc-100 dark:bg-[#17171A] text-zinc-950 dark:text-white'
                            : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100/70 dark:hover:bg-[#141418]'
                        }`
                      }
                    >
                      {({ isActive }) => (
                        <>
                          {isActive && !collapsed && (
                            <span
                              className="w-[2px] h-4 bg-lime-600 dark:bg-lime-400 shrink-0 -ml-1"
                              aria-hidden="true"
                            />
                          )}
                          <Icon
                            className={`w-4 h-4 shrink-0 ${
                              isActive
                                ? 'text-lime-600 dark:text-lime-400'
                                : 'text-zinc-400 dark:text-zinc-500 group-hover:text-zinc-700 dark:group-hover:text-zinc-300'
                            }`}
                          />
                          {!collapsed && <span className="truncate">{item.label}</span>}

                          {collapsed && (
                            <span
                              role="tooltip"
                              className="pointer-events-none opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity duration-150 absolute left-full ml-3 px-2.5 py-1 rounded bg-zinc-900 dark:bg-zinc-100 text-white dark:text-zinc-950 text-xs font-medium shadow-lg z-50 whitespace-nowrap"
                            >
                              {item.label}
                            </span>
                          )}
                        </>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {!collapsed && (
          <div className="px-4 py-3.5 border-t border-zinc-200 dark:border-[#202026] text-[11px] text-zinc-500 space-y-0.5">
            <div className="font-mono text-zinc-700 dark:text-zinc-300">
              Forensics Suite
            </div>
            <div>Non-executing static &amp; URL inspection</div>
          </div>
        )}
      </aside>

      {/* Mobile Drawer */}
      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-50 lg:hidden flex">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="fixed inset-0 bg-black/70"
              onClick={() => setMobileOpen(false)}
            />
            <motion.aside
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              transition={{ duration: 0.2, ease: 'easeOut' }}
              className="relative z-10 w-64 max-w-[82vw] h-full bg-white dark:bg-[#0D0D0F] border-r border-zinc-200 dark:border-[#202026] flex flex-col"
            >
              <div className="h-14 flex items-center justify-between px-4 border-b border-zinc-200 dark:border-[#202026]">
                <div className="flex items-center gap-2.5 font-display font-bold text-zinc-900 dark:text-white">
                  <CyberVaultMark />
                  <span>CyberVault</span>
                </div>
                <button
                  type="button"
                  onClick={() => setMobileOpen(false)}
                  className="p-1.5 text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 cursor-pointer"
                  aria-label="Close navigation menu"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <nav className="flex-1 py-4 px-3 space-y-5 overflow-y-auto">
                {NAV_GROUPS.map((group) => (
                  <div key={group.heading}>
                    <div className="px-2.5 pb-1.5 text-[11px] font-medium text-zinc-400 dark:text-zinc-500">
                      {group.heading}
                    </div>
                    <div className="space-y-1">
                      {group.items.map((item) => {
                        const Icon = item.icon;
                        return (
                          <NavLink
                            key={item.to}
                            to={item.to}
                            end={item.to === '/dashboard'}
                            className={({ isActive }) =>
                              `flex items-center gap-2.5 px-2.5 py-2.5 rounded text-sm font-medium ${
                                isActive
                                  ? 'bg-zinc-100 dark:bg-[#17171A] text-zinc-950 dark:text-white'
                                  : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-[#141418]'
                              }`
                            }
                          >
                            <Icon className="w-4 h-4 shrink-0" />
                            <span>{item.label}</span>
                          </NavLink>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </nav>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Workspace Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Command Header */}
        <header className="h-14 sticky top-0 z-30 flex items-center justify-between gap-4 px-4 lg:px-8 border-b border-zinc-200 dark:border-[#202026] bg-white/95 dark:bg-[#0D0D0F]/95 backdrop-blur-sm">
          {/* Dynamic Interactive Breadcrumbs */}
          <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 min-w-0 text-xs">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 mr-1 rounded text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 cursor-pointer"
              aria-label="Open navigation menu"
            >
              <Menu className="w-4 h-4" />
            </button>

            <ol className="flex items-center gap-1.5 min-w-0">
              {segments.map((seg, idx) => {
                const isLast = idx === segments.length - 1;
                return (
                  <li
                    key={`${seg.label}-${idx}`}
                    className={`flex items-center gap-1.5 min-w-0 ${
                      idx === 0 ? 'hidden sm:flex' : 'flex'
                    }`}
                  >
                    {idx > 0 && (
                      <ChevronRight
                        className={`w-3.5 h-3.5 text-zinc-400 dark:text-zinc-600 shrink-0 ${
                          idx === 1 ? 'hidden sm:block' : ''
                        }`}
                      />
                    )}
                    {seg.to && !isLast ? (
                      <Link
                        to={seg.to}
                        className="text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors whitespace-nowrap"
                      >
                        {seg.label}
                      </Link>
                    ) : (
                      <span
                        className={`truncate max-w-[160px] sm:max-w-[240px] ${
                          seg.mono
                            ? 'font-mono text-zinc-600 dark:text-zinc-300'
                            : 'font-display font-semibold text-zinc-900 dark:text-zinc-100'
                        }`}
                      >
                        {seg.label}
                      </span>
                    )}
                  </li>
                );
              })}
            </ol>
          </nav>

          {/* Global Command Search */}
          <form
            onSubmit={handleGlobalSearch}
            className="hidden md:flex items-center flex-1 max-w-md"
          >
            <div className="relative w-full">
              <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                ref={searchInputRef}
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search scan ID, SHA-256, domain, or asset... ( / )"
                className="w-full h-9 pl-9 pr-3 text-xs font-mono rounded border border-zinc-300 dark:border-[#242429] bg-zinc-50 dark:bg-[#070708] text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 dark:placeholder:text-zinc-600 focus:outline-none focus:border-lime-500 dark:focus:border-lime-400/70"
              />
            </div>
          </form>

          {/* Actions: Context Label, Theme Toggle, Notification Centre, User Menu */}
          <div className="flex items-center gap-2 shrink-0">
            <span className="hidden xl:inline-block px-2.5 py-1 text-[11px] font-mono border border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#141417] text-zinc-600 dark:text-zinc-400 rounded whitespace-nowrap">
              {status}
            </span>

            <button
              type="button"
              onClick={onToggleTheme}
              className="p-2 rounded border border-zinc-200 dark:border-[#242429] text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#17171A] transition-colors cursor-pointer"
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            >
              {theme === 'dark' ? (
                <Sun className="w-3.5 h-3.5" />
              ) : (
                <Moon className="w-3.5 h-3.5" />
              )}
            </button>

            {/* Notification Centre */}
            <div className="relative" ref={notifContainerRef}>
              <button
                type="button"
                onClick={() => {
                  setUserMenuOpen(false);
                  setNotifOpen((o) => !o);
                }}
                className="relative p-2 rounded border border-zinc-200 dark:border-[#242429] text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#17171A] transition-colors cursor-pointer"
                aria-label="Open notifications"
              >
                <Bell className="w-3.5 h-3.5" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-full bg-lime-500 text-zinc-950 text-[10px] font-mono font-semibold flex items-center justify-center tabular-nums">
                    {unreadCount > 9 ? '9+' : unreadCount}
                  </span>
                )}
              </button>

              <AnimatePresence>
                {notifOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: 6 }}
                    transition={{ duration: 0.15 }}
                    className="absolute right-0 mt-2 w-80 sm:w-96 rounded-md border border-zinc-200 dark:border-[#2C2C33] bg-white dark:bg-[#111113] shadow-2xl z-40 overflow-hidden"
                  >
                    <div className="flex items-center justify-between px-4 py-3 border-b border-zinc-200 dark:border-[#222227]">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-display font-semibold text-zinc-900 dark:text-zinc-100">
                          Notification Centre
                        </span>
                        {unreadCount > 0 && (
                          <span className="text-[11px] font-mono text-zinc-500">
                            ({unreadCount} unread)
                          </span>
                        )}
                      </div>
                      {unreadCount > 0 && (
                        <button
                          type="button"
                          onClick={() => void markAllRead()}
                          className="text-[11px] font-medium text-lime-700 dark:text-lime-400 hover:underline cursor-pointer"
                        >
                          Mark all read
                        </button>
                      )}
                    </div>
                    <div className="max-h-96 overflow-y-auto divide-y divide-zinc-200/80 dark:divide-[#222227]">
                      {notifications.length === 0 ? (
                        <div className="p-8 text-center text-xs text-zinc-500">
                          You are all caught up. Scan results and account security alerts appear here.
                        </div>
                      ) : (
                        notifications.map((n) => (
                          <div
                            key={n.id}
                            className={`px-4 py-3 transition-colors hover:bg-zinc-50 dark:hover:bg-[#17171A] ${
                              !n.read ? 'bg-lime-500/5' : ''
                            }`}
                          >
                            <div className="flex items-start justify-between gap-2">
                              <button
                                type="button"
                                onClick={() => {
                                  setNotifOpen(false);
                                  void openNotification(n, navigate);
                                }}
                                className="flex-1 text-left min-w-0 cursor-pointer"
                              >
                                <div className="flex items-center gap-2">
                                  {!n.read && (
                                    <span
                                      className="w-1.5 h-1.5 rounded-full bg-lime-500 shrink-0"
                                      aria-hidden="true"
                                    />
                                  )}
                                  <span className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                                    {n.title}
                                  </span>
                                </div>
                                <p className="mt-1 text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed line-clamp-2">
                                  {n.message}
                                </p>
                                <div className="mt-1.5 text-[11px] font-mono text-zinc-400">
                                  {formatDateTime(n.createdAt)}
                                </div>
                              </button>
                              <div className="flex items-center gap-1 shrink-0">
                                {!n.read && (
                                  <button
                                    type="button"
                                    onClick={() => void markOneRead(n.id)}
                                    title="Mark as read"
                                    aria-label="Mark notification as read"
                                    className="p-1 text-zinc-400 hover:text-lime-600 dark:hover:text-lime-400 cursor-pointer"
                                  >
                                    <Check className="w-3.5 h-3.5" />
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => void dismissOne(n.id)}
                                  title="Dismiss"
                                  aria-label="Dismiss notification"
                                  className="p-1 text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 cursor-pointer"
                                >
                                  <X className="w-3.5 h-3.5" />
                                </button>
                              </div>
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            {/* Active Analyst Account Menu */}
            <div className="relative" ref={userMenuRef}>
              <button
                type="button"
                onClick={() => {
                  setNotifOpen(false);
                  setUserMenuOpen((o) => !o);
                }}
                className="flex items-center gap-2 pl-2.5 pr-2 py-1.5 rounded border border-zinc-200 dark:border-[#242429] hover:bg-zinc-100 dark:hover:bg-[#17171A] text-xs transition-colors cursor-pointer"
                aria-label="Account menu"
              >
                <div className="w-5 h-5 rounded-full bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 flex items-center justify-center text-[10px] font-bold uppercase shrink-0">
                  {user?.fullName?.slice(0, 1) || 'U'}
                </div>
                <span className="hidden sm:inline font-medium text-zinc-800 dark:text-zinc-200 max-w-[120px] truncate">
                  {user?.fullName || 'Account'}
                </span>
              </button>

              <AnimatePresence>
                {userMenuOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: 6 }}
                    transition={{ duration: 0.15 }}
                    className="absolute right-0 mt-2 w-60 rounded-md border border-zinc-200 dark:border-[#2C2C33] bg-white dark:bg-[#111113] shadow-2xl z-40 overflow-hidden"
                  >
                    <div className="px-4 py-3 border-b border-zinc-200 dark:border-[#222227]">
                      <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                        {user?.fullName}
                      </div>
                      <div className="text-[11px] font-mono text-zinc-500 truncate mt-0.5">
                        {user?.email}
                      </div>
                    </div>
                    <div className="p-1.5 space-y-0.5 text-xs">
                      <Link
                        to="/settings?tab=profile"
                        onClick={() => setUserMenuOpen(false)}
                        className="flex items-center gap-2.5 px-3 py-2 rounded text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#17171A]"
                      >
                        <User className="w-3.5 h-3.5 text-zinc-400" />
                        <span>Profile &amp; Preferences</span>
                      </Link>
                      <Link
                        to="/settings?tab=security"
                        onClick={() => setUserMenuOpen(false)}
                        className="flex items-center gap-2.5 px-3 py-2 rounded text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#17171A]"
                      >
                        <Shield className="w-3.5 h-3.5 text-zinc-400" />
                        <span>Security &amp; Sessions</span>
                      </Link>
                      <button
                        type="button"
                        onClick={() => void handleSignOut()}
                        className="w-full flex items-center gap-2.5 px-3 py-2 rounded text-red-600 dark:text-red-400 hover:bg-red-500/10 cursor-pointer"
                      >
                        <LogOut className="w-3.5 h-3.5" />
                        <span>Sign Out</span>
                      </button>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </div>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-10 lg:py-8 max-w-[1440px] w-full mx-auto">
          <motion.div
            key={location.pathname}
            initial={{ opacity: 0, y: 4 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
          >
            {children}
          </motion.div>
        </main>
      </div>
    </div>
  );
}
