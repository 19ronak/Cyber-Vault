import { Link } from 'react-router-dom';
import {
  ArrowRight,
  FileSearch,
  FileText,
  Globe,
  Layers,
  Lock,
  Moon,
  Shield,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';

interface OverviewPageProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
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

const CAPABILITIES = [
  {
    icon: FileText,
    title: 'Readable Content Analysis',
    body: 'Extracts text and hyperlinks from TXT, PDF, DOC, DOCX, XLS, XLSX, CSV, RTF, HTML, XML, JSON, and ZIP archives. Flags contextual phishing, credential lures, and financial fraud patterns without false positives on single benign words.',
  },
  {
    icon: Shield,
    title: 'Antivirus & YARA Layer',
    body: 'Integrates with ClamAV (daemon, socket, or CLI) when available on the host alongside a curated YARA ruleset covering active PDF scripts, Office macro cradles, webshells, PowerShell loaders, and the standard EICAR test signature.',
  },
  {
    icon: Globe,
    title: 'URL & Redirect Inspection',
    body: 'Evaluates domain age, DNS records, TLS certificates, punycode lookalikes, embedded redirect parameters, and multi-hop redirect chains under strict private-network safeguards. Never auto-visits links pulled from uploaded files.',
  },
  {
    icon: Layers,
    title: 'Evidence-Based Reports',
    body: 'Generates consistent risk classifications across the dashboard, history ledger, notifications, and downloadable PDF reports—separating Clean, Suspicious, Malicious, Inconclusive, and Unsupported results with clear evidence.',
  },
];

const PIPELINE_STEPS = [
  {
    num: '01',
    title: 'Isolated Intake & Format Verification',
    desc: 'Uploaded files are quarantined outside the web root, validated for size and integrity, hashed with SHA-256/SHA-1/MD5, and checked against magic-byte signatures to catch spoofed extensions.',
  },
  {
    num: '02',
    title: 'Content Extraction & LinkShield Cross-Check',
    desc: 'Readable text and embedded URLs are extracted safely without executing code or extracting archives to disk. Contextual phishing patterns are evaluated and discovered URLs run through LinkShield.',
  },
  {
    num: '03',
    title: 'Structure, Antivirus & YARA Inspection',
    desc: 'Macros, embedded scripts, path traversal, compression ratios, ClamAV signatures (when configured), YARA rules, and optional external hash reputation are checked transparently.',
  },
  {
    num: '04',
    title: 'Unified Risk Verdict & Audit Report',
    desc: 'Deduplicated findings feed a single scoring engine. Incomplete checks or unavailable engines are reported honestly—never silently treated as clean—and mirrored in PDF exports.',
  },
];

export function OverviewPage({ theme, onToggleTheme }: OverviewPageProps) {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-[#F4F4F2] text-zinc-900 dark:bg-[#0A0A0B] dark:text-[#F4F4F5] flex flex-col">
      {/* Public 3-Zone Header */}
      <header className="sticky top-0 z-30 h-16 border-b border-zinc-200 dark:border-[#202026] bg-white/95 dark:bg-[#0D0D0F]/95 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto h-full px-4 sm:px-6 lg:px-10 flex items-center justify-between gap-4">
          <Link
            to="/"
            className="flex items-center gap-2.5 font-display font-bold text-[15px] tracking-tight text-zinc-950 dark:text-white whitespace-nowrap shrink-0"
          >
            <CyberVaultMark />
            <span>CyberVault</span>
          </Link>

          <nav
            aria-label="Overview navigation"
            className="hidden md:flex items-center gap-7 text-xs font-medium text-zinc-600 dark:text-zinc-400"
          >
            <a href="#tools" className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap">
              Tools
            </a>
            <a href="#capabilities" className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap">
              Capabilities
            </a>
            <a href="#how-it-works" className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap">
              How It Works
            </a>
            <Link
              to={user ? '/dashboard' : '/login'}
              className="hover:text-zinc-950 dark:hover:text-white transition-colors whitespace-nowrap"
            >
              {user ? 'Workspace' : 'Sign In'}
            </Link>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              className="p-2 rounded border border-zinc-200 dark:border-[#242429] text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-[#17171A] transition-colors cursor-pointer"
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </button>
            {user ? (
              <Link
                to="/dashboard"
                className="h-9 px-4 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold inline-flex items-center gap-1.5 hover:opacity-95 transition-opacity whitespace-nowrap"
              >
                <span>Open Dashboard</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            ) : (
              <>
                <Link
                  to="/login"
                  className="md:hidden h-9 px-3 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] text-xs font-medium inline-flex items-center text-zinc-800 dark:text-zinc-200 whitespace-nowrap"
                >
                  Sign In
                </Link>
                <Link
                  to="/register"
                  className="h-9 px-4 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-xs font-semibold inline-flex items-center hover:opacity-95 transition-opacity whitespace-nowrap"
                >
                  Sign Up
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero Section */}
        <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-10 pt-14 pb-16 lg:pt-20 lg:pb-20 border-b border-zinc-200 dark:border-[#202026]">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-start">
            <div className="lg:col-span-7 space-y-6">
              <div className="font-mono text-xs font-semibold text-lime-700 dark:text-lime-400 tracking-wide">
                FILE &amp; URL SECURITY INTELLIGENCE PLATFORM
              </div>
              <h1 className="font-display text-4xl sm:text-5xl lg:text-[54px] font-bold tracking-tight leading-[1.06] text-zinc-950 dark:text-white">
                Inspect suspicious files and links with verifiable evidence.
              </h1>
              <p className="text-base sm:text-lg text-zinc-600 dark:text-zinc-400 max-w-2xl leading-relaxed">
                CyberVault combines two dedicated investigation workspaces—FileSentry for static file, content, and signature inspection, and LinkShield for URL, DNS, TLS, and redirect analysis—so every decision rests on observable technical evidence.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <Link
                  to={user ? '/dashboard' : '/register'}
                  className="h-11 px-6 rounded-[2px] bg-zinc-900 dark:bg-lime-400 text-white dark:text-zinc-950 text-sm font-semibold inline-flex items-center gap-2 hover:opacity-95 transition-opacity"
                >
                  <span>Get Started</span>
                  <ArrowRight className="w-4 h-4" />
                </Link>
                {!user && (
                  <Link
                    to="/login"
                    className="h-11 px-5 rounded-[2px] border border-zinc-300 dark:border-[#2C2C33] bg-white dark:bg-[#111113] text-sm font-medium text-zinc-800 dark:text-zinc-200 inline-flex items-center hover:bg-zinc-50 dark:hover:bg-[#17171A] transition-colors"
                  >
                    Sign In to Workspace
                  </Link>
                )}
              </div>

              <p className="text-xs font-mono text-zinc-500 pt-1">
                Isolated per-user workspaces · Argon2id authentication · Non-executing inspection
              </p>
            </div>

            {/* Technical Architecture Summary Panel */}
            <div className="lg:col-span-5 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-[#242429] bg-zinc-50 dark:bg-[#0D0D0F] flex items-center justify-between text-xs font-mono">
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                  INSPECTION LAYERS
                </span>
                <span className="text-zinc-500">Evidence-first</span>
              </div>
              <dl className="divide-y divide-zinc-200 dark:divide-[#222227] text-xs">
                {[
                  ['01 / Identity', 'Magic bytes, MIME check, SHA-256 / SHA-1 / MD5, entropy'],
                  ['02 / Content', 'TXT, PDF, Office, RTF, HTML, XML, ZIP text & URL extraction'],
                  ['03 / Context', 'Multi-signal phishing, fraud, scam & credential lure analysis'],
                  ['04 / Malware', 'ClamAV adapter + YARA ruleset (reports gaps transparently)'],
                  ['05 / Links', 'DNS, RDAP age, TLS validation & safe redirect tracing'],
                ].map(([label, desc]) => (
                  <div key={label} className="px-5 py-3.5 flex items-start gap-4">
                    <dt className="font-mono font-medium text-lime-700 dark:text-lime-400 shrink-0 w-24">
                      {label}
                    </dt>
                    <dd className="text-zinc-600 dark:text-zinc-300 leading-relaxed">
                      {desc}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </section>

        {/* Dual Modules Showcase */}
        <section id="tools" className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-10 py-16 border-b border-zinc-200 dark:border-[#202026]">
          <div className="max-w-2xl mb-10">
            <div className="font-mono text-xs font-semibold text-zinc-500 dark:text-zinc-400">
              TWO INDEPENDENT WORKSPACES
            </div>
            <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-zinc-950 dark:text-white">
              Choose your security investigation tool
            </h2>
            <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">
              Sign in is required to launch a scan and keep your reports private. Selecting either module redirects directly to it once you authenticate.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <Link
              to="/filesentry"
              className="group rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-7 hover:border-lime-500/60 dark:hover:border-lime-400/50 transition-colors flex flex-col justify-between gap-6"
            >
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <div className="w-10 h-10 rounded-[2px] border border-lime-600/30 dark:border-lime-400/30 bg-lime-500/10 flex items-center justify-center">
                    <FileSearch className="w-5 h-5 text-lime-700 dark:text-lime-400" />
                  </div>
                  <span className="font-mono text-xs text-zinc-500">MODULE A</span>
                </div>
                <div>
                  <h3 className="font-display text-xl font-bold text-zinc-950 dark:text-white">
                    FileSentry
                  </h3>
                  <p className="text-xs font-mono text-lime-700 dark:text-lime-400 mt-0.5">
                    File Malware and Content Inspection
                  </p>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Inspect documents, archives, scripts, images, and binaries across a 13-stage pipeline: magic-byte verification, readable content extraction, contextual phishing checks, embedded URL analysis via LinkShield, ClamAV scanning, and YARA rules.
                </p>
              </div>
              <div className="flex items-center justify-between pt-4 border-t border-zinc-200 dark:border-[#222227] text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-zinc-400" />
                  {user ? 'Open FileSentry' : 'Sign in to launch FileSentry'}
                </span>
                <ArrowRight className="w-4 h-4 group-hover:translate-x-0.5 transition-transform text-lime-600 dark:text-lime-400" />
              </div>
            </Link>

            <Link
              to="/linkshield"
              className="group rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-7 hover:border-amber-500/60 dark:hover:border-amber-400/50 transition-colors flex flex-col justify-between gap-6"
            >
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <div className="w-10 h-10 rounded-[2px] border border-amber-600/30 dark:border-amber-400/30 bg-amber-500/10 flex items-center justify-center">
                    <Globe className="w-5 h-5 text-amber-700 dark:text-amber-400" />
                  </div>
                  <span className="font-mono text-xs text-zinc-500">MODULE B</span>
                </div>
                <div>
                  <h3 className="font-display text-xl font-bold text-zinc-950 dark:text-white">
                    LinkShield
                  </h3>
                  <p className="text-xs font-mono text-amber-700 dark:text-amber-400 mt-0.5">
                    Suspicious URL Inspection
                  </p>
                </div>
                <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  Audit suspicious links without visiting them in your browser. Inspect URL encoding, IDN lookalikes, embedded redirect parameters, DNS/RDAP domain age, TLS certificate validity, redirect chains, and optional external reputation feeds.
                </p>
              </div>
              <div className="flex items-center justify-between pt-4 border-t border-zinc-200 dark:border-[#222227] text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-zinc-400" />
                  {user ? 'Open LinkShield' : 'Sign in to launch LinkShield'}
                </span>
                <ArrowRight className="w-4 h-4 group-hover:translate-x-0.5 transition-transform text-amber-600 dark:text-amber-400" />
              </div>
            </Link>
          </div>
        </section>

        {/* Capabilities Grid */}
        <section id="capabilities" className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-10 py-16 border-b border-zinc-200 dark:border-[#202026]">
          <div className="max-w-2xl mb-10">
            <div className="font-mono text-xs font-semibold text-zinc-500 dark:text-zinc-400">
              CORE CAPABILITIES
            </div>
            <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-zinc-950 dark:text-white">
              Built for honest, repeatable analysis
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-x-10 gap-y-10">
            {CAPABILITIES.map((cap) => {
              const Icon = cap.icon;
              return (
                <div key={cap.title} className="flex items-start gap-4">
                  <div className="w-9 h-9 rounded-[2px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] flex items-center justify-center shrink-0 mt-0.5">
                    <Icon className="w-4 h-4 text-lime-700 dark:text-lime-400" />
                  </div>
                  <div className="space-y-1.5">
                    <h3 className="font-display text-base font-semibold text-zinc-950 dark:text-white">
                      {cap.title}
                    </h3>
                    <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      {cap.body}
                    </p>
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* How Scanning Works */}
        <section id="how-it-works" className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-10 py-16">
          <div className="max-w-2xl mb-10">
            <div className="font-mono text-xs font-semibold text-zinc-500 dark:text-zinc-400">
              SECURITY METHODOLOGY
            </div>
            <h2 className="mt-2 font-display text-2xl sm:text-3xl font-bold tracking-tight text-zinc-950 dark:text-white">
              How CyberVault analyzes every submission
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
            {PIPELINE_STEPS.map((step) => (
              <div
                key={step.num}
                className="rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-5 space-y-3"
              >
                <div className="font-mono text-xs font-semibold text-lime-700 dark:text-lime-400">
                  STEP {step.num}
                </div>
                <h3 className="font-display text-sm font-semibold text-zinc-950 dark:text-white">
                  {step.title}
                </h3>
                <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                  {step.desc}
                </p>
              </div>
            ))}
          </div>

          <div className="mt-10 rounded-[3px] border border-zinc-200 dark:border-[#242429] bg-white dark:bg-[#111113] p-5 flex items-start gap-3 text-xs text-zinc-600 dark:text-zinc-400">
            <ShieldCheck className="w-4 h-4 text-zinc-500 shrink-0 mt-0.5" />
            <p className="leading-relaxed">
              <strong className="text-zinc-900 dark:text-zinc-100">Transparency Note:</strong>{' '}
              CyberVault reports observable evidence, exact engine availability, and any coverage limitations on every scan. Absence of suspicious indicators does not guarantee that a file is free of novel malware or that a website is trustworthy, and optional external threat-intelligence lookups require server-side configuration.
            </p>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-zinc-200 dark:border-[#202026] bg-white dark:bg-[#0D0D0F]">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-10 py-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs text-zinc-500">
          <div className="flex items-center gap-2 font-display font-semibold text-zinc-800 dark:text-zinc-200">
            <CyberVaultMark />
            <span>CyberVault</span>
            <span className="font-mono font-normal text-zinc-400">· Digital Forensics Platform</span>
          </div>
          <div className="flex items-center gap-5">
            <Link to="/filesentry" className="hover:text-zinc-900 dark:hover:text-zinc-100">
              FileSentry
            </Link>
            <Link to="/linkshield" className="hover:text-zinc-900 dark:hover:text-zinc-100">
              LinkShield
            </Link>
            <Link to="/login" className="hover:text-zinc-900 dark:hover:text-zinc-100">
              Sign In
            </Link>
            <Link to="/register" className="hover:text-zinc-900 dark:hover:text-zinc-100">
              Get Started
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
