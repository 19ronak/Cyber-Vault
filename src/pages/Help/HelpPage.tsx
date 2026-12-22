import { HelpCircle } from 'lucide-react';

export function HelpPage() {
  return (
    <div className="space-y-8 max-w-4xl">
      <div className="pb-5 border-b border-zinc-200 dark:border-[#242429]">
        <div className="flex items-center gap-2 text-xs font-mono font-semibold text-zinc-500 dark:text-zinc-400">
          <HelpCircle className="w-4 h-4" />
          <span>DOCUMENTATION</span>
        </div>
        <h2 className="mt-1.5 text-2xl font-display font-bold tracking-tight text-zinc-950 dark:text-white">
          Forensic Methodology &amp; Security Boundaries
        </h2>
        <p className="mt-1.5 text-sm text-zinc-600 dark:text-zinc-400">
          Reference guide for FileSentry, LinkShield, risk scoring, account security, and inspection boundaries.
        </p>
      </div>

      <div className="divide-y divide-zinc-200 dark:divide-[#242429]">
        <section className="py-6 space-y-3 text-sm leading-relaxed text-zinc-600 dark:text-zinc-300">
          <h3 className="text-base font-display font-semibold text-zinc-950 dark:text-white">
            01. FileSentry — Static File &amp; Artifact Forensics
          </h3>
          <p>
            FileSentry isolates every uploaded artifact under a randomized temporary identifier outside the web root, verifies leading magic bytes against declared file extensions, generates SHA-256, SHA-1, and MD5 cryptographic fingerprints, measures Shannon byte entropy, extracts supported metadata (PDF actions, EXIF attributes, Office macro indicators, executable headers, and script primitives), and inspects ZIP central directories without extracting payloads to disk.
          </p>
          <p>
            Temporary uploaded files are removed immediately once inspection completes. When external reputation lookup is enabled, only the computed SHA-256 hash is transmitted.
          </p>
        </section>

        <section className="py-6 space-y-3 text-sm leading-relaxed text-zinc-600 dark:text-zinc-300">
          <h3 className="text-base font-display font-semibold text-zinc-950 dark:text-white">
            02. LinkShield — Guarded URL &amp; Network Investigation
          </h3>
          <p>
            LinkShield parses and normalizes URLs without hiding internationalized domains or encoded characters, and inspects embedded redirect query targets for open-redirect lures. Non-web schemes such as <span className="font-mono text-xs">javascript:</span> and <span className="font-mono text-xs">file:</span> are rejected prior to network probing.
          </p>
          <p>
            Before connecting to retrieve TLS certificates or follow HTTP redirects, LinkShield resolves destination addresses and blocks loopback, private network, link-local, and metadata endpoints on every hop. Note that valid HTTPS encryption confirms transport encryption only and does not prove a site is legitimate.
          </p>
        </section>

        <section className="py-6 space-y-3 text-sm leading-relaxed text-zinc-600 dark:text-zinc-300">
          <h3 className="text-base font-display font-semibold text-zinc-950 dark:text-white">
            03. Risk Classifications &amp; Inspection Limitations
          </h3>
          <ul className="space-y-2 list-disc pl-5">
            <li>
              <strong className="text-zinc-900 dark:text-white">Minimal Risk (0–9):</strong> Static and heuristic checks observed no material risk indicators. This does not certify a file is malware-free or a website is trustworthy.
            </li>
            <li>
              <strong className="text-zinc-900 dark:text-white">Low (10–29) / Medium (30–54) / High (55–79) / Critical Risk (80–100):</strong> Reflects weighted evidence from risk-contributing findings only (informational observations add +0 pts). Confirmed threat intelligence or active antivirus matches elevate assessment directly.
            </li>
            <li>
              <strong className="text-zinc-900 dark:text-white">Completed with Limitations / Inconclusive:</strong> Shown when part of an artifact is corrupted or password-protected, DNS resolution fails, a domain belongs to a reserved namespace, a remote host times out or refuses connection, or outbound inspection is blocked by security policy.
            </li>
          </ul>
        </section>

        <section className="py-6 space-y-3 text-sm leading-relaxed text-zinc-600 dark:text-zinc-300">
          <h3 className="text-base font-display font-semibold text-zinc-950 dark:text-white">
            04. Account Security &amp; Data Isolation
          </h3>
          <p>
            Every CyberVault workspace is isolated per authenticated account. You can manage active device sessions, review recent sign-in activity, toggle sign-in email notifications, change your email address via confirmation, or permanently purge your account and all recorded investigations from Settings.
          </p>
        </section>
      </div>
    </div>
  );
}
