import type {
  DnsOutcomeStatus,
  FinalAssessment,
  FindingSeverity,
  NetworkOutcome,
  RedirectClassification,
  RedirectOutcomeStatus,
  RiskLevel,
  ThreatIntelStatus,
  TlsOutcomeStatus,
} from '../types/security';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}

export function formatDateTime(iso: string): string {
  if (!iso) return 'Unavailable';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function getAssessmentStyle(assessment: FinalAssessment | undefined): {
  text: string;
  bg: string;
  border: string;
  label: string;
} {
  switch (assessment) {
    case 'Malicious':
      return {
        text: 'text-red-600 dark:text-red-400',
        bg: 'bg-red-500/12',
        border: 'border-red-500/40',
        label: 'Malicious',
      };
    case 'Suspicious':
      return {
        text: 'text-amber-700 dark:text-amber-400',
        bg: 'bg-amber-500/12',
        border: 'border-amber-500/40',
        label: 'Suspicious',
      };
    case 'Clean':
      return {
        text: 'text-lime-700 dark:text-lime-400',
        bg: 'bg-lime-500/12',
        border: 'border-lime-600/35 dark:border-lime-400/35',
        label: 'Clean',
      };
    case 'Unsupported':
      return {
        text: 'text-zinc-600 dark:text-zinc-300',
        bg: 'bg-zinc-500/12',
        border: 'border-zinc-400/40 dark:border-zinc-600',
        label: 'Unsupported',
      };
    case 'Inconclusive':
    default:
      return {
        text: 'text-zinc-600 dark:text-zinc-300',
        bg: 'bg-zinc-500/10',
        border: 'border-zinc-400/35 dark:border-zinc-700',
        label: 'Inconclusive',
      };
  }
}

export function getRiskStyle(level: RiskLevel): {
  text: string;
  bg: string;
  border: string;
  bar: string;
  shortLabel: string;
} {
  switch (level) {
    case 'Critical Risk':
      return {
        text: 'text-red-600 dark:text-red-400',
        bg: 'bg-red-500/10',
        border: 'border-red-500/35',
        bar: 'bg-red-500',
        shortLabel: 'Critical',
      };
    case 'High Risk':
      return {
        text: 'text-orange-600 dark:text-orange-400',
        bg: 'bg-orange-500/10',
        border: 'border-orange-500/35',
        bar: 'bg-orange-500',
        shortLabel: 'High',
      };
    case 'Medium Risk':
      return {
        text: 'text-amber-700 dark:text-amber-400',
        bg: 'bg-amber-500/10',
        border: 'border-amber-500/35',
        bar: 'bg-amber-500',
        shortLabel: 'Medium',
      };
    case 'Low Risk':
      return {
        text: 'text-amber-700 dark:text-amber-300',
        bg: 'bg-amber-500/8',
        border: 'border-amber-500/25',
        bar: 'bg-amber-400',
        shortLabel: 'Low',
      };
    case 'Inconclusive':
      return {
        text: 'text-zinc-600 dark:text-zinc-300',
        bg: 'bg-zinc-500/10',
        border: 'border-zinc-400/35 dark:border-zinc-700',
        bar: 'bg-zinc-400',
        shortLabel: 'Inconclusive',
      };
    case 'Minimal Risk':
    case 'No Suspicious Indicators Found':
    default:
      return {
        text: 'text-lime-700 dark:text-lime-400',
        bg: 'bg-lime-500/10',
        border: 'border-lime-600/30 dark:border-lime-500/30',
        bar: 'bg-lime-400',
        shortLabel: 'Minimal Risk',
      };
  }
}

export function getSeverityStyle(severity: FindingSeverity): {
  text: string;
  border: string;
  bg: string;
} {
  switch (severity) {
    case 'critical':
      return {
        text: 'text-red-600 dark:text-red-400',
        border: 'border-red-500/35',
        bg: 'bg-red-500/10',
      };
    case 'high':
      return {
        text: 'text-orange-600 dark:text-orange-400',
        border: 'border-orange-500/35',
        bg: 'bg-orange-500/10',
      };
    case 'medium':
      return {
        text: 'text-amber-700 dark:text-amber-400',
        border: 'border-amber-500/35',
        bg: 'bg-amber-500/10',
      };
    case 'low':
      return {
        text: 'text-amber-700 dark:text-amber-300',
        border: 'border-amber-500/25',
        bg: 'bg-amber-500/8',
      };
    case 'info':
    default:
      return {
        text: 'text-zinc-600 dark:text-zinc-400',
        border: 'border-zinc-300 dark:border-zinc-700',
        bg: 'bg-zinc-500/10',
      };
  }
}

export function formatNetworkOutcome(outcome: NetworkOutcome | undefined): string {
  switch (outcome) {
    case 'completed':
      return 'Live Connection Completed';
    case 'reserved_domain':
      return 'Reserved Domain (No Public Probing)';
    case 'dns_resolution_failed':
      return 'DNS Resolution Failed';
    case 'connection_timeout':
      return 'Connection Timed Out';
    case 'connection_refused':
      return 'Connection Refused';
    case 'tls_validation_failed':
      return 'TLS Validation Failed';
    case 'redirect_inspection_completed':
      return 'Redirect Trace Completed';
    case 'redirect_inspection_unavailable':
      return 'Redirect Inspection Unavailable';
    case 'ssrf_policy_blocked':
      return 'Blocked by Security Policy';
    default:
      return 'Completed';
  }
}

export function formatDnsStatus(status: DnsOutcomeStatus | undefined): string {
  switch (status) {
    case 'resolved':
      return 'Resolved';
    case 'nxdomain':
      return 'Domain Not Found (NXDOMAIN)';
    case 'timeout':
      return 'DNS Timeout';
    case 'servfail':
      return 'DNS Server Failure (SERVFAIL)';
    case 'network_error':
      return 'DNS Network Error';
    case 'reserved_domain':
      return 'Reserved Namespace (Skipped)';
    case 'private_or_restricted_ip':
      return 'Restricted / Private IP';
    case 'missing_a_record':
      return 'No A Record (IPv4)';
    case 'missing_aaaa_record':
      return 'No AAAA Record (IPv6)';
    case 'no_records':
      return 'No Address Records (NODATA)';
    case 'not_applicable':
      return 'Not Applicable';
    default:
      return 'Unavailable';
  }
}

export function formatTlsStatus(status: TlsOutcomeStatus | undefined): string {
  switch (status) {
    case 'valid':
      return 'Trusted & Valid';
    case 'expired':
      return 'Certificate Expired';
    case 'not_yet_valid':
      return 'Certificate Not Yet Valid';
    case 'hostname_mismatch':
      return 'Hostname Mismatch';
    case 'untrusted':
      return 'Untrusted Chain';
    case 'connection_failed':
      return 'TLS Connection Failed';
    case 'skipped':
      return 'Skipped (Not Probed)';
    case 'not_applicable':
      return 'Not Applicable (HTTP)';
    case 'unavailable':
    default:
      return 'Unavailable';
  }
}

export function formatRedirectStatus(status: RedirectOutcomeStatus | undefined): string {
  switch (status) {
    case 'skipped_dns_failure':
      return 'Skipped — DNS Failed';
    case 'skipped_reserved_domain':
      return 'Skipped — Reserved Domain';
    case 'skipped_ssrf_blocked':
      return 'Blocked by Policy';
    case 'disabled':
      return 'Disabled in Settings';
    case 'no_redirect_observed':
      return 'No Redirect Observed';
    case 'redirects_observed':
      return 'Redirects Observed';
    case 'failed':
      return 'Trace Failed';
    default:
      return 'Unavailable';
  }
}

export function formatRedirectClassification(
  classification: RedirectClassification | undefined
): { label: string; colorClass: string } {
  switch (classification) {
    case 'confirmed_open_redirect':
      return {
        label: 'Confirmed Open Redirect',
        colorClass: 'border-red-500/40 bg-red-500/12 text-red-600 dark:text-red-400',
      };
    case 'potential_open_redirect':
      return {
        label: 'Potential Open Redirect',
        colorClass: 'border-orange-500/40 bg-orange-500/12 text-orange-600 dark:text-orange-400',
      };
    case 'external_redirect_parameter':
    default:
      return {
        label: 'External Redirect Param',
        colorClass: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300',
      };
  }
}

export function formatThreatIntelStatus(status: ThreatIntelStatus | undefined): {
  label: string;
  colorClass: string;
} {
  switch (status) {
    case 'malicious':
      return { label: 'Malicious Match', colorClass: 'text-red-600 dark:text-red-400' };
    case 'suspicious':
      return { label: 'Suspicious Match', colorClass: 'text-orange-600 dark:text-orange-400' };
    case 'clean':
      return { label: 'Clean', colorClass: 'text-lime-700 dark:text-lime-400' };
    case 'not_found':
      return { label: 'Not Found', colorClass: 'text-zinc-500 dark:text-zinc-400' };
    case 'disabled':
      return { label: 'Disabled', colorClass: 'text-zinc-500' };
    case 'missing_api_key':
      return { label: 'API Key Missing', colorClass: 'text-amber-700 dark:text-amber-400' };
    case 'rate_limited':
      return { label: 'Rate Limited', colorClass: 'text-amber-700 dark:text-amber-400' };
    case 'timeout':
      return { label: 'Timed Out', colorClass: 'text-amber-700 dark:text-amber-400' };
    case 'auth_failed':
      return { label: 'Auth Failed', colorClass: 'text-red-600 dark:text-red-400' };
    case 'invalid_response':
      return { label: 'Invalid Response', colorClass: 'text-orange-600 dark:text-orange-400' };
    case 'error':
      return { label: 'Error', colorClass: 'text-red-600 dark:text-red-400' };
    case 'unavailable':
    default:
      return { label: 'Unavailable', colorClass: 'text-zinc-500' };
  }
}
