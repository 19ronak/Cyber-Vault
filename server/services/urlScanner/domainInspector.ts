import dns from 'node:dns';
import net from 'node:net';
import type { DnsOutcomeStatus, UrlDomainInfo } from '../../../src/types/security.ts';

interface DnsQueryResult<T> {
  data: T;
  errorCode: string | null;
}

async function safeDnsQuery<T>(fn: () => Promise<T>, fallback: T): Promise<DnsQueryResult<T>> {
  try {
    return { data: await fn(), errorCode: null };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code || 'DNS_ERROR';
    return { data: fallback, errorCode: String(code) };
  }
}

function classifyDnsErrorCode(code: string | null): DnsOutcomeStatus {
  if (!code) return 'no_records';
  switch (code) {
    case 'ENOTFOUND':
    case 'NXDOMAIN':
      return 'nxdomain';
    case 'ETIMEOUT':
    case 'EAI_AGAIN':
      return 'timeout';
    case 'ESERVFAIL':
      return 'servfail';
    case 'ENODATA':
      return 'no_records';
    default:
      return 'network_error';
  }
}

export async function inspectDomainAndDns(
  hostname: string,
  registrableDomain: string,
  isIpLiteral: boolean,
  options: { isReservedDomain?: boolean; reservedLabel?: string; reservedExplanation?: string } = {}
): Promise<UrlDomainInfo> {
  const started = Date.now();

  if (isIpLiteral || net.isIP(hostname) !== 0) {
    return {
      registrar: null,
      registrationDate: null,
      expirationDate: null,
      domainAgeDays: null,
      nameservers: [],
      aRecords: net.isIPv4(hostname) ? [hostname] : [],
      aaaaRecords: net.isIPv6(hostname) ? [hostname] : [],
      cnameRecords: [],
      mxRecords: [],
      txtRecords: [],
      status: 'unavailable',
      dnsStatus: 'not_applicable',
      dnsErrorCode: null,
      missingARecord: false,
      missingAAAARecord: false,
      durationMs: Date.now() - started,
      note: 'Target is a raw IP literal; domain registration and DNS lookups are not applicable.',
    };
  }

  if (options.isReservedDomain) {
    return {
      registrar: null,
      registrationDate: null,
      expirationDate: null,
      domainAgeDays: null,
      nameservers: [],
      aRecords: [],
      aaaaRecords: [],
      cnameRecords: [],
      mxRecords: [],
      txtRecords: [],
      status: 'unavailable',
      dnsStatus: 'reserved_domain',
      dnsErrorCode: 'RESERVED_NAMESPACE',
      missingARecord: false,
      missingAAAARecord: false,
      durationMs: Date.now() - started,
      note:
        options.reservedExplanation ||
        `${options.reservedLabel || 'Reserved domain'}; public DNS and RDAP queries skipped.`,
    };
  }

  const [aRes, aaaaRes, cnameRes, mxRes, nsRes, txtRes] = await Promise.all([
    safeDnsQuery(() => dns.promises.resolve4(hostname), [] as string[]),
    safeDnsQuery(() => dns.promises.resolve6(hostname), [] as string[]),
    safeDnsQuery(() => dns.promises.resolveCname(hostname), [] as string[]),
    safeDnsQuery(() => dns.promises.resolveMx(registrableDomain), [] as dns.MxRecord[]),
    safeDnsQuery(() => dns.promises.resolveNs(registrableDomain), [] as string[]),
    safeDnsQuery(() => dns.promises.resolveTxt(registrableDomain), [] as string[][]),
  ]);

  const aRecords = aRes.data;
  const aaaaRecords = aaaaRes.data;
  const cnameRecords = cnameRes.data.slice(0, 10);
  const mxRecords = mxRes.data
    .sort((a, b) => a.priority - b.priority)
    .map((m) => `${m.exchange} (pri ${m.priority})`)
    .slice(0, 8);
  const nsRecords = nsRes.data;
  const txtRecords = txtRes.data.map((chunks) => chunks.join('')).slice(0, 8);

  const missingARecord = aRecords.length === 0;
  const missingAAAARecord = aaaaRecords.length === 0;
  let dnsStatus: DnsOutcomeStatus;
  let dnsErrorCode: string | null = null;

  if (aRecords.length > 0 && aaaaRecords.length > 0) {
    dnsStatus = 'resolved';
  } else if (aRecords.length > 0) {
    dnsStatus = 'missing_aaaa_record';
    dnsErrorCode = aaaaRes.errorCode;
  } else if (aaaaRecords.length > 0) {
    dnsStatus = 'missing_a_record';
    dnsErrorCode = aRes.errorCode;
  } else {
    dnsErrorCode = aRes.errorCode || aaaaRes.errorCode || nsRes.errorCode;
    dnsStatus = classifyDnsErrorCode(dnsErrorCode);
  }

  // RDAP lookup for registration age and registrar (strictly to rdap.org HTTPS)
  let registrar: string | null = null;
  let registrationDate: string | null = null;
  let expirationDate: string | null = null;
  let domainAgeDays: number | null = null;
  let rdapNote: string | undefined;

  if (dnsStatus !== 'nxdomain' && dnsStatus !== 'reserved_domain') {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(
        `https://rdap.org/domain/${encodeURIComponent(registrableDomain)}`,
        {
          method: 'GET',
          headers: { Accept: 'application/rdap+json, application/json' },
          signal: controller.signal,
        }
      ).finally(() => clearTimeout(timer));

      if (res.ok) {
        const data = (await res.json()) as {
          events?: Array<{ eventAction?: string; eventDate?: string }>;
          entities?: Array<{
            roles?: string[];
            vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>];
          }>;
        };

        for (const ev of data.events || []) {
          if (ev.eventAction === 'registration' && ev.eventDate) {
            registrationDate = ev.eventDate;
            const regTime = Date.parse(ev.eventDate);
            if (!Number.isNaN(regTime)) {
              domainAgeDays = Math.max(0, Math.floor((Date.now() - regTime) / 86400_000));
            }
          }
          if (ev.eventAction === 'expiration' && ev.eventDate) {
            expirationDate = ev.eventDate;
          }
        }

        for (const entity of data.entities || []) {
          if (entity.roles?.includes('registrar') && entity.vcardArray?.[1]) {
            const fnField = entity.vcardArray[1].find((item) => item[0] === 'fn');
            if (fnField && typeof fnField[3] === 'string') {
              registrar = fnField[3];
            }
          }
        }
      } else {
        rdapNote = `RDAP registration data unavailable (HTTP ${res.status}).`;
      }
    } catch {
      rdapNote = 'RDAP registration query timed out or could not be reached.';
    }
  } else if (dnsStatus === 'nxdomain') {
    rdapNote = 'Domain returned NXDOMAIN; RDAP registration query skipped.';
  }

  const hasDns = aRecords.length > 0 || aaaaRecords.length > 0 || nsRecords.length > 0;
  const hasRdap = Boolean(registrationDate || registrar);
  const status: UrlDomainInfo['status'] =
    hasDns && hasRdap ? 'available' : hasDns || hasRdap ? 'partial' : 'unavailable';

  return {
    registrar,
    registrationDate,
    expirationDate,
    domainAgeDays,
    nameservers: nsRecords.slice(0, 8),
    aRecords: aRecords.slice(0, 10),
    aaaaRecords: aaaaRecords.slice(0, 10),
    cnameRecords,
    mxRecords,
    txtRecords,
    status,
    dnsStatus,
    dnsErrorCode,
    missingARecord,
    missingAAAARecord,
    durationMs: Date.now() - started,
    note: rdapNote,
  };
}
