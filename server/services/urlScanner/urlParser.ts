import { domainToUnicode } from 'node:url';
import net from 'node:net';
import { parse as parseDomain } from 'tldts';
import { classifyDomainNamespace } from './reservedDomains.ts';
import type { DomainClassification } from '../../../src/types/security.ts';

const SHORTENER_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'rb.gy', 'shorturl.at', 'cutt.ly', 'rebrand.ly', 'tiny.cc', 't.ly', 'v.gd',
  'lnkd.in', 'soo.gd', 'cli.re', 's.id',
]);

const STANDARD_WEB_PORTS = new Set(['80', '443', '']);

export interface ParsedUrlComponents {
  valid: boolean;
  error?: string;
  submittedUrl: string;
  normalizedUrl: string;
  parsed?: URL;
  protocol: string;
  hostname: string;
  unicodeHostname: string;
  domain: string;
  subdomain: string;
  publicSuffix: string;
  domainClassification: DomainClassification;
  domainClassificationLabel: string;
  domainClassificationExplanation: string;
  isReservedDomain: boolean;
  port: string;
  isUnusualPort: boolean;
  path: string;
  queryParams: Array<{ key: string; value: string }>;
  fragment: string;
  fragmentParams: Array<{ key: string; value: string }>;
  urlLength: number;
  encodedCharCount: number;
  encodingDepth: number;
  hasDoubleEncoding: boolean;
  hasMixedCaseHost: boolean;
  hasTrailingDot: boolean;
  normalizationNotes: string[];
  hasCredentials: boolean;
  isIpLiteral: boolean;
  isIdn: boolean;
  isShortener: boolean;
}

function measureEncodingDepth(raw: string, maxPasses = 4): number {
  let current = raw;
  let depth = 0;
  for (let i = 0; i < maxPasses; i++) {
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) break;
      depth++;
      current = decoded;
    } catch {
      break;
    }
  }
  return depth;
}

function extractFragmentParams(fragment: string): Array<{ key: string; value: string }> {
  const clean = fragment.replace(/^#/, '');
  if (!clean) return [];
  const qIdx = clean.indexOf('?');
  const paramStr = qIdx !== -1 ? clean.slice(qIdx + 1) : clean.includes('=') ? clean : '';
  if (!paramStr) return [];
  const out: Array<{ key: string; value: string }> = [];
  try {
    const sp = new URLSearchParams(paramStr);
    sp.forEach((value, key) => {
      if (out.length < 30 && key.trim()) {
        out.push({ key, value });
      }
    });
  } catch {
    // ignore malformed fragment query
  }
  return out;
}

export function parseAndValidateSubmittedUrl(rawInput: string): ParsedUrlComponents {
  const submittedUrl = String(rawInput || '').trim();
  const emptyBase: ParsedUrlComponents = {
    valid: false,
    submittedUrl,
    normalizedUrl: submittedUrl,
    protocol: '',
    hostname: '',
    unicodeHostname: '',
    domain: '',
    subdomain: '',
    publicSuffix: '',
    domainClassification: 'public_domain',
    domainClassificationLabel: 'Unknown',
    domainClassificationExplanation: '',
    isReservedDomain: false,
    port: '',
    isUnusualPort: false,
    path: '',
    queryParams: [],
    fragment: '',
    fragmentParams: [],
    urlLength: submittedUrl.length,
    encodedCharCount: 0,
    encodingDepth: 0,
    hasDoubleEncoding: false,
    hasMixedCaseHost: false,
    hasTrailingDot: false,
    normalizationNotes: [],
    hasCredentials: false,
    isIpLiteral: false,
    isIdn: false,
    isShortener: false,
  };

  if (!submittedUrl) {
    return { ...emptyBase, error: 'URL cannot be empty.' };
  }
  if (submittedUrl.length > 4096) {
    return { ...emptyBase, error: 'URL exceeds maximum allowed length (4096 characters).' };
  }
  if (/[\x00-\x1f\x7f\s]/.test(submittedUrl)) {
    return { ...emptyBase, error: 'URL contains invalid whitespace or control characters.' };
  }

  // Reject explicit dangerous schemes immediately before prefixing
  const schemeMatch = submittedUrl.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return {
        ...emptyBase,
        protocol: `${scheme}:`,
        error: `Unsupported or unsafe URL scheme "${scheme}:". Only http:// and https:// URLs are accepted.`,
      };
    }
  }

  // Preserve evidence of raw authority before URL normalization lowercases/cleans it
  const normalizationNotes: string[] = [];
  const schemeOmitted = !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(submittedUrl);
  if (schemeOmitted) {
    normalizationNotes.push('Scheme omitted in submitted input; defaulted to http:// for safe parsing.');
  }

  const candidate = schemeOmitted ? `http://${submittedUrl}` : submittedUrl;

  let rawAuthorityHost = '';
  const authMatch = candidate.match(/^https?:\/\/(?:[^/@?#]*@)?([^/:?#]+)/i);
  if (authMatch) {
    rawAuthorityHost = authMatch[1];
  }

  const hasMixedCaseHost = Boolean(rawAuthorityHost && /[A-Z]/.test(rawAuthorityHost));
  const hasTrailingDot = Boolean(rawAuthorityHost && rawAuthorityHost.endsWith('.'));
  if (hasMixedCaseHost) {
    normalizationNotes.push(`Original hostname "${rawAuthorityHost}" used mixed casing and was lowercased during normalization.`);
  }
  if (hasTrailingDot) {
    normalizationNotes.push(`Original hostname "${rawAuthorityHost}" included a trailing DNS root dot.`);
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ...emptyBase, error: 'Invalid URL syntax. Provide a valid HTTP or HTTPS URL.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ...emptyBase,
      protocol: parsed.protocol,
      error: `Unsupported URL scheme "${parsed.protocol}".`,
    };
  }

  const hostnameWithDot = parsed.hostname.toLowerCase();
  const bareHost = hostnameWithDot.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (
    !bareHost ||
    (!bareHost.includes('.') &&
      net.isIP(bareHost) === 0 &&
      bareHost !== 'localhost')
  ) {
    return {
      ...emptyBase,
      error: `Hostname "${bareHost || '(empty)'}" is not a valid domain or IP address.`,
    };
  }

  const isIpLiteral = net.isIP(bareHost) !== 0;
  const unicodeHostname = isIpLiteral ? bareHost : domainToUnicode(bareHost) || bareHost;
  const isIdn = bareHost.includes('xn--') || unicodeHostname !== bareHost;
  if (isIdn) {
    normalizationNotes.push(`IDN/Punycode hostname detected: ${bareHost} renders as "${unicodeHostname}".`);
  }

  const nsInfo = classifyDomainNamespace(bareHost, isIpLiteral);
  const tldInfo = parseDomain(bareHost);
  const domain = isIpLiteral ? bareHost : tldInfo.domain || bareHost;
  const subdomain = isIpLiteral ? '' : tldInfo.subdomain || '';
  const publicSuffix = isIpLiteral ? '' : tldInfo.publicSuffix || '';

  const effectivePort = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
  const isUnusualPort = Boolean(parsed.port && !STANDARD_WEB_PORTS.has(parsed.port));
  if (isUnusualPort) {
    normalizationNotes.push(`Explicit non-standard port :${parsed.port} specified.`);
  }

  const queryParams: Array<{ key: string; value: string }> = [];
  parsed.searchParams.forEach((value, key) => {
    if (queryParams.length < 50) {
      queryParams.push({ key, value });
    }
  });

  const fragment = parsed.hash || '';
  const fragmentParams = extractFragmentParams(fragment);
  if (fragmentParams.length > 0) {
    normalizationNotes.push(`Extracted ${fragmentParams.length} parameter(s) embedded inside the URL fragment (#...).`);
  }

  const encodedMatches = submittedUrl.match(/%[0-9a-fA-F]{2}/g);
  const encodedCharCount = encodedMatches ? encodedMatches.length : 0;
  const encodingDepth = measureEncodingDepth(submittedUrl, 4);
  const hasDoubleEncoding = encodingDepth >= 2 || /%25[0-9a-fA-F]{2}/i.test(submittedUrl);
  if (hasDoubleEncoding) {
    normalizationNotes.push(`Nested/double percent-encoding detected (decode depth ${encodingDepth}).`);
  }

  return {
    valid: true,
    submittedUrl,
    normalizedUrl: parsed.href,
    parsed,
    protocol: parsed.protocol,
    hostname: bareHost,
    unicodeHostname,
    domain,
    subdomain,
    publicSuffix,
    domainClassification: nsInfo.classification,
    domainClassificationLabel: nsInfo.label,
    domainClassificationExplanation: nsInfo.explanation,
    isReservedDomain: nsInfo.isReserved,
    port: effectivePort,
    isUnusualPort,
    path: parsed.pathname || '/',
    queryParams,
    fragment,
    fragmentParams,
    urlLength: parsed.href.length,
    encodedCharCount,
    encodingDepth,
    hasDoubleEncoding,
    hasMixedCaseHost,
    hasTrailingDot,
    normalizationNotes,
    hasCredentials: Boolean(parsed.username || parsed.password),
    isIpLiteral,
    isIdn,
    isShortener: SHORTENER_DOMAINS.has(domain),
  };
}
