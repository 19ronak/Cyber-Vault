import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { validateUrlForOutboundRequest } from '../../security/ssrf.ts';
import type {
  NetworkOutcome,
  UrlRedirectChain,
  UrlRedirectHop,
} from '../../../src/types/security.ts';

const MAX_HOPS = 8;
const REQUEST_TIMEOUT_MS = 4500;

interface SingleProbeResponse {
  statusCode: number;
  location?: string;
  error?: string;
  errorCode?: string;
}

function classifyNetworkOutcome(code?: string): NetworkOutcome {
  if (!code) return 'redirect_inspection_unavailable';
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT') return 'connection_timeout';
  if (code === 'ECONNREFUSED') return 'connection_refused';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'dns_resolution_failed';
  return 'redirect_inspection_unavailable';
}

function probeSingleUrlPinned(
  targetUrl: URL,
  pinnedIp: string,
  family: 4 | 6
): Promise<SingleProbeResponse> {
  return new Promise((resolve) => {
    const isHttps = targetUrl.protocol === 'https:';
    const port = targetUrl.port ? Number(targetUrl.port) : isHttps ? 443 : 80;
    const isIpHost = net.isIP(targetUrl.hostname.replace(/^\[|\]$/g, '')) !== 0;

    const reqOptions: https.RequestOptions = {
      host: pinnedIp,
      port,
      family,
      method: 'HEAD',
      path: `${targetUrl.pathname || '/'}${targetUrl.search || ''}`,
      timeout: REQUEST_TIMEOUT_MS,
      headers: {
        Host: targetUrl.host,
        'User-Agent': 'CyberVault-LinkShield/1.0 (Security-Inspector)',
        Accept: '*/*',
      },
      ...(isHttps
        ? {
            servername: isIpHost ? undefined : targetUrl.hostname,
            rejectUnauthorized: false,
          }
        : {}),
    };

    const requester = isHttps ? https.request : http.request;
    const req = requester(reqOptions, (res) => {
      const statusCode = res.statusCode || 0;
      const locHeader = res.headers.location;
      const location = Array.isArray(locHeader) ? locHeader[0] : locHeader;
      // Immediately destroy response stream so no large/malicious body is buffered
      res.destroy();
      resolve({ statusCode, location });
    });

    req.on('timeout', () => {
      req.destroy();
      resolve({
        statusCode: 0,
        error: 'Connection timed out after 4.5s.',
        errorCode: 'ETIMEDOUT',
      });
    });

    req.on('error', (err: NodeJS.ErrnoException) => {
      resolve({
        statusCode: 0,
        error: err.message,
        errorCode: err.code || 'NETWORK_ERROR',
      });
    });

    req.end();
  });
}

export async function inspectRedirectsSafely(
  initialUrl: URL,
  enabled: boolean
): Promise<UrlRedirectChain> {
  const started = Date.now();
  if (!enabled) {
    return {
      checked: false,
      blocked: false,
      outcome: 'redirect_inspection_unavailable',
      redirectStatus: 'disabled',
      hops: [],
      finalUrl: initialUrl.href,
      totalRedirects: 0,
      durationMs: Date.now() - started,
      note: 'Redirect chain inspection was disabled for this scan.',
    };
  }

  const hops: UrlRedirectHop[] = [];
  const visited = new Set<string>();
  let currentUrl = initialUrl;
  const initialHost = initialUrl.hostname.toLowerCase();

  for (let step = 1; step <= MAX_HOPS; step++) {
    if (visited.has(currentUrl.href)) {
      const totalRedirects = Math.max(0, hops.length - 1);
      return {
        checked: true,
        blocked: false,
        loopDetected: true,
        outcome: 'redirect_inspection_completed',
        redirectStatus: totalRedirects > 0 ? 'redirects_observed' : 'no_redirect_observed',
        errorCode: 'REDIRECT_LOOP',
        hops,
        finalUrl: currentUrl.href,
        totalRedirects,
        durationMs: Date.now() - started,
        note: 'Redirect loop detected; tracing halted safely.',
      };
    }
    visited.add(currentUrl.href);

    const ssrf = await validateUrlForOutboundRequest(currentUrl);
    if (!ssrf.allowed || !ssrf.primaryIp) {
      if (ssrf.dnsFailed) {
        return {
          checked: step > 1,
          blocked: false,
          outcome: 'dns_resolution_failed',
          redirectStatus: step === 1 ? 'skipped_dns_failure' : 'failed',
          errorCode: 'ENOTFOUND',
          hops,
          finalUrl: currentUrl.href,
          totalRedirects: Math.max(0, hops.length),
          durationMs: Date.now() - started,
          note:
            step === 1
              ? `Redirect inspection skipped due to DNS failure: ${ssrf.reason}`
              : `Redirect hop #${step} failed DNS resolution: ${ssrf.reason}`,
        };
      }
      return {
        checked: step > 1,
        blocked: true,
        outcome: 'ssrf_policy_blocked',
        redirectStatus: step === 1 ? 'skipped_ssrf_blocked' : 'failed',
        errorCode: 'SSRF_BLOCKED',
        blockedReason: ssrf.reason || 'Destination failed SSRF safety validation.',
        hops,
        finalUrl: currentUrl.href,
        totalRedirects: Math.max(0, hops.length),
        durationMs: Date.now() - started,
        note:
          step === 1
            ? ssrf.reason
            : `Redirect hop #${step} was blocked by SSRF protections: ${ssrf.reason}`,
      };
    }

    const resp = await probeSingleUrlPinned(
      currentUrl,
      ssrf.primaryIp,
      ssrf.family || 4
    );

    if (resp.error) {
      return {
        checked: true,
        blocked: false,
        outcome: classifyNetworkOutcome(resp.errorCode),
        redirectStatus: 'failed',
        errorCode: resp.errorCode,
        hops,
        finalUrl: currentUrl.href,
        totalRedirects: Math.max(0, hops.length),
        durationMs: Date.now() - started,
        note: `Redirect inspection failed at hop ${step}: ${resp.error}`,
      };
    }

    const currentHost = currentUrl.hostname.toLowerCase();
    hops.push({
      step,
      url: currentUrl.href,
      statusCode: resp.statusCode,
      host: currentHost,
      isCrossDomain: currentHost !== initialHost,
    });

    const isRedirect =
      resp.statusCode >= 300 && resp.statusCode < 400 && Boolean(resp.location);
    if (!isRedirect || !resp.location) {
      const totalRedirects = Math.max(0, hops.length - 1);
      return {
        checked: true,
        blocked: false,
        outcome: 'redirect_inspection_completed',
        redirectStatus: totalRedirects > 0 ? 'redirects_observed' : 'no_redirect_observed',
        hops,
        finalUrl: currentUrl.href,
        totalRedirects,
        durationMs: Date.now() - started,
        note:
          totalRedirects === 0
            ? 'No HTTP redirect observed after successful inspection.'
            : `Observed ${totalRedirects} HTTP redirect(s) after successful inspection.`,
      };
    }

    let nextUrl: URL;
    try {
      nextUrl = new URL(resp.location, currentUrl);
    } catch {
      return {
        checked: true,
        blocked: true,
        outcome: 'ssrf_policy_blocked',
        redirectStatus: 'failed',
        errorCode: 'MALFORMED_REDIRECT',
        blockedReason: `Malformed redirect target "${resp.location}".`,
        hops,
        finalUrl: currentUrl.href,
        totalRedirects: Math.max(0, hops.length - 1),
        durationMs: Date.now() - started,
      };
    }

    if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
      return {
        checked: true,
        blocked: true,
        outcome: 'ssrf_policy_blocked',
        redirectStatus: 'failed',
        errorCode: 'UNSAFE_REDIRECT_SCHEME',
        blockedReason: `Redirect hop attempted to use disallowed protocol "${nextUrl.protocol}".`,
        hops,
        finalUrl: currentUrl.href,
        totalRedirects: Math.max(0, hops.length - 1),
        durationMs: Date.now() - started,
        note: `Blocked unsafe redirect scheme (${nextUrl.protocol}).`,
      };
    }

    if (step === MAX_HOPS) {
      return {
        checked: true,
        blocked: false,
        outcome: 'redirect_inspection_completed',
        redirectStatus: 'redirects_observed',
        hops,
        finalUrl: nextUrl.href,
        totalRedirects: hops.length,
        durationMs: Date.now() - started,
        note: `Stopped after reaching maximum redirect limit (${MAX_HOPS} hops).`,
      };
    }

    currentUrl = nextUrl;
  }

  const totalRedirects = Math.max(0, hops.length - 1);
  return {
    checked: true,
    blocked: false,
    outcome: 'redirect_inspection_completed',
    redirectStatus: totalRedirects > 0 ? 'redirects_observed' : 'no_redirect_observed',
    hops,
    finalUrl: currentUrl.href,
    totalRedirects,
    durationMs: Date.now() - started,
  };
}
