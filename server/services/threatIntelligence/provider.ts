import { config } from '../../config.ts';
import type { ThreatIntelResult, ThreatIntelStatus } from '../../../src/types/security.ts';

async function fetchWithTimeout(
  url: string,
  options: RequestInit,
  timeoutMs = 5000
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function classifyHttpErrorStatus(status: number): {
  tiStatus: ThreatIntelStatus;
  summary: string;
} {
  if (status === 401 || status === 403) {
    return {
      tiStatus: 'auth_failed',
      summary: `Authentication failed (HTTP ${status}). Verify provider API credentials and quota permissions.`,
    };
  }
  if (status === 429) {
    return {
      tiStatus: 'rate_limited',
      summary: 'Provider rate limit exceeded (HTTP 429). Retry later.',
    };
  }
  if (status >= 500) {
    return {
      tiStatus: 'unavailable',
      summary: `Provider service temporarily unavailable (HTTP ${status}).`,
    };
  }
  return {
    tiStatus: 'error',
    summary: `Provider returned unexpected HTTP ${status}.`,
  };
}

function classifyFetchError(err: unknown): {
  tiStatus: ThreatIntelStatus;
  summary: string;
} {
  const e = err as { name?: string; message?: string };
  if (e?.name === 'AbortError' || /abort|timeout/i.test(e?.message || '')) {
    return {
      tiStatus: 'timeout',
      summary: 'Provider lookup timed out before receiving a response.',
    };
  }
  return {
    tiStatus: 'unavailable',
    summary: `Provider unreachable: ${(e?.message || 'network error').slice(0, 140)}`,
  };
}

export async function lookupFileHashReputation(
  sha256: string,
  enabled: boolean
): Promise<ThreatIntelResult[]> {
  const now = new Date().toISOString();

  if (!enabled) {
    return [
      {
        provider: 'VirusTotal (Hash Lookup)',
        status: 'disabled',
        configured: Boolean(config.virusTotalApiKey),
        checkedAt: now,
        latencyMs: 0,
        summary: 'External threat-intelligence lookup was disabled for this scan.',
        note: 'Hash-only lookup is the default external method; user files are never uploaded externally.',
      },
    ];
  }

  if (!config.virusTotalApiKey) {
    return [
      {
        provider: 'VirusTotal (Hash Lookup)',
        status: 'missing_api_key',
        configured: false,
        checkedAt: now,
        latencyMs: 0,
        summary: 'Unavailable: VIRUSTOTAL_API_KEY is not configured on the server.',
        note: 'Configure VIRUSTOTAL_API_KEY in server environment variables to enable SHA-256 reputation queries. Missing reputation data is not treated as clean.',
      },
    ];
  }

  const started = Date.now();
  try {
    const res = await fetchWithTimeout(
      `https://www.virustotal.com/api/v3/files/${encodeURIComponent(sha256)}`,
      {
        method: 'GET',
        headers: {
          'x-apikey': config.virusTotalApiKey,
          Accept: 'application/json',
        },
      }
    );
    const latencyMs = Date.now() - started;

    if (res.status === 404) {
      return [
        {
          provider: 'VirusTotal (Hash Lookup)',
          status: 'not_found',
          configured: true,
          checkedAt: now,
          latencyMs,
          httpStatus: 404,
          summary: 'No reputation data found for this SHA-256 hash in VirusTotal.',
          referenceUrl: `https://www.virustotal.com/gui/file/${sha256}`,
          note: 'Absence from external datasets does not imply safety.',
        },
      ];
    }

    if (!res.ok) {
      const classified = classifyHttpErrorStatus(res.status);
      return [
        {
          provider: 'VirusTotal (Hash Lookup)',
          status: classified.tiStatus,
          configured: true,
          checkedAt: now,
          latencyMs,
          httpStatus: res.status,
          summary: classified.summary,
        },
      ];
    }

    let payload: {
      data?: {
        attributes?: {
          last_analysis_stats?: Record<string, number>;
          popular_threat_classification?: { suggested_threat_label?: string };
        };
      };
    };
    try {
      payload = (await res.json()) as typeof payload;
    } catch {
      return [
        {
          provider: 'VirusTotal (Hash Lookup)',
          status: 'invalid_response',
          configured: true,
          checkedAt: now,
          latencyMs,
          httpStatus: res.status,
          summary: 'Provider returned invalid or non-JSON response payload.',
        },
      ];
    }

    const stats = payload?.data?.attributes?.last_analysis_stats;
    if (!stats || typeof stats !== 'object') {
      return [
        {
          provider: 'VirusTotal (Hash Lookup)',
          status: 'invalid_response',
          configured: true,
          checkedAt: now,
          latencyMs,
          httpStatus: res.status,
          summary: 'Provider response did not include expected analysis statistics.',
        },
      ];
    }

    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    const undetected = Number(stats.undetected || 0);
    const totalEngines = malicious + suspicious + harmless + undetected;
    const detections = malicious + suspicious;

    const status: ThreatIntelStatus =
      malicious >= 3
        ? 'malicious'
        : detections > 0
          ? 'suspicious'
          : totalEngines > 0
            ? 'clean'
            : 'not_found';

    const label = payload.data?.attributes?.popular_threat_classification?.suggested_threat_label;

    return [
      {
        provider: 'VirusTotal (Hash Lookup)',
        status,
        configured: true,
        checkedAt: now,
        latencyMs,
        httpStatus: res.status,
        detections,
        totalEngines,
        categories: label ? [label] : undefined,
        summary:
          totalEngines > 0
            ? `${detections} of ${totalEngines} security engines flagged this SHA-256 hash.`
            : 'No security engine verdicts were returned for this hash.',
        referenceUrl: `https://www.virustotal.com/gui/file/${sha256}`,
        note: 'Queried via SHA-256 hash only; file bytes remained local.',
      },
    ];
  } catch (err) {
    const classified = classifyFetchError(err);
    return [
      {
        provider: 'VirusTotal (Hash Lookup)',
        status: classified.tiStatus,
        configured: true,
        checkedAt: now,
        latencyMs: Date.now() - started,
        summary: classified.summary,
      },
    ];
  }
}

export async function lookupUrlReputation(
  normalizedUrl: string,
  enabled: boolean
): Promise<ThreatIntelResult[]> {
  const now = new Date().toISOString();
  const results: ThreatIntelResult[] = [];

  if (!enabled) {
    return [
      {
        provider: 'VirusTotal (URL Reputation)',
        status: 'disabled',
        configured: Boolean(config.virusTotalApiKey),
        checkedAt: now,
        latencyMs: 0,
        summary: 'External threat-intelligence lookup was disabled for this scan.',
        note: 'Disabled checks are not treated as clean reputation.',
      },
      {
        provider: 'Google Safe Browsing',
        status: 'disabled',
        configured: Boolean(config.googleSafeBrowsingApiKey),
        checkedAt: now,
        latencyMs: 0,
        summary: 'External threat-intelligence lookup was disabled for this scan.',
        note: 'Disabled checks are not treated as clean reputation.',
      },
    ];
  }

  // 1. VirusTotal URL lookup
  if (!config.virusTotalApiKey) {
    results.push({
      provider: 'VirusTotal (URL Reputation)',
      status: 'missing_api_key',
      configured: false,
      checkedAt: now,
      latencyMs: 0,
      summary: 'Unavailable: VIRUSTOTAL_API_KEY is not configured on the server.',
      note: 'Missing credentials are never treated as clean reputation.',
    });
  } else {
    const started = Date.now();
    try {
      const urlId = Buffer.from(normalizedUrl).toString('base64url');
      const res = await fetchWithTimeout(
        `https://www.virustotal.com/api/v3/urls/${urlId}`,
        {
          method: 'GET',
          headers: {
            'x-apikey': config.virusTotalApiKey,
            Accept: 'application/json',
          },
        }
      );
      const latencyMs = Date.now() - started;

      if (res.status === 404) {
        results.push({
          provider: 'VirusTotal (URL Reputation)',
          status: 'not_found',
          configured: true,
          checkedAt: now,
          latencyMs,
          httpStatus: 404,
          summary: 'URL has no prior cached reputation report in VirusTotal.',
          referenceUrl: `https://www.virustotal.com/gui/url/${urlId}`,
          note: 'No reputation data does not guarantee the URL is safe.',
        });
      } else if (!res.ok) {
        const classified = classifyHttpErrorStatus(res.status);
        results.push({
          provider: 'VirusTotal (URL Reputation)',
          status: classified.tiStatus,
          configured: true,
          checkedAt: now,
          latencyMs,
          httpStatus: res.status,
          summary: classified.summary,
        });
      } else {
        let payload: {
          data?: {
            attributes?: {
              last_analysis_stats?: Record<string, number>;
              categories?: Record<string, string>;
            };
          };
        };
        try {
          payload = (await res.json()) as typeof payload;
        } catch {
          payload = {};
        }

        const stats = payload?.data?.attributes?.last_analysis_stats;
        if (!stats || typeof stats !== 'object') {
          results.push({
            provider: 'VirusTotal (URL Reputation)',
            status: 'invalid_response',
            configured: true,
            checkedAt: now,
            latencyMs,
            httpStatus: res.status,
            summary: 'Provider response did not contain valid URL analysis statistics.',
          });
        } else {
          const malicious = Number(stats.malicious || 0);
          const suspicious = Number(stats.suspicious || 0);
          const total =
            malicious +
            suspicious +
            Number(stats.harmless || 0) +
            Number(stats.undetected || 0);
          const detections = malicious + suspicious;
          const cats = payload.data?.attributes?.categories
            ? Array.from(new Set(Object.values(payload.data.attributes.categories))).slice(0, 6)
            : undefined;

          results.push({
            provider: 'VirusTotal (URL Reputation)',
            status:
              malicious >= 2
                ? 'malicious'
                : detections > 0
                  ? 'suspicious'
                  : total > 0
                    ? 'clean'
                    : 'not_found',
            configured: true,
            checkedAt: now,
            latencyMs,
            httpStatus: res.status,
            detections,
            totalEngines: total,
            categories: cats,
            summary:
              total > 0
                ? `${detections} of ${total} engines flagged this URL.`
                : 'No security engine verdicts were returned for this URL.',
            referenceUrl: `https://www.virustotal.com/gui/url/${urlId}`,
          });
        }
      }
    } catch (err) {
      const classified = classifyFetchError(err);
      results.push({
        provider: 'VirusTotal (URL Reputation)',
        status: classified.tiStatus,
        configured: true,
        checkedAt: now,
        latencyMs: Date.now() - started,
        summary: classified.summary,
      });
    }
  }

  // 2. Google Safe Browsing v4 Lookup
  if (!config.googleSafeBrowsingApiKey) {
    results.push({
      provider: 'Google Safe Browsing',
      status: 'missing_api_key',
      configured: false,
      checkedAt: now,
      latencyMs: 0,
      summary: 'Unavailable: GOOGLE_SAFE_BROWSING_API_KEY is not configured on the server.',
      note: 'Missing credentials are never treated as clean reputation.',
    });
  } else {
    const started = Date.now();
    try {
      const res = await fetchWithTimeout(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(config.googleSafeBrowsingApiKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            client: { clientId: 'cybervault-linkshield', clientVersion: '1.0.0' },
            threatInfo: {
              threatTypes: [
                'MALWARE',
                'SOCIAL_ENGINEERING',
                'UNWANTED_SOFTWARE',
                'POTENTIALLY_HARMFUL_APPLICATION',
              ],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url: normalizedUrl }],
            },
          }),
        }
      );
      const latencyMs = Date.now() - started;

      if (!res.ok) {
        const classified = classifyHttpErrorStatus(res.status);
        results.push({
          provider: 'Google Safe Browsing',
          status: classified.tiStatus,
          configured: true,
          checkedAt: now,
          latencyMs,
          httpStatus: res.status,
          summary: classified.summary,
        });
      } else {
        let data: { matches?: Array<{ threatType?: string; platformType?: string }> } | null = null;
        try {
          data = (await res.json()) as {
            matches?: Array<{ threatType?: string; platformType?: string }>;
          };
        } catch {
          data = null;
        }

        if (!data || typeof data !== 'object') {
          results.push({
            provider: 'Google Safe Browsing',
            status: 'invalid_response',
            configured: true,
            checkedAt: now,
            latencyMs,
            httpStatus: res.status,
            summary: 'Provider returned invalid or non-JSON response payload.',
          });
        } else {
          const matches = Array.isArray(data.matches) ? data.matches : [];
          if (matches.length > 0) {
            const cats = Array.from(
              new Set(matches.map((m) => m.threatType || 'THREAT'))
            );
            results.push({
              provider: 'Google Safe Browsing',
              status: 'malicious',
              configured: true,
              checkedAt: now,
              latencyMs,
              httpStatus: res.status,
              detections: matches.length,
              categories: cats,
              summary: `Matched ${matches.length} threat list entry (${cats.join(', ')}).`,
            });
          } else {
            results.push({
              provider: 'Google Safe Browsing',
              status: 'clean',
              configured: true,
              checkedAt: now,
              latencyMs,
              httpStatus: res.status,
              detections: 0,
              summary: 'No Safe Browsing threat list matches found at check time.',
            });
          }
        }
      }
    } catch (err) {
      const classified = classifyFetchError(err);
      results.push({
        provider: 'Google Safe Browsing',
        status: classified.tiStatus,
        configured: true,
        checkedAt: now,
        latencyMs: Date.now() - started,
        summary: classified.summary,
      });
    }
  }

  return results;
}
