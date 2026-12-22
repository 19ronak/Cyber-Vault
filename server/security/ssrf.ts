import dns from 'node:dns';
import net from 'node:net';

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  '169.254.169.254',
  '100.100.100.200',
  '0.0.0.0',
  '::',
  '::1',
]);

// High-risk internal service ports blocked from outbound network probing
const BLOCKED_PORTS = new Set([
  21, 22, 23, 25, 53, 110, 111, 135, 137, 138, 139, 143, 389, 445, 465, 587,
  636, 993, 995, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379,
  9200, 9300, 11211, 27017,
]);

export function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export function isPrivateOrReservedIpv4(ip: string): boolean {
  if (!net.isIPv4(ip)) return true;
  const n = ipv4ToInt(ip);
  const inRange = (cidrBase: string, prefix: number): boolean => {
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    return (n & mask) === (ipv4ToInt(cidrBase) & mask);
  };
  return (
    inRange('0.0.0.0', 8) || // Current network
    inRange('10.0.0.0', 8) || // Private RFC1918
    inRange('100.64.0.0', 10) || // CGNAT RFC6598
    inRange('127.0.0.0', 8) || // Loopback
    inRange('169.254.0.0', 16) || // Link-local / Cloud metadata
    inRange('172.16.0.0', 12) || // Private RFC1918
    inRange('192.0.0.0', 24) || // IETF protocol assignments
    inRange('192.0.2.0', 24) || // TEST-NET-1
    inRange('192.168.0.0', 16) || // Private RFC1918
    inRange('198.18.0.0', 15) || // Benchmarking
    inRange('198.51.100.0', 24) || // TEST-NET-2
    inRange('203.0.113.0', 24) || // TEST-NET-3
    inRange('224.0.0.0', 4) || // Multicast
    inRange('240.0.0.0', 4) // Reserved / Broadcast
  );
}

export function isPrivateOrReservedIpv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().split('%')[0];
  if (!net.isIPv6(ip)) return true;

  // Handle IPv4-mapped IPv6 e.g. ::ffff:127.0.0.1
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice(7);
    if (net.isIPv4(v4)) {
      return isPrivateOrReservedIpv4(v4);
    }
  }

  if (ip === '::' || ip === '::1') return true;
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA fc00::/7
  if (
    ip.startsWith('fe8') ||
    ip.startsWith('fe9') ||
    ip.startsWith('fea') ||
    ip.startsWith('feb')
  ) {
    return true; // Link-local fe80::/10
  }
  if (ip.startsWith('ff')) return true; // Multicast ff00::/8
  if (ip.startsWith('2001:db8:')) return true; // Documentation
  return false;
}

export function isBlockedIpAddress(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) return isPrivateOrReservedIpv4(ip);
  if (version === 6) return isPrivateOrReservedIpv6(ip);
  return true;
}

export interface SsrfValidationResult {
  allowed: boolean;
  dnsFailed?: boolean;
  reason?: string;
  resolvedIps: string[];
  primaryIp?: string;
  family?: 4 | 6;
}

export function validateUrlSyntaxAndTarget(parsed: URL): { allowed: boolean; reason?: string } {
  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return {
      allowed: false,
      reason: `Unsupported scheme "${parsed.protocol}". Only http: and https: are permitted.`,
    };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    return { allowed: false, reason: 'URL does not contain a valid hostname.' };
  }

  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith('.local') || host.endsWith('.internal')) {
    return {
      allowed: false,
      reason: `Destination host "${host}" is restricted (loopback, local, or internal metadata address).`,
    };
  }

  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return { allowed: false, reason: `Invalid TCP port "${parsed.port}".` };
    }
    if (BLOCKED_PORTS.has(portNum)) {
      return {
        allowed: false,
        reason: `Port ${portNum} is restricted for outbound security inspection.`,
      };
    }
  }

  // Catch numeric/obfuscated IPv4 literals (e.g. 2130706433, 0x7f000001)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(host)) {
    return {
      allowed: false,
      reason: `Obfuscated numeric IP host "${host}" is blocked by SSRF protections.`,
    };
  }

  if (net.isIP(host)) {
    if (isBlockedIpAddress(host)) {
      return {
        allowed: false,
        reason: `Destination IP "${host}" belongs to a private, loopback, or reserved network range.`,
      };
    }
  }

  return { allowed: true };
}

export async function validateUrlForOutboundRequest(
  parsed: URL
): Promise<SsrfValidationResult> {
  const staticCheck = validateUrlSyntaxAndTarget(parsed);
  if (!staticCheck.allowed) {
    return { allowed: false, reason: staticCheck.reason, resolvedIps: [] };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    const family = net.isIPv6(host) ? 6 : 4;
    return { allowed: true, resolvedIps: [host], primaryIp: host, family };
  }

  try {
    const records = await dns.promises.lookup(host, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      return {
        allowed: false,
        reason: `DNS resolution returned no IP addresses for "${host}".`,
        resolvedIps: [],
      };
    }

    const ips = records.map((r) => r.address);
    for (const r of records) {
      if (isBlockedIpAddress(r.address)) {
        return {
          allowed: false,
          reason: `DNS resolved "${host}" to a blocked private/reserved address (${r.address}).`,
          resolvedIps: ips,
        };
      }
    }

    return {
      allowed: true,
      resolvedIps: ips,
      primaryIp: records[0].address,
      family: records[0].family === 6 ? 6 : 4,
    };
  } catch (err) {
    return {
      allowed: false,
      dnsFailed: true,
      reason: `DNS resolution failed for "${host}": ${(err as Error).message}`,
      resolvedIps: [],
    };
  }
}
