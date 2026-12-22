import type { DomainClassification } from '../../../src/types/security.ts';

export interface ReservedDomainInfo {
  isReserved: boolean;
  classification: DomainClassification;
  label: string;
  explanation: string;
}

const RESERVED_DOC_DOMAINS = new Set([
  'example.com',
  'example.net',
  'example.org',
  'example.edu',
]);

const LOOPBACK_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
]);

/**
 * Recognizes RFC 2606 / RFC 6761 / RFC 6762 reserved and special-use domains
 * so non-resolution or synthetic usage is never misclassified as suspicious DNS failure.
 */
export function classifyDomainNamespace(
  rawHostname: string,
  isIpLiteral: boolean
): ReservedDomainInfo {
  const host = String(rawHostname || '')
    .toLowerCase()
    .replace(/\.+$/, '')
    .replace(/^\[|\]$/g, '');

  if (isIpLiteral) {
    return {
      isReserved: false,
      classification: 'ip_literal',
      label: 'IP address literal',
      explanation: 'Destination specifies a raw IP address instead of a registered domain name.',
    };
  }

  if (LOOPBACK_HOSTS.has(host) || host.endsWith('.localhost')) {
    return {
      isReserved: true,
      classification: 'reserved_local',
      label: 'Reserved loopback domain (.localhost)',
      explanation: `"${host}" is reserved for local loopback communication (RFC 6761) and is not a public internet host.`,
    };
  }

  if (host.endsWith('.local') || host.endsWith('.internal') || host === 'local' || host === 'internal') {
    return {
      isReserved: true,
      classification: 'reserved_local',
      label: 'Reserved internal/mDNS domain',
      explanation: `"${host}" belongs to a private, local-link, or internal namespace that does not resolve on public DNS.`,
    };
  }

  if (host === 'invalid' || host.endsWith('.invalid')) {
    return {
      isReserved: true,
      classification: 'reserved_invalid',
      label: 'Reserved invalid domain (.invalid)',
      explanation: `"${host}" uses the RFC 2606 / RFC 6761 ".invalid" namespace, guaranteed never to resolve in public DNS. Non-resolution is expected and does not indicate phishing.`,
    };
  }

  if (host === 'test' || host.endsWith('.test')) {
    return {
      isReserved: true,
      classification: 'reserved_test',
      label: 'Reserved testing domain (.test)',
      explanation: `"${host}" uses the RFC 2606 / RFC 6761 ".test" namespace reserved for software testing and development.`,
    };
  }

  if (
    host === 'example' ||
    host.endsWith('.example') ||
    RESERVED_DOC_DOMAINS.has(host) ||
    Array.from(RESERVED_DOC_DOMAINS).some((d) => host.endsWith(`.${d}`))
  ) {
    return {
      isReserved: true,
      classification: 'reserved_documentation',
      label: 'Reserved documentation domain',
      explanation: `"${host}" is reserved by IANA (RFC 2606 / RFC 6761) for documentation, examples, and testing. Expected absence of live service or reputation data does not indicate malicious intent.`,
    };
  }

  if (
    host.endsWith('.arpa') ||
    host.endsWith('.home.arpa') ||
    host.endsWith('.onion') ||
    host.endsWith('.alt')
  ) {
    return {
      isReserved: true,
      classification: 'reserved_special_use',
      label: 'Reserved special-use domain',
      explanation: `"${host}" uses a special-use domain namespace with non-standard DNS/routing semantics.`,
    };
  }

  return {
    isReserved: false,
    classification: 'public_domain',
    label: 'Public domain namespace',
    explanation: `"${host}" belongs to a standard public domain namespace.`,
  };
}
