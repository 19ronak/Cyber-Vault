import crypto from 'node:crypto';
import { validateUrlForOutboundRequest } from '../../security/ssrf.ts';
import { parseAndValidateSubmittedUrl } from './urlParser.ts';
import {
  analyzeEmbeddedRedirects,
  detectPhishingIndicators,
} from './phishingDetector.ts';
import { inspectDomainAndDns } from './domainInspector.ts';
import { inspectTlsCertificate } from './tlsInspector.ts';
import { inspectRedirectsSafely } from './redirectInspector.ts';
import { lookupUrlReputation } from '../threatIntelligence/provider.ts';
import {
  computeEvidenceCounts,
  computeRiskLevelFromScore,
} from '../scoring.ts';
import { buildPlainExplanation } from '../explanationEngine.ts';
import type {
  FinalAssessment,
  NetworkOutcome,
  RiskLevel,
  ScanFinding,
  ScanRecord,
  ScanStageResult,
  ScanStatus,
  UrlAnalysisDetails,
  UrlDomainInfo,
  UrlRedirectChain,
  UrlTlsInfo,
} from '../../../src/types/security.ts';

export class UrlValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UrlValidationError';
  }
}

export interface AnalyzeUrlInput {
  url: string;
  enableExternalIntel: boolean;
  enableRedirectInspection: boolean;
}

export function computeUrlRiskLevel(
  score: number,
  inconclusive: boolean,
  confirmedMalicious = false
): RiskLevel {
  return computeRiskLevelFromScore(score, {
    isInconclusive: inconclusive,
    confirmedMalicious,
  });
}

function safeHostnameFromUrl(rawUrl: string, fallback: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase() || fallback;
  } catch {
    return fallback;
  }
}

function makeStage(
  name: string,
  status: ScanStageResult['status'],
  detail: string,
  startedMs: number,
  startedIso: string
): ScanStageResult {
  const completedMs = Date.now();
  return {
    name,
    status,
    detail,
    startedAt: startedIso,
    completedAt: new Date(completedMs).toISOString(),
    durationMs: Math.max(0, completedMs - startedMs),
  };
}

function addDedupFinding(
  findings: ScanFinding[],
  seenIds: Set<string>,
  finding: ScanFinding
): void {
  if (seenIds.has(finding.id)) return;
  seenIds.add(finding.id);
  findings.push(finding);
}

export async function analyzeSubmittedUrl(
  input: AnalyzeUrlInput
): Promise<ScanRecord> {
  const start = Date.now();
  const scanId = `ls_${crypto.randomUUID().slice(0, 12)}`;
  const createdAt = new Date().toISOString();
  const stages: ScanStageResult[] = [];
  const findings: ScanFinding[] = [];
  const seenIds = new Set<string>();
  const limitations: string[] = [];
  let isInconclusive = false;

  // Stage 1: Validate & parse URL
  const s1Start = Date.now();
  const s1Iso = new Date(s1Start).toISOString();
  const parsedInfo = parseAndValidateSubmittedUrl(input.url);
  if (!parsedInfo.valid || !parsedInfo.parsed) {
    throw new UrlValidationError(parsedInfo.error || 'Invalid URL.');
  }

  stages.push(
    makeStage(
      'Validating URL',
      'completed',
      `Validated ${parsedInfo.protocol} scheme and parsed normalized URL (${parsedInfo.urlLength} chars; ${parsedInfo.domainClassificationLabel}).`,
      s1Start,
      s1Iso
    )
  );

  // Stage 2: Parse domain namespace & inspect DNS/RDAP
  const s2Start = Date.now();
  const s2Iso = new Date(s2Start).toISOString();
  const isReserved = parsedInfo.isReservedDomain;
  const isReservedLocal = parsedInfo.domainClassification === 'reserved_local';
  const ssrfPrecheck = isReserved && !isReservedLocal
    ? {
        allowed: false,
        dnsFailed: false,
        reason: parsedInfo.domainClassificationExplanation,
        resolvedIps: [] as string[],
      }
    : await validateUrlForOutboundRequest(parsedInfo.parsed);

  let domainInfo: UrlDomainInfo;
  if (isReserved && !isReservedLocal) {
    domainInfo = await inspectDomainAndDns(
      parsedInfo.hostname,
      parsedInfo.domain,
      parsedInfo.isIpLiteral,
      {
        isReservedDomain: true,
        reservedLabel: parsedInfo.domainClassificationLabel,
        reservedExplanation: parsedInfo.domainClassificationExplanation,
      }
    );
  } else if (ssrfPrecheck.allowed) {
    domainInfo = await inspectDomainAndDns(
      parsedInfo.hostname,
      parsedInfo.domain,
      parsedInfo.isIpLiteral
    );
  } else {
    domainInfo = {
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
      dnsStatus: ssrfPrecheck.dnsFailed ? 'nxdomain' : 'private_or_restricted_ip',
      dnsErrorCode: ssrfPrecheck.dnsFailed ? 'ENOTFOUND' : 'SSRF_BLOCKED',
      missingARecord: ssrfPrecheck.dnsFailed ? true : false,
      missingAAAARecord: ssrfPrecheck.dnsFailed ? true : false,
      durationMs: Date.now() - s2Start,
      note: ssrfPrecheck.dnsFailed
        ? ssrfPrecheck.reason || 'DNS resolution failed.'
        : ssrfPrecheck.reason || 'Domain inspection skipped due to SSRF protection.',
    };
  }

  stages.push(
    makeStage(
      'Parsing domain information',
      isReserved
        ? 'skipped'
        : domainInfo.status === 'unavailable'
          ? 'warning'
          : 'completed',
      isReserved
        ? `${parsedInfo.domainClassificationLabel} (${parsedInfo.domain}) — public DNS/RDAP skipped.`
        : `Domain: ${parsedInfo.domain} · DNS: ${domainInfo.dnsStatus || 'unknown'}${domainInfo.domainAgeDays !== null ? ` · Age: ${domainInfo.domainAgeDays}d` : ' · Age unavailable'}`,
      s2Start,
      s2Iso
    )
  );

  // Stage 3: Analyze URL structure, embedded redirect params & phishing indicators
  const s3Start = Date.now();
  const s3Iso = new Date(s3Start).toISOString();
  const embeddedRedirects = analyzeEmbeddedRedirects(parsedInfo);
  const heuristicFindings = detectPhishingIndicators(parsedInfo, embeddedRedirects);
  for (const hf of heuristicFindings) {
    addDedupFinding(findings, seenIds, {
      id: hf.id,
      name: hf.name,
      severity: hf.severity,
      category: hf.category,
      confidence: hf.confidence,
      riskContribution: hf.scoreDelta,
      explanation: hf.explanation,
      evidence: hf.evidence,
      whyItMatters: hf.whyItMatters,
      recommendedAction: hf.recommendedAction,
      detectionSource: 'LinkShield Structural & Contextual Engine',
    });
  }

  // Record informational observation for reserved/special-use documentation/invalid domains
  if (isReserved && !isReservedLocal) {
    addDedupFinding(findings, seenIds, {
      id: `reserved_domain_${parsedInfo.domainClassification}`,
      name: parsedInfo.domainClassificationLabel,
      severity: 'info',
      category: 'Reserved Namespace',
      confidence: 'high',
      riskContribution: 0,
      explanation: parsedInfo.domainClassificationExplanation,
      evidence: `Hostname: ${parsedInfo.hostname} | Classification: ${parsedInfo.domainClassification}`,
      whyItMatters:
        'Reserved RFC 2606 / RFC 6761 domains do not represent live public websites. Non-resolution and missing reputation data are expected and are not evidence of phishing.',
      recommendedAction:
        'No action required for documentation/testing examples. Do not interpret reserved-domain non-resolution as malicious.',
      detectionSource: 'LinkShield Domain Namespace Classifier',
    });
  }

  const structWarning = heuristicFindings.some((f) => f.severity !== 'info');
  stages.push(
    makeStage(
      'Analysing URL structure',
      structWarning ? 'warning' : 'completed',
      `Checked hostname, encoding (depth ${parsedInfo.encodingDepth}), ports, ${embeddedRedirects.length} redirect parameter(s), and ${heuristicFindings.length} indicator(s).`,
      s3Start,
      s3Iso
    )
  );

  // Stage 4: Check DNS & TLS certificate (strictly gated on safe DNS resolution)
  const s4Start = Date.now();
  const s4Iso = new Date(s4Start).toISOString();
  const httpsUsed = parsedInfo.protocol === 'https:';
  const portNum = Number(parsedInfo.port) || (httpsUsed ? 443 : 80);

  let networkOutcome: NetworkOutcome = 'completed';
  let networkOutcomeDetail = 'DNS and TLS verification completed normally.';
  let tlsInfo: UrlTlsInfo;

  if (isReserved && !isReservedLocal) {
    isInconclusive = true;
    networkOutcome = 'reserved_domain';
    networkOutcomeDetail = parsedInfo.domainClassificationExplanation;
    limitations.push(
      `${parsedInfo.domainClassificationLabel}: live DNS, TLS, and redirect probing skipped because "${parsedInfo.hostname}" is a reserved namespace.`
    );
    tlsInfo = {
      httpsUsed,
      available: false,
      valid: null,
      tlsStatus: httpsUsed ? 'skipped' : 'not_applicable',
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      protocol: null,
      hostnameMatch: null,
      errorCode: 'RESERVED_NAMESPACE',
      durationMs: 0,
      warnings: [
        httpsUsed
          ? 'TLS inspection skipped because target is a reserved/special-use domain.'
          : 'Plaintext HTTP on a reserved/special-use domain (no TLS).',
      ],
      note: 'HTTPS does not guarantee a website is trustworthy.',
    };
  } else if (!ssrfPrecheck.allowed && !ssrfPrecheck.dnsFailed) {
    isInconclusive = true;
    networkOutcome = 'ssrf_policy_blocked';
    networkOutcomeDetail =
      ssrfPrecheck.reason ||
      'Outbound network probe blocked because destination targets a private or restricted IP range.';
    limitations.push(networkOutcomeDetail);
    addDedupFinding(findings, seenIds, {
      id: 'ssrf_blocked_destination',
      name: 'Outbound Probing Blocked (Private or Restricted Target)',
      severity: 'high',
      category: 'Network Safety Policy',
      confidence: 'high',
      riskContribution: 35,
      explanation:
        ssrfPrecheck.reason ||
        'Destination resolves to a private, loopback, or restricted network address.',
      evidence: `Target host: ${parsedInfo.hostname}${ssrfPrecheck.resolvedIps.length > 0 ? ` | Resolved IPs: ${ssrfPrecheck.resolvedIps.join(', ')}` : ''}`,
      whyItMatters:
        'Links targeting loopback, LAN, or cloud metadata addresses from an external context can represent internal pivoting or SSRF attempts.',
      recommendedAction:
        'Do not open or forward links targeting private or internal IP addresses from untrusted sources.',
      detectionSource: 'LinkShield SSRF Safety Policy',
    });
    tlsInfo = {
      httpsUsed,
      available: false,
      valid: null,
      tlsStatus: httpsUsed ? 'skipped' : 'not_applicable',
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      protocol: null,
      hostnameMatch: null,
      errorCode: 'SSRF_BLOCKED',
      durationMs: 0,
      warnings: [ssrfPrecheck.reason || 'TLS inspection blocked by SSRF policy.'],
      note: 'HTTPS does not guarantee a website is trustworthy.',
    };
  } else if (
    ssrfPrecheck.dnsFailed ||
    (!parsedInfo.isIpLiteral &&
      domainInfo.aRecords.length === 0 &&
      domainInfo.aaaaRecords.length === 0)
  ) {
    isInconclusive = true;
    networkOutcome = 'dns_resolution_failed';
    const dnsCodeLabel =
      domainInfo.dnsStatus === 'nxdomain'
        ? 'NXDOMAIN (domain does not exist or has no DNS records)'
        : domainInfo.dnsStatus === 'timeout'
          ? 'DNS query timed out'
          : domainInfo.dnsStatus === 'servfail'
            ? 'SERVFAIL (authoritative DNS server error)'
            : domainInfo.dnsStatus === 'no_records'
              ? 'No A or AAAA records found'
              : 'DNS resolution failed';
    networkOutcomeDetail =
      ssrfPrecheck.reason ||
      `${dnsCodeLabel} for "${parsedInfo.hostname}".`;
    limitations.push(
      `DNS lookup outcome (${domainInfo.dnsStatus || 'nxdomain'}): ${networkOutcomeDetail}. Live TLS and redirect inspection skipped.`
    );
    addDedupFinding(findings, seenIds, {
      id: 'dns_resolution_failed',
      name: `DNS Resolution Unavailable (${(domainInfo.dnsStatus || 'nxdomain').toUpperCase()})`,
      severity: 'info',
      category: 'DNS Availability',
      confidence: 'high',
      riskContribution: 0,
      explanation: `${dnsCodeLabel} for "${parsedInfo.hostname}". Non-resolution alone does not prove malicious intent.`,
      evidence: `Hostname: ${parsedInfo.hostname} | Status: ${domainInfo.dnsStatus || 'nxdomain'}`,
      whyItMatters:
        'The domain may be unregistered, expired, temporarily unreachable, or sinkholed. Because it did not resolve, live TLS and redirect inspection could not execute.',
      recommendedAction:
        'Verify domain spelling and source context before relying on this URL.',
      detectionSource: 'LinkShield DNS Inspector',
    });
    tlsInfo = {
      httpsUsed,
      available: false,
      valid: null,
      tlsStatus: httpsUsed ? 'skipped' : 'not_applicable',
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      protocol: null,
      hostnameMatch: null,
      errorCode: domainInfo.dnsErrorCode || 'ENOTFOUND',
      durationMs: 0,
      warnings: [
        httpsUsed
          ? 'TLS inspection skipped because DNS resolution failed.'
          : 'Plaintext HTTP (no TLS certificate).',
      ],
      note: 'TLS was not checked because the destination could not be resolved.',
    };
  } else {
    tlsInfo = await inspectTlsCertificate(
      parsedInfo.hostname,
      ssrfPrecheck.primaryIp,
      portNum,
      httpsUsed
    );
  }

  if (domainInfo.domainAgeDays !== null && domainInfo.domainAgeDays < 30) {
    addDedupFinding(findings, seenIds, {
      id: 'newly_registered_domain',
      name: 'Newly Registered Domain (< 30 Days Old)',
      severity: 'medium',
      category: 'Domain Age',
      confidence: 'high',
      riskContribution: 22,
      explanation: `RDAP records show "${parsedInfo.domain}" was registered ${domainInfo.domainAgeDays} day(s) ago.`,
      evidence: `Registration Date: ${domainInfo.registrationDate} | Registrar: ${domainInfo.registrar || 'Unknown'}`,
      whyItMatters:
        'Newly registered domains are frequently used by transient phishing and scam infrastructure before blocklists catch up.',
      recommendedAction:
        'Apply heightened scrutiny and confirm brand ownership before trusting the site.',
      detectionSource: 'LinkShield RDAP Inspector',
    });
  }

  if (!httpsUsed && !isReserved) {
    addDedupFinding(findings, seenIds, {
      id: 'plaintext_http',
      name: 'Unencrypted HTTP Protocol (No TLS)',
      severity: 'low',
      category: 'Transport Security',
      confidence: 'high',
      riskContribution: 15,
      explanation: 'The submitted URL uses plaintext HTTP instead of HTTPS.',
      evidence: `Protocol: ${parsedInfo.protocol} | Port: ${parsedInfo.port}`,
      whyItMatters:
        'Traffic over HTTP can be intercepted or tampered with in transit; legitimate authentication portals enforce HTTPS.',
      recommendedAction:
        'Never enter passwords, API keys, or personal data on plaintext HTTP pages.',
      detectionSource: 'LinkShield Transport Inspector',
    });
  } else if (!httpsUsed && isReserved) {
    addDedupFinding(findings, seenIds, {
      id: 'plaintext_http',
      name: 'Unencrypted HTTP Protocol (Reserved Domain)',
      severity: 'info',
      category: 'Transport Security',
      confidence: 'high',
      riskContribution: 0,
      explanation:
        'The submitted URL specifies plaintext HTTP on a reserved documentation/testing domain.',
      evidence: `Protocol: ${parsedInfo.protocol} | Reserved Host: ${parsedInfo.hostname}`,
      whyItMatters:
        'No live credentials should ever be transmitted over HTTP, though reserved documentation domains do not host real user accounts.',
      recommendedAction: 'Use HTTPS in production links.',
      detectionSource: 'LinkShield Transport Inspector',
    });
  } else if (tlsInfo.available && tlsInfo.valid === false) {
    if (networkOutcome === 'completed') {
      networkOutcome = 'tls_validation_failed';
      networkOutcomeDetail =
        tlsInfo.warnings.join(' ') || 'Remote TLS certificate failed validation.';
    }
    addDedupFinding(findings, seenIds, {
      id: 'invalid_tls_certificate',
      name: `TLS Certificate Validation Failure (${(tlsInfo.tlsStatus || 'untrusted').replace(/_/g, ' ')})`,
      severity: 'high',
      category: 'Transport Security',
      confidence: 'high',
      riskContribution: 30,
      explanation:
        'The remote server presented an untrusted, expired, not-yet-valid, self-signed, or hostname-mismatched TLS certificate.',
      evidence:
        tlsInfo.warnings.join(' | ') || `Subject: ${tlsInfo.subject || 'Unknown'}`,
      whyItMatters:
        'Invalid certificates leave users vulnerable to impersonation or man-in-the-middle interception.',
      recommendedAction:
        'Do not bypass browser certificate warnings when visiting this domain.',
      detectionSource: 'LinkShield TLS Inspector',
    });
  } else if (httpsUsed && ssrfPrecheck.allowed && !tlsInfo.available) {
    if (tlsInfo.errorCode === 'ETIMEDOUT') {
      networkOutcome = 'connection_timeout';
      networkOutcomeDetail = 'TLS handshake timed out while contacting destination.';
    } else if (tlsInfo.errorCode === 'ECONNREFUSED') {
      networkOutcome = 'connection_refused';
      networkOutcomeDetail = 'Destination refused incoming TLS connection.';
    }
    limitations.push(tlsInfo.warnings[0] || 'TLS certificate details unavailable.');
  }

  const dnsTlsStageStatus: ScanStageResult['status'] =
    isReserved && !isReservedLocal
      ? 'skipped'
      : !ssrfPrecheck.allowed
        ? ssrfPrecheck.dnsFailed
          ? 'failed'
          : 'warning'
        : tlsInfo.valid === false
          ? 'warning'
          : httpsUsed && !tlsInfo.available
            ? 'unavailable'
            : 'completed';

  stages.push(
    makeStage(
      'Checking DNS and certificate information',
      dnsTlsStageStatus,
      isReserved && !isReservedLocal
        ? `Skipped live DNS/TLS (${parsedInfo.domainClassificationLabel}).`
        : !ssrfPrecheck.allowed
          ? ssrfPrecheck.dnsFailed
            ? `DNS failed (${domainInfo.dnsStatus || 'nxdomain'}); TLS inspection skipped.`
            : 'Blocked by SSRF policy; TLS inspection skipped.'
          : httpsUsed
            ? tlsInfo.available
              ? `TLS ${tlsInfo.protocol || ''} · Status: ${tlsInfo.tlsStatus || (tlsInfo.valid ? 'valid' : 'untrusted')}`
              : `TLS ${tlsInfo.tlsStatus || 'unavailable'} (${tlsInfo.errorCode || 'unreachable'}).`
            : `DNS ${domainInfo.dnsStatus || 'resolved'} · Plaintext HTTP (no TLS).`,
      s4Start,
      s4Iso
    )
  );

  // Stage 5: Inspect redirects safely
  const s5Start = Date.now();
  const s5Iso = new Date(s5Start).toISOString();
  let redirectChain: UrlRedirectChain;

  if (isReserved && !isReservedLocal) {
    redirectChain = {
      checked: false,
      blocked: false,
      outcome: 'reserved_domain',
      redirectStatus: 'skipped_reserved_domain',
      errorCode: 'RESERVED_NAMESPACE',
      hops: [],
      finalUrl: parsedInfo.normalizedUrl,
      totalRedirects: 0,
      durationMs: 0,
      note: 'Redirect inspection skipped because destination is a reserved documentation/test domain.',
    };
  } else if (ssrfPrecheck.allowed) {
    redirectChain = await inspectRedirectsSafely(
      parsedInfo.parsed,
      input.enableRedirectInspection
    );
  } else {
    redirectChain = {
      checked: false,
      blocked: !ssrfPrecheck.dnsFailed,
      blockedReason: ssrfPrecheck.dnsFailed ? undefined : ssrfPrecheck.reason,
      outcome: ssrfPrecheck.dnsFailed ? 'dns_resolution_failed' : 'ssrf_policy_blocked',
      redirectStatus: ssrfPrecheck.dnsFailed ? 'skipped_dns_failure' : 'skipped_ssrf_blocked',
      errorCode: ssrfPrecheck.dnsFailed ? 'ENOTFOUND' : 'SSRF_BLOCKED',
      hops: [],
      finalUrl: parsedInfo.normalizedUrl,
      totalRedirects: 0,
      durationMs: 0,
      note: ssrfPrecheck.dnsFailed
        ? 'Redirect inspection skipped due to DNS failure.'
        : ssrfPrecheck.reason || 'Redirect inspection blocked by SSRF policy.',
    };
  }

  let confirmedOpenRedirect = false;

  if (redirectChain.blocked && ssrfPrecheck.allowed) {
    networkOutcome = 'ssrf_policy_blocked';
    networkOutcomeDetail =
      redirectChain.blockedReason ||
      'A redirect hop attempted to target a blocked internal or private IP address.';
    limitations.push(networkOutcomeDetail);
    addDedupFinding(findings, seenIds, {
      id: 'redirect_ssrf_blocked',
      name: 'Redirect Targeted a Restricted Private/Metadata Address',
      severity: 'critical',
      category: 'Redirect Threat',
      confidence: 'high',
      riskContribution: 45,
      explanation:
        redirectChain.blockedReason ||
        'A redirect hop attempted to send traffic to a blocked loopback or private IP.',
      evidence: `Hops traced before block: ${redirectChain.hops.length} | Blocked reason: ${redirectChain.blockedReason}`,
      whyItMatters:
        'Open redirects targeting internal or metadata endpoints are an active SSRF exploitation technique.',
      recommendedAction: 'Treat this URL as hostile and block access immediately.',
      detectionSource: 'LinkShield Safe Redirect Tracer',
    });
  } else {
    if (
      networkOutcome === 'completed' &&
      redirectChain.outcome &&
      redirectChain.outcome !== 'redirect_inspection_completed'
    ) {
      networkOutcome = redirectChain.outcome;
      networkOutcomeDetail =
        redirectChain.note || 'Redirect inspection could not reach destination.';
      if (redirectChain.note && input.enableRedirectInspection) {
        limitations.push(redirectChain.note);
      }
    }

    // Check if an observed live redirect actually forwarded to a host matching an external redirect param
    const crossDomainHops = redirectChain.hops.filter((h) => h.isCrossDomain);
    if (redirectChain.checked && crossDomainHops.length > 0 && embeddedRedirects.length > 0) {
      const observedHosts = new Set(crossDomainHops.map((h) => h.host.toLowerCase()));
      const matchedParam = embeddedRedirects.find(
        (er) => er.isExternalHost && er.host && observedHosts.has(er.host.toLowerCase())
      );
      if (matchedParam) {
        confirmedOpenRedirect = true;
        matchedParam.classification = 'confirmed_open_redirect';
        // Upgrade existing parameter finding rather than duplicating
        const existingIdx = findings.findIndex((f) => f.id === 'embedded_external_redirect_param');
        if (existingIdx !== -1) {
          findings[existingIdx] = {
            ...findings[existingIdx],
            id: 'confirmed_open_redirect',
            name: 'Confirmed Open Redirect (Verified After Safe Tracing)',
            severity: 'high',
            category: 'Confirmed Open Redirect',
            confidence: 'high',
            riskContribution: 35,
            explanation: `Safe redirect tracing confirmed that parameter "${matchedParam.paramName}" actually caused the server to redirect externally to "${matchedParam.host}".`,
            evidence: redirectChain.hops.map((h) => `[${h.statusCode}] ${h.url}`).join(' -> '),
            detectionSource: 'LinkShield Safe Redirect Tracer',
          };
          seenIds.add('confirmed_open_redirect');
        }
      }
    }

    if (crossDomainHops.length > 0 && !confirmedOpenRedirect) {
      addDedupFinding(findings, seenIds, {
        id: 'cross_domain_redirect',
        name: 'Cross-Domain HTTP Redirect Observed',
        severity: 'low',
        category: 'Redirect Behavior',
        confidence: 'high',
        riskContribution: 12,
        explanation: `URL redirects away from "${parsedInfo.hostname}" to "${crossDomainHops[crossDomainHops.length - 1].host}".`,
        evidence: redirectChain.hops
          .map((h) => `[${h.statusCode}] ${h.url}`)
          .join(' -> '),
        whyItMatters:
          'Legitimate shorteners and marketing trackers redirect across domains, but attackers also chain redirects to hide malicious landing pages.',
        recommendedAction:
          'Verify the final destination domain before entering any credentials.',
        detectionSource: 'LinkShield Safe Redirect Tracer',
      });
    }
    if (redirectChain.loopDetected) {
      limitations.push('Redirect loop detected during live HTTP tracing; tracing halted safely.');
      addDedupFinding(findings, seenIds, {
        id: 'redirect_loop_detected',
        name: 'Redirect Loop Detected During Tracing',
        severity: 'low',
        category: 'Redirect Behavior',
        confidence: 'high',
        riskContribution: 12,
        explanation:
          'Safe redirect tracing detected a repeating URL destination and halted to prevent infinite loops.',
        evidence: redirectChain.hops
          .map((h) => `[${h.statusCode}] ${h.url}`)
          .join(' -> '),
        whyItMatters:
          'Redirect loops indicate server misconfiguration, broken session/cookie handling, or evasive anti-bot routing.',
        recommendedAction:
          'Avoid repeatedly following this link; confirm the target URL directly with the site owner.',
        detectionSource: 'LinkShield Safe Redirect Tracer',
      });
    }
    if (redirectChain.totalRedirects >= 3) {
      addDedupFinding(findings, seenIds, {
        id: 'excessive_redirects',
        name: `Multi-Hop Redirect Chain (${redirectChain.totalRedirects} Redirects)`,
        severity: 'medium',
        category: 'Redirect Behavior',
        confidence: 'high',
        riskContribution: 15,
        explanation: `Tracing observed ${redirectChain.totalRedirects} sequential HTTP redirects.`,
        evidence: redirectChain.hops
          .map((h) => `Step ${h.step} (${h.statusCode}): ${h.host}`)
          .join(' -> '),
        whyItMatters:
          'Multi-hop chains make manual link auditing difficult and can indicate traffic distribution systems.',
        recommendedAction: 'Review every hop in the redirect chain carefully.',
        detectionSource: 'LinkShield Safe Redirect Tracer',
      });
    }
  }

  const finalHost = safeHostnameFromUrl(redirectChain.finalUrl, parsedInfo.hostname);
  const redirectStageStatus: ScanStageResult['status'] =
    redirectChain.blocked
      ? 'warning'
      : redirectChain.redirectStatus === 'skipped_dns_failure' ||
          redirectChain.redirectStatus === 'skipped_reserved_domain' ||
          redirectChain.redirectStatus === 'disabled'
        ? 'skipped'
        : redirectChain.redirectStatus === 'failed'
          ? 'failed'
          : 'completed';

  stages.push(
    makeStage(
      'Inspecting redirects',
      redirectStageStatus,
      redirectChain.blocked
        ? redirectChain.blockedReason || 'Blocked by SSRF policy.'
        : redirectChain.redirectStatus === 'no_redirect_observed'
          ? `No redirect observed after successful inspection (final host ${finalHost}).`
          : redirectChain.redirectStatus === 'redirects_observed'
            ? `Observed ${redirectChain.totalRedirects} redirect(s); final host ${finalHost}.`
            : redirectChain.note || 'Redirect inspection skipped.',
      s5Start,
      s5Iso
    )
  );

  // Stage 6: External threat intelligence
  const s6Start = Date.now();
  const s6Iso = new Date(s6Start).toISOString();
  const threatIntel = await lookupUrlReputation(
    parsedInfo.normalizedUrl,
    input.enableExternalIntel
  );

  for (const ti of threatIntel) {
    if (ti.status === 'malicious') {
      addDedupFinding(findings, seenIds, {
        id: `ti_malicious_${ti.provider}`,
        name: `Confirmed Threat Intelligence Match (${ti.provider})`,
        severity: 'critical',
        category: 'External Reputation',
        confidence: 'high',
        riskContribution: 85,
        explanation: ti.summary,
        evidence: `Provider: ${ti.provider}${ti.categories ? ` | Categories: ${ti.categories.join(', ')}` : ''}`,
        whyItMatters:
          'External threat intelligence feeds have actively flagged this URL as malicious or deceptive.',
        recommendedAction: 'Do not visit this URL and block the domain in web filters.',
        detectionSource: ti.provider,
      });
    } else if (ti.status === 'suspicious') {
      addDedupFinding(findings, seenIds, {
        id: `ti_suspicious_${ti.provider}`,
        name: `Suspicious External Reputation (${ti.provider})`,
        severity: 'high',
        category: 'External Reputation',
        confidence: 'medium',
        riskContribution: 35,
        explanation: ti.summary,
        evidence: `Provider: ${ti.provider}`,
        whyItMatters:
          'One or more threat engines classified this URL as suspicious.',
        recommendedAction: 'Avoid opening this link until verified.',
        detectionSource: ti.provider,
      });
    } else if (
      ti.status === 'error' ||
      ti.status === 'timeout' ||
      ti.status === 'rate_limited' ||
      ti.status === 'auth_failed' ||
      ti.status === 'invalid_response' ||
      (input.enableExternalIntel &&
        (ti.status === 'unavailable' || ti.status === 'missing_api_key'))
    ) {
      limitations.push(`${ti.provider} (${ti.status}): ${ti.summary}`);
    }
  }

  const tiAllSkipped = threatIntel.every((t) => t.status === 'disabled');
  const tiAllUnavailable = threatIntel.every(
    (t) => t.status === 'missing_api_key' || t.status === 'unavailable' || t.status === 'disabled'
  );
  const tiHasError = threatIntel.some((t) =>
    ['error', 'timeout', 'rate_limited', 'auth_failed', 'invalid_response'].includes(t.status)
  );
  const tiHasHit = threatIntel.some((t) => t.status === 'malicious' || t.status === 'suspicious');

  stages.push(
    makeStage(
      'Checking threat intelligence',
      tiAllSkipped
        ? 'skipped'
        : tiAllUnavailable
          ? 'unavailable'
          : tiHasError
            ? 'failed'
            : tiHasHit
              ? 'warning'
              : 'completed',
      threatIntel.map((t) => `${t.provider}: ${t.status}`).join(' · '),
      s6Start,
      s6Iso
    )
  );

  // Stage 7: Consistent score calculation & report preparation
  const s7Start = Date.now();
  const s7Iso = new Date(s7Start).toISOString();

  const evidenceCounts = computeEvidenceCounts(findings, threatIntel);
  const rawContributionSum = findings.reduce(
    (sum, f) => sum + (Number.isFinite(f.riskContribution) ? f.riskContribution : 0),
    0
  );
  const confirmedMalicious = threatIntel.some((t) => t.status === 'malicious');
  // Cap pure structural suspicion below Critical Risk (>= 80) unless confirmed threat intel or verified SSRF redirect attack
  const hasVerifiedCritical =
    confirmedMalicious ||
    findings.some((f) => f.id === 'redirect_ssrf_blocked');
  const cappedScore = hasVerifiedCritical
    ? Math.min(100, Math.max(0, rawContributionSum))
    : Math.min(79, Math.max(0, rawContributionSum));

  const riskLevel = computeUrlRiskLevel(cappedScore, isInconclusive, confirmedMalicious);
  const hasRiskFindings = evidenceCounts.riskContributingFindings > 0;
  const finalAssessment: FinalAssessment = confirmedMalicious
    ? 'Malicious'
    : riskLevel === 'Inconclusive'
      ? 'Inconclusive'
      : hasRiskFindings
        ? 'Suspicious'
        : isInconclusive
          ? 'Inconclusive'
          : 'Clean';

  const uniqueLimitations = Array.from(new Set(limitations));
  const scanStatus: ScanStatus =
    uniqueLimitations.length > 0 || isInconclusive
      ? 'completed_with_limitations'
      : 'completed';

  const scoringNotes: string[] = [];
  if (isReserved && !isReservedLocal) {
    scoringNotes.push(
      `Target hostname "${parsedInfo.hostname}" belongs to a reserved RFC 2606/6761 namespace (${parsedInfo.domainClassificationLabel}). Structural/keyword patterns are preserved for testing and educational clarity, not as evidence of an active malicious website.`
    );
  }
  if (
    findings.some((f) => f.id === 'embedded_external_redirect_param') &&
    !confirmedOpenRedirect
  ) {
    scoringNotes.push(
      'An embedded redirect query parameter was observed, but server-side open-redirect behavior was NOT confirmed.'
    );
  }
  const hasMediumOrHigherInLowBand =
    cappedScore >= 10 &&
    cappedScore < 30 &&
    findings.some((f) => f.severity === 'medium' || f.severity === 'high');
  if (hasMediumOrHigherInLowBand) {
    scoringNotes.push(
      `One or more individual findings carry elevated severity while the composite score (${cappedScore}/100) sits in the Low Risk band (10–29) because total risk weights are summed and contextualized across all checks.`
    );
  }
  if (cappedScore >= 55 && !confirmedMalicious) {
    scoringNotes.push(
      'High composite score reflects accumulated suspicious indicators rather than a confirmed malicious threat-intelligence match.'
    );
  }

  const contextualAssessment = confirmedMalicious
    ? `External threat intelligence confirmed malicious reputation for ${parsedInfo.hostname}.`
    : isReserved && !isReservedLocal
      ? hasRiskFindings
        ? `Reserved documentation/test domain containing structural/keyword patterns (${cappedScore}/100 ${riskLevel}). Live DNS, TLS, and redirect checks were intentionally skipped; these patterns alone do not prove an active phishing site or confirmed open redirect.`
        : `Reserved documentation/test domain (${parsedInfo.domainClassificationLabel}). Non-resolution is expected and does not indicate malicious activity.`
      : hasRiskFindings
        ? `${evidenceCounts.riskContributingFindings} risk-contributing finding(s) produced a composite score of ${cappedScore}/100 (${riskLevel}).${confirmedOpenRedirect ? ' Live redirect tracing confirmed external forwarding.' : ' No confirmed malicious threat-intelligence match was returned.'}`
        : `No risk-contributing indicators were identified across structural, DNS, TLS, redirect, or available reputation checks.`;

  const summary =
    confirmedMalicious
      ? `Confirmed malicious reputation match for ${parsedInfo.hostname} (${riskLevel}, ${cappedScore}/100).`
      : riskLevel === 'Minimal Risk'
        ? `No risk-contributing indicators detected for ${parsedInfo.hostname}${evidenceCounts.informationalFindings > 0 ? ` (${evidenceCounts.informationalFindings} informational note(s) recorded)` : ''}. Note: HTTPS and clean checks do not guarantee trustworthiness.`
        : riskLevel === 'Inconclusive'
          ? `Assessment of ${parsedInfo.hostname} is inconclusive (${isReserved ? parsedInfo.domainClassificationLabel : networkOutcomeDetail}). ${evidenceCounts.informationalFindings} informational observation(s) recorded.`
          : `${evidenceCounts.riskContributingFindings} risk-contributing finding(s) and ${evidenceCounts.informationalFindings} informational observation(s) recorded for ${parsedInfo.hostname} (${riskLevel}, ${cappedScore}/100).${isReserved && !isReservedLocal ? ' Target is a reserved documentation/test domain; findings reflect URL patterns only, not confirmed live malice.' : ' High scores reflect accumulated indicators, not confirmed maliciousness.'}`;

  stages.push(
    makeStage(
      'Preparing report',
      'completed',
      `Assessment: ${finalAssessment} · Risk: ${riskLevel} (${cappedScore}/100) · ${evidenceCounts.riskContributingFindings} risk / ${evidenceCounts.informationalFindings} info finding(s).`,
      s7Start,
      s7Iso
    )
  );

  const urlDetails: UrlAnalysisDetails = {
    submittedUrl: parsedInfo.submittedUrl,
    normalizedUrl: parsedInfo.normalizedUrl,
    protocol: parsedInfo.protocol,
    hostname: parsedInfo.hostname,
    unicodeHostname: parsedInfo.unicodeHostname,
    domain: parsedInfo.domain,
    subdomain: parsedInfo.subdomain,
    publicSuffix: parsedInfo.publicSuffix,
    domainClassification: parsedInfo.domainClassification,
    domainClassificationLabel: parsedInfo.domainClassificationLabel,
    port: parsedInfo.port,
    isUnusualPort: parsedInfo.isUnusualPort,
    path: parsedInfo.path,
    queryParams: parsedInfo.queryParams,
    fragment: parsedInfo.fragment,
    fragmentParams: parsedInfo.fragmentParams,
    urlLength: parsedInfo.urlLength,
    encodedCharCount: parsedInfo.encodedCharCount,
    encodingDepth: parsedInfo.encodingDepth,
    hasDoubleEncoding: parsedInfo.hasDoubleEncoding,
    hasMixedCaseHost: parsedInfo.hasMixedCaseHost,
    hasTrailingDot: parsedInfo.hasTrailingDot,
    hasCredentials: parsedInfo.hasCredentials,
    normalizationNotes: parsedInfo.normalizationNotes,
    isIpLiteral: parsedInfo.isIpLiteral,
    isIdn: parsedInfo.isIdn,
    isShortener: parsedInfo.isShortener,
    networkOutcome,
    networkOutcomeDetail,
    embeddedRedirects,
    domainInfo,
    tlsInfo,
    redirectChain,
    phishingIndicators: heuristicFindings.filter((h) => h.severity !== 'info').map((h) => h.name),
  };

  const record: ScanRecord = {
    id: scanId,
    module: 'url',
    scanStatus,
    limitations: uniqueLimitations.length > 0 ? uniqueLimitations : undefined,
    target: parsedInfo.normalizedUrl,
    targetSecondary: parsedInfo.domain,
    riskLevel,
    finalAssessment,
    riskScore: cappedScore,
    summary,
    createdAt,
    durationMs: Math.max(1, Date.now() - start),
    evidenceCounts,
    engineVersions: {
      linkshield: '2.0.0',
      scoringModel: '2.0.0',
    },
    contextualAssessment,
    scoringNotes: scoringNotes.length > 0 ? scoringNotes : undefined,
    stages,
    findings,
    threatIntel,
    urlDetails,
  };
  record.plainExplanation = buildPlainExplanation(record);
  return record;
}
