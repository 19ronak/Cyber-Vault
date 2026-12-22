import net from 'node:net';
import { parse as parseDomain } from 'tldts';
import { classifyDomainNamespace } from './reservedDomains.ts';
import type {
  EmbeddedRedirectParam,
  FindingConfidence,
  FindingSeverity,
} from '../../../src/types/security.ts';
import type { ParsedUrlComponents } from './urlParser.ts';

export interface PhishingFindingCandidate {
  id: string;
  name: string;
  severity: FindingSeverity;
  category: string;
  confidence: FindingConfidence;
  explanation: string;
  evidence: string;
  whyItMatters: string;
  recommendedAction: string;
  scoreDelta: number;
}

const PROTECTED_BRANDS = [
  'microsoft', 'paypal', 'google', 'apple', 'amazon', 'netflix', 'facebook',
  'instagram', 'linkedin', 'github', 'dropbox', 'chase', 'wellsfargo',
  'bankofamerica', 'citibank', 'coinbase', 'binance', 'okta', 'docusign',
  'office365', 'outlook', 'icloud', 'stripe', 'adobe',
];

const KEYWORD_GROUPS = {
  authAction: ['login', 'signin', 'sign-in', 'log-in', 'auth', 'authenticate', 'password', 'reset', 'recovery', 'unlock', 'mfa', 'sso', 'webscr'],
  verification: ['verify', 'verification', 'confirm', 'validate', 'revalidate'],
  accountTarget: ['account', 'profile', 'wallet', 'portal', 'secure', 'security'],
  financial: ['billing', 'payment', 'invoice', 'bank', 'banking', 'card', 'refund'],
  rewards: ['prize', 'reward', 'rewards', 'claim', 'bonus', 'gift', 'winner', 'lottery'],
  pressureThreat: ['suspended', 'suspension', 'unusual', 'activity', 'locked', 'expired', 'urgent', 'update', 'alert'],
} as const;

const ELEVATED_RISK_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'loan',
  'work', 'support', 'icu', 'buzz', 'rest', 'cam', 'monster',
]);

const REDIRECT_PARAM_KEYS = new Set([
  'redirect',
  'redirect_uri',
  'redirect_url',
  'redirecturl',
  'return',
  'returnurl',
  'return_url',
  'returnto',
  'return_to',
  'next',
  'continue',
  'dest',
  'destination',
  'target',
  'callback',
  'callback_url',
  'url',
  'goto',
  'redir',
  'forward',
  'relay',
  'out',
  'u',
  'r',
]);

const DANGEROUS_REDIRECT_SCHEMES = new Set([
  'javascript:',
  'data:',
  'vbscript:',
  'file:',
]);

function safeDecodeWithDepth(raw: string, maxPasses = 4): { decoded: string; depth: number } {
  let current = raw;
  let depth = 0;
  for (let i = 0; i < maxPasses; i++) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      depth++;
      current = next;
    } catch {
      break;
    }
  }
  return { decoded: current, depth };
}

function tokenizeUrlText(value: string): string[] {
  return value
    .toLowerCase()
    .split(/[^a-z0-9-]+/)
    .flatMap((t) => {
      if (!t) return [];
      const parts = t.split('-').filter(Boolean);
      return parts.length > 1 ? [t, ...parts] : [t];
    })
    .filter((t) => t.length >= 2);
}

function extractNestedRedirectChain(initialUrl: URL, maxDepth = 4): string[] {
  const chain: string[] = [];
  let current: URL | null = initialUrl;
  for (let depth = 0; depth < maxDepth && current; depth++) {
    let nextFound: string | null = null;
    for (const [k, v] of current.searchParams.entries()) {
      if (!REDIRECT_PARAM_KEYS.has(k.toLowerCase()) || !v.trim()) continue;
      const { decoded } = safeDecodeWithDepth(v.trim(), 3);
      if (/^(https?:\/\/|\/\/)/i.test(decoded)) {
        nextFound = decoded;
        chain.push(`${k} -> ${decoded.slice(0, 220)}`);
        break;
      }
    }
    if (!nextFound) break;
    try {
      const candidate = nextFound.startsWith('//') ? `${current.protocol}${nextFound}` : nextFound;
      current = new URL(candidate);
    } catch {
      break;
    }
  }
  return chain;
}

export function analyzeEmbeddedRedirects(
  urlInfo: ParsedUrlComponents
): EmbeddedRedirectParam[] {
  const results: EmbeddedRedirectParam[] = [];
  const sourceHost = urlInfo.hostname.toLowerCase();
  const sourceDomain = urlInfo.domain.toLowerCase();

  const candidateParams = [
    ...urlInfo.queryParams.map((p) => ({ ...p, inFragment: false })),
    ...urlInfo.fragmentParams.map((p) => ({ ...p, inFragment: true })),
  ];

  for (const param of candidateParams) {
    const keyLower = param.key.toLowerCase();
    const trimmedRaw = (param.value || '').trim();
    if (!trimmedRaw) continue;

    const { decoded, depth } = safeDecodeWithDepth(trimmedRaw, 4);
    // URLSearchParams already decodes one percent-encoding layer on query values,
    // so any remaining decode pass (depth >= 1) indicates double/multi-layer encoding.
    const effectiveDepth = param.inFragment ? depth : depth > 0 ? depth + 1 : 0;
    const decodedTrimmed = decoded.trim();
    const looksLikeUrl = /^(https?:\/\/|\/\/|javascript:|data:|vbscript:|file:)/i.test(
      decodedTrimmed
    );

    if (!REDIRECT_PARAM_KEYS.has(keyLower) && !looksLikeUrl) {
      continue;
    }

    const suspiciousReasons: string[] = [];
    let protocol = '';
    let host = '';
    let isExternalHost = false;
    let isReservedDestination = false;
    let isIpLiteral = false;
    let isDangerousScheme = false;
    let nestedChain: string[] | undefined;

    const lowerDecoded = decodedTrimmed.toLowerCase();
    for (const scheme of DANGEROUS_REDIRECT_SCHEMES) {
      if (lowerDecoded.startsWith(scheme)) {
        isDangerousScheme = true;
        protocol = scheme;
        suspiciousReasons.push(`Uses dangerous embedded scheme "${scheme}"`);
        break;
      }
    }

    if (!isDangerousScheme) {
      try {
        if (/^(https?:\/\/|\/\/)/i.test(decodedTrimmed)) {
          const candidateStr = decodedTrimmed.startsWith('//')
            ? `${urlInfo.protocol}${decodedTrimmed}`
            : decodedTrimmed;
          const target = new URL(candidateStr);
          protocol = target.protocol;
          host = target.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
          isIpLiteral = net.isIP(host) !== 0;

          const destNs = classifyDomainNamespace(host, isIpLiteral);
          isReservedDestination = destNs.isReserved;
          const destDomain = isIpLiteral ? host : parseDomain(host).domain || host;

          if (
            host &&
            host !== sourceHost &&
            destDomain !== sourceDomain &&
            !host.endsWith(`.${sourceDomain}`)
          ) {
            isExternalHost = true;
            suspiciousReasons.push(
              isReservedDestination
                ? `Parameter points to reserved domain "${host}" (${destNs.label})`
                : `Parameter specifies external destination host "${host}" outside "${sourceDomain || sourceHost}"`
            );
          }

          if (effectiveDepth >= 2) {
            suspiciousReasons.push(`Nested percent-encoding detected (decode depth ${effectiveDepth})`);
          }
          if (param.inFragment) {
            suspiciousReasons.push('Redirect-style parameter embedded inside URL fragment (#...)');
          }
          if (isIpLiteral) {
            suspiciousReasons.push(`Embedded target points to raw IP address "${host}"`);
          }
          if (target.username || target.password) {
            suspiciousReasons.push('Embedded target contains authority credentials ("@")');
          }

          const nested = extractNestedRedirectChain(target);
          if (nested.length > 0) {
            nestedChain = nested;
            suspiciousReasons.push(`Nested redirect chain detected (${nested.length + 1} levels deep)`);
          }

          const targetTokens = new Set(tokenizeUrlText(`${target.pathname} ${target.search}`));
          const hasTargetAuth = KEYWORD_GROUPS.authAction.some((kw) => targetTokens.has(kw));
          const hasTargetThreat = KEYWORD_GROUPS.pressureThreat.some((kw) => targetTokens.has(kw));
          if (hasTargetAuth && hasTargetThreat) {
            suspiciousReasons.push('Embedded destination combines authentication and threat/urgency terms');
          } else if (hasTargetAuth && !isReservedDestination) {
            suspiciousReasons.push('Embedded destination references an authentication path');
          }
        } else if (decodedTrimmed.startsWith('/')) {
          protocol = 'relative';
          host = sourceHost;
        }
      } catch {
        // Ignore unparseable non-URL values
      }
    }

    if (protocol || isDangerousScheme || REDIRECT_PARAM_KEYS.has(keyLower)) {
      const classification: EmbeddedRedirectParam['classification'] =
        isExternalHost || isIpLiteral || isDangerousScheme
          ? (nestedChain && nestedChain.length > 0) ||
            effectiveDepth >= 2 ||
            param.inFragment ||
            isDangerousScheme
            ? 'potential_open_redirect'
            : 'external_redirect_parameter'
          : undefined;

      results.push({
        paramName: param.inFragment ? `#${param.key}` : param.key,
        rawValue: trimmedRaw.slice(0, 260),
        decodedUrl: decodedTrimmed.slice(0, 320),
        nestedChain,
        encodingDepth: effectiveDepth,
        host,
        protocol,
        isExternalHost,
        isReservedDestination,
        isIpLiteral,
        isDangerousScheme,
        classification,
        suspiciousReasons,
      });
    }
  }

  return results;
}

function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[a.length][b.length];
}

function normalizeHomoglyphs(input: string): string {
  return input
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export function detectPhishingIndicators(
  urlInfo: ParsedUrlComponents,
  embeddedRedirects: EmbeddedRedirectParam[] = []
): PhishingFindingCandidate[] {
  const findings: PhishingFindingCandidate[] = [];
  const sld = urlInfo.domain.split('.')[0] || '';
  const subLower = urlInfo.subdomain.toLowerCase();

  // Tokenize ONLY the primary URL (excluding raw redirect target query values so redirect tokens aren't double-counted!)
  const nonRedirectQueryText = urlInfo.queryParams
    .filter((p) => !REDIRECT_PARAM_KEYS.has(p.key.toLowerCase()))
    .map((p) => `${p.key} ${p.value}`)
    .join(' ');
  const primaryTokens = new Set(
    tokenizeUrlText(`${urlInfo.subdomain} ${urlInfo.path} ${nonRedirectQueryText}`)
  );

  let hasBrandSignal = false;
  let hasStructuralRisk = false;

  // 1. Embedded credentials in URL (@ trick)
  if (urlInfo.hasCredentials) {
    hasStructuralRisk = true;
    findings.push({
      id: 'url_embedded_credentials',
      name: 'Embedded Username/Password in URL Authority',
      severity: 'high',
      category: 'Deceptive URL Structure',
      confidence: 'high',
      explanation:
        'The URL contains userinfo credentials before an "@" symbol in the authority section.',
      evidence: `URL: ${urlInfo.normalizedUrl}`,
      whyItMatters:
        'Attackers use "https://trusted-brand.com@malicious-host.tld" so users see the trusted string before "@", while browsers actually connect to the host after "@".',
      recommendedAction:
        'Do not follow URLs containing embedded "@" credentials; verify the true destination domain after "@".',
      scoreDelta: 40,
    });
  }

  // 2. Embedded redirect parameters (accurate 3-tier classification; NEVER claims confirmed redirect here)
  const dangerousEmbedded = embeddedRedirects.filter((e) => e.isDangerousScheme);
  const externalEmbedded = embeddedRedirects.filter(
    (e) => e.isExternalHost || e.isIpLiteral
  );
  if (dangerousEmbedded.length > 0) {
    hasStructuralRisk = true;
    findings.push({
      id: 'embedded_dangerous_redirect_scheme',
      name: 'Dangerous Script/Data URI Inside Redirect Parameter',
      severity: 'high',
      category: 'Redirect Parameter Vector',
      confidence: 'high',
      explanation: `Parameter "${dangerousEmbedded[0].paramName}" contains a "${dangerousEmbedded[0].protocol}" target.`,
      evidence: `${dangerousEmbedded[0].paramName}=${dangerousEmbedded[0].decodedUrl}`,
      whyItMatters:
        'Redirect parameters carrying javascript: or data: URIs are frequently used for cross-site scripting and credential theft.',
      recommendedAction:
        'Do not open this link; report the malformed redirect parameter to the site owner.',
      scoreDelta: 45,
    });
  } else if (externalEmbedded.length > 0) {
    const first = externalEmbedded[0];
    const hasNested = Boolean(first.nestedChain && first.nestedChain.length > 0);
    const hasDoubleEnc = (first.encodingDepth ?? 0) >= 2;
    const onlyReservedTarget = Boolean(
      first.isReservedDestination && !first.isIpLiteral && !hasNested && !hasDoubleEnc
    );

    const isPotentialOpenRedirect = hasNested || hasDoubleEnc || first.isIpLiteral;
    const findingName = isPotentialOpenRedirect
      ? 'Potential Open-Redirect Behaviour Detected'
      : 'External Redirect Parameter Detected';

    // Score proportionately without inflating harmless reserved-domain test parameters
    const scoreDelta = first.isIpLiteral
      ? 30
      : hasNested
        ? 25
        : hasDoubleEnc
          ? 22
          : onlyReservedTarget
            ? 10
            : 18;

    findings.push({
      id: 'embedded_external_redirect_param',
      name: findingName,
      severity: first.isIpLiteral ? 'high' : onlyReservedTarget ? 'low' : 'medium',
      category: isPotentialOpenRedirect
        ? 'Potential Open Redirect'
        : 'External Redirect Parameter',
      confidence: isPotentialOpenRedirect ? 'medium' : 'high',
      explanation: onlyReservedTarget
        ? `Parameter "${first.paramName}" specifies a reserved documentation/test domain ("${first.host}"). Presence of a redirect parameter alone does not prove the server actually performs an open redirect.`
        : hasNested
          ? `Parameter "${first.paramName}" contains nested redirect destination(s) targeting "${first.host}". Actual server redirect behaviour has not yet been confirmed.`
          : `Parameter "${first.paramName}" encodes an external destination ("${first.host}"). This does not prove the host actually redirects without live verification.`,
      evidence: `${first.paramName} -> ${first.decodedUrl}${first.nestedChain?.length ? ` | Nested: ${first.nestedChain.join(' -> ')}` : ''}`,
      whyItMatters:
        'Attack campaigns sometimes abuse unvalidated redirect parameters to forward users to external landing pages. However, OAuth callbacks, SSO flows, and documentation links also pass redirect parameters legitimately.',
      recommendedAction:
        'Confirm the destination domain is expected before following this link. Enable safe redirect tracing to verify whether the host actually forwards.',
      scoreDelta,
    });
  }

  // 3. Direct IP-literal host
  if (urlInfo.isIpLiteral) {
    hasStructuralRisk = true;
    findings.push({
      id: 'ip_literal_host',
      name: 'Direct IP Address Host Instead of Domain Name',
      severity: 'medium',
      category: 'Suspicious Hosting',
      confidence: 'high',
      explanation:
        'The URL points directly to a raw IP address rather than a registered domain name.',
      evidence: `Host IP: ${urlInfo.hostname}`,
      whyItMatters:
        'Legitimate public services rarely serve user-facing login or payment workflows from raw IP addresses, whereas transient phishing kits and malware C2 nodes frequently do.',
      recommendedAction:
        'Confirm whether this IP belongs to an authorized internal or vendor service before interacting with it.',
      scoreDelta: 30,
    });
  }

  // 4. Unusual / non-standard TCP port
  if (urlInfo.isUnusualPort) {
    findings.push({
      id: 'unusual_port',
      name: `Non-Standard Web Port (:${urlInfo.port})`,
      severity: 'low',
      category: 'URL Structure',
      confidence: 'medium',
      explanation: `The URL specifies non-standard port :${urlInfo.port} instead of standard HTTP/HTTPS ports (80/443).`,
      evidence: `Host: ${urlInfo.hostname}:${urlInfo.port}`,
      whyItMatters:
        'While developer tools and admin consoles legitimately use alternate ports, unsolicited phishing and staging payloads also run on non-standard ports.',
      recommendedAction:
        'Confirm whether this service intentionally exposes an alternate port before connecting.',
      scoreDelta: 10,
    });
  }

  // 5. Internationalized / Punycode homograph indicator
  if (urlInfo.isIdn) {
    hasStructuralRisk = true;
    const hasMixedNonAscii = /[^\x00-\x7f]/.test(urlInfo.unicodeHostname);
    findings.push({
      id: 'idn_homograph',
      name: 'Internationalized Domain Name (IDN / Punycode)',
      severity: hasMixedNonAscii ? 'medium' : 'low',
      category: 'Homograph Risk',
      confidence: hasMixedNonAscii ? 'high' : 'medium',
      explanation: `Hostname uses Punycode/IDN encoding (${urlInfo.hostname} -> ${urlInfo.unicodeHostname}).`,
      evidence: `ASCII Punycode: ${urlInfo.hostname} | Rendered Unicode: ${urlInfo.unicodeHostname}`,
      whyItMatters:
        'IDN homograph attacks substitute visually similar Cyrillic, Greek, or accented characters for Latin letters to impersonate trusted brands.',
      recommendedAction:
        'Inspect the Punycode representation carefully and confirm the domain matches the expected organization.',
      scoreDelta: hasMixedNonAscii ? 25 : 15,
    });
  }

  // 6. Brand impersonation / typosquatting in domain or subdomain (skip reserved documentation domains)
  if (!urlInfo.isIpLiteral && !urlInfo.isReservedDomain) {
    const deobfuscatedSld = normalizeHomoglyphs(sld);
    for (const brand of PROTECTED_BRANDS) {
      if (subLower.includes(brand) && !sld.includes(brand)) {
        hasBrandSignal = true;
        findings.push({
          id: `brand_subdomain_${brand}`,
          name: `Possible Brand Impersonation in Subdomain ("${brand}")`,
          severity: 'high',
          category: 'Brand Impersonation',
          confidence: 'high',
          explanation: `The subdomain references "${brand}", while the actual registrable domain is "${urlInfo.domain}".`,
          evidence: `Subdomain: ${urlInfo.subdomain} | Actual Domain: ${urlInfo.domain}`,
          whyItMatters:
            'Phishing pages frequently embed trusted brand names in subdomains (e.g., microsoft.login.example.tld) to trick users into believing they are on an official domain.',
          recommendedAction:
            'Verify the registrable domain directly before entering credentials or downloading files.',
          scoreDelta: 45,
        });
        break;
      }

      if (
        sld !== brand &&
        (deobfuscatedSld === brand ||
          (sld.length >= 5 && levenshtein(sld, brand) === 1))
      ) {
        hasBrandSignal = true;
        findings.push({
          id: `typosquat_${brand}`,
          name: `Lookalike / Typosquatted Domain Pattern ("${brand}")`,
          severity: 'high',
          category: 'Lookalike Domain',
          confidence: 'high',
          explanation: `Registrable domain "${urlInfo.domain}" closely mimics "${brand}" via character substitution or single-character edit.`,
          evidence: `Domain: ${urlInfo.domain} (Normalized lookalike: ${deobfuscatedSld})`,
          whyItMatters:
            'Typosquatted and homoglyph domains are a primary vector for credential harvesting and spoofed login portals.',
          recommendedAction:
            'Navigate directly to the verified official domain instead of clicking this link.',
          scoreDelta: 45,
        });
        break;
      }

      if (sld !== brand && sld.includes(brand) && sld.includes('-')) {
        hasBrandSignal = true;
        findings.push({
          id: `brand_hyphen_${brand}`,
          name: `Compound Brand Domain Pattern ("${urlInfo.domain}")`,
          severity: 'medium',
          category: 'Brand Impersonation',
          confidence: 'medium',
          explanation: `The domain "${urlInfo.domain}" combines the brand token "${brand}" with additional hyphenated terms.`,
          evidence: `Domain: ${urlInfo.domain}`,
          whyItMatters:
            'Official services rarely host primary authentication on hyphenated lookalike domains containing their brand name.',
          recommendedAction:
            'Confirm domain ownership through official company communications before proceeding.',
          scoreDelta: 30,
        });
        break;
      }
    }
  } else if (!urlInfo.isIpLiteral && urlInfo.isReservedDomain && subLower) {
    // Still note brand impersonation pattern if someone explicitly embeds a brand subdomain on example.com
    for (const brand of PROTECTED_BRANDS) {
      if (subLower.includes(brand)) {
        findings.push({
          id: `reserved_brand_pattern_${brand}`,
          name: `Brand Subdomain Pattern on Reserved Domain ("${brand}")`,
          severity: 'info',
          category: 'Structural Observation',
          confidence: 'low',
          explanation: `Subdomain references "${brand}" on reserved domain "${urlInfo.domain}". Because this domain is reserved for documentation/testing, no live phishing risk is assigned.`,
          evidence: `Subdomain: ${urlInfo.subdomain} | Reserved Domain: ${urlInfo.domain}`,
          whyItMatters:
            'This pattern resembles subdomain spoofing if it were used on a public domain, though it cannot host a live website on a reserved namespace.',
          recommendedAction: 'Treat as a test or documentation example.',
          scoreDelta: 0,
        });
        break;
      }
    }
  }

  // 7. URL shortener
  if (urlInfo.isShortener) {
    hasStructuralRisk = true;
    findings.push({
      id: 'url_shortener',
      name: 'URL Shortener Obscures True Destination',
      severity: 'low',
      category: 'Obfuscated Destination',
      confidence: 'high',
      explanation: `Domain "${urlInfo.domain}" is a link-shortening service that conceals the final target URL.`,
      evidence: `Shortener domain: ${urlInfo.domain} | Full path: ${urlInfo.path}`,
      whyItMatters:
        'Shortened links hide the true destination host until an HTTP redirect occurs, making manual inspection impossible without tracing.',
      recommendedAction:
        'Review the resolved redirect chain before visiting a shortened link.',
      scoreDelta: 15,
    });
  }

  // 8. Excessive subdomains
  const subdomainParts = urlInfo.subdomain
    ? urlInfo.subdomain.split('.').filter(Boolean)
    : [];
  if (subdomainParts.length >= 3) {
    hasStructuralRisk = true;
    findings.push({
      id: 'excessive_subdomains',
      name: 'Excessive Subdomain Nesting',
      severity: 'medium',
      category: 'Deceptive URL Structure',
      confidence: 'medium',
      explanation: `Hostname contains ${subdomainParts.length} subdomain levels before the registrable domain.`,
      evidence: `Hostname: ${urlInfo.hostname} (Subdomains: ${urlInfo.subdomain})`,
      whyItMatters:
        'Deeply nested subdomains push the real registrable domain out of view on mobile screens and browser address bars.',
      recommendedAction: 'Check the rightmost registrable domain carefully.',
      scoreDelta: 18,
    });
  }

  // 9. Elevated-risk TLD (skip reserved namespaces)
  const isRiskyTld = Boolean(
    !urlInfo.isReservedDomain &&
      urlInfo.publicSuffix &&
      ELEVATED_RISK_TLDS.has(urlInfo.publicSuffix.toLowerCase())
  );
  if (isRiskyTld) {
    findings.push({
      id: 'elevated_risk_tld',
      name: `Elevated-Abuse Top-Level Domain (.${urlInfo.publicSuffix})`,
      severity: 'low',
      category: 'Domain Reputation Signal',
      confidence: 'low',
      explanation: `The URL uses the ".${urlInfo.publicSuffix}" top-level domain, which experiences higher rates of disposable phishing registrations.`,
      evidence: `Domain: ${urlInfo.domain} (.${urlInfo.publicSuffix})`,
      whyItMatters:
        'Low-cost or newly popular TLDs are disproportionately used in short-lived phishing campaigns, though legitimate sites also use them.',
      recommendedAction:
        'Corroborate domain age and TLS certificate ownership before trusting.',
      scoreDelta: 10,
    });
  }

  // 10. Contextual suspicious keyword combination detection (word-boundary tokens, semantic groups)
  const authHits = KEYWORD_GROUPS.authAction.filter((kw) => primaryTokens.has(kw));
  const verifyHits = KEYWORD_GROUPS.verification.filter((kw) => primaryTokens.has(kw));
  const accountHits = KEYWORD_GROUPS.accountTarget.filter((kw) => primaryTokens.has(kw));
  const financialHits = KEYWORD_GROUPS.financial.filter((kw) => primaryTokens.has(kw));
  const rewardHits = KEYWORD_GROUPS.rewards.filter((kw) => primaryTokens.has(kw));
  const pressureHits = KEYWORD_GROUPS.pressureThreat.filter((kw) => primaryTokens.has(kw));

  const activeGroups = [
    authHits.length > 0 ? 'auth' : '',
    verifyHits.length > 0 ? 'verification' : '',
    accountHits.length > 0 ? 'account' : '',
    financialHits.length > 0 ? 'financial' : '',
    rewardHits.length > 0 ? 'rewards' : '',
    pressureHits.length > 0 ? 'pressure' : '',
  ].filter(Boolean);

  const uniqueMatchedTokens = Array.from(
    new Set([...authHits, ...verifyHits, ...accountHits, ...financialHits, ...rewardHits, ...pressureHits])
  ).slice(0, 8);

  const isDeceptiveCombo =
    (activeGroups.length >= 3) ||
    (pressureHits.length > 0 && (authHits.length > 0 || verifyHits.length > 0 || financialHits.length > 0 || rewardHits.length > 0)) ||
    (verifyHits.length > 0 && (financialHits.length > 0 || rewardHits.length > 0)) ||
    (activeGroups.length >= 2 && (hasBrandSignal || hasStructuralRisk || isRiskyTld || urlInfo.protocol === 'http:'));

  const isOrdinaryLoginPath =
    !isDeceptiveCombo &&
    !hasBrandSignal &&
    !hasStructuralRisk &&
    !isRiskyTld &&
    urlInfo.protocol === 'https:' &&
    (authHits.length > 0 || accountHits.length > 0) &&
    pressureHits.length === 0 &&
    financialHits.length === 0;

  if (isDeceptiveCombo && uniqueMatchedTokens.length >= 2) {
    // Reduce weight if brand/subdomain signal already captures primary risk to prevent double-counting
    const hasHighWeightCombo = activeGroups.length >= 3 || (pressureHits.length > 0 && authHits.length > 0);
    const baseDelta = hasHighWeightCombo ? 22 : 14;
    const adjustedDelta = hasBrandSignal ? Math.min(baseDelta, 12) : baseDelta;
    findings.push({
      id: 'phishing_keywords',
      name: 'Suspicious Credential / Verification Keyword Combination',
      severity: hasHighWeightCombo && !urlInfo.isReservedDomain ? 'medium' : 'low',
      category: 'Contextual Keyword Analysis',
      confidence: hasHighWeightCombo ? 'medium' : 'low',
      explanation: `The URL combines tokens across ${activeGroups.length} distinct semantic categories (${activeGroups.join(', ')}), which goes beyond a routine login path.`,
      evidence: `Matched tokens: ${uniqueMatchedTokens.join(', ')}`,
      whyItMatters:
        'Phishing URLs routinely stack account, verification, billing, and urgency terms together to imitate security notifications. Ordinary login URLs (e.g., https://service.com/login) typically do not combine these signals.',
      recommendedAction:
        'Verify the registrable domain independently before entering credentials or payment details.',
      scoreDelta: urlInfo.isReservedDomain ? Math.min(adjustedDelta, 8) : adjustedDelta,
    });
  } else if (isOrdinaryLoginPath && uniqueMatchedTokens.length >= 1) {
    findings.push({
      id: 'routine_auth_path_info',
      name: 'Routine Authentication Path Observed',
      severity: 'info',
      category: 'Contextual Observation',
      confidence: 'high',
      explanation:
        'The URL contains ordinary authentication wording over HTTPS without deceptive brand spoofing, urgency cues, or stacked credential-lure patterns.',
      evidence: `Matched token(s): ${uniqueMatchedTokens.join(', ')}`,
      whyItMatters:
        'The presence of "login" or "account" alone is normal on legitimate services and is recorded as informational only—not as phishing risk.',
      recommendedAction: 'Verify you intended to visit this domain before signing in.',
      scoreDelta: 0,
    });
  }

  // 11. Double encoding or excessive length (exclude normal single-pass redirect encoding already scored above!)
  const alreadyFlaggedRedirectEncoding =
    externalEmbedded.length > 0 && (externalEmbedded[0].encodingDepth ?? 0) >= 2;

  if (urlInfo.hasDoubleEncoding && !alreadyFlaggedRedirectEncoding) {
    findings.push({
      id: 'double_percent_encoding',
      name: 'Double / Nested Percent-Encoding Detected',
      severity: 'low',
      category: 'Obfuscated Destination',
      confidence: 'medium',
      explanation: `The URL contains multi-layer percent-encoding (decode depth ${urlInfo.encodingDepth}).`,
      evidence: `Encoded sequences: ${urlInfo.encodedCharCount} | Decode depth: ${urlInfo.encodingDepth}`,
      whyItMatters:
        'Nested encoding is sometimes used to bypass naive URL filters or obscure embedded destinations.',
      recommendedAction: 'Inspect the decoded query parameters before opening this link.',
      scoreDelta: 12,
    });
  } else if (urlInfo.urlLength > 240) {
    findings.push({
      id: 'obfuscated_long_url',
      name: 'Unusually Long URL',
      severity: 'low',
      category: 'Obfuscated Destination',
      confidence: 'low',
      explanation: `URL is ${urlInfo.urlLength} characters long, which can make visual inspection difficult.`,
      evidence: `Length: ${urlInfo.urlLength} chars | Encoded sequences: ${urlInfo.encodedCharCount}`,
      whyItMatters:
        'Very long URLs can conceal parameters or target hosts past the visible portion of address bars and email clients.',
      recommendedAction: 'Review the full URL and query parameters before clicking.',
      scoreDelta: 8,
    });
  }

  return findings;
}
