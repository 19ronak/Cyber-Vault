import { parseAndValidateSubmittedUrl } from '../urlScanner/urlParser.ts';
import {
  analyzeEmbeddedRedirects,
  detectPhishingIndicators,
} from '../urlScanner/phishingDetector.ts';
import { lookupUrlReputation } from '../threatIntelligence/provider.ts';
import { computeRiskLevelFromScore } from '../scoring.ts';
import type { FileContentExtraction } from './contentExtractor.ts';
import type {
  ContentIndicator,
  ExtractedContentUrl,
  FileContentAnalysis,
  FinalAssessment,
  MitigatingContext,
} from '../../../src/types/security.ts';

function buildSafeSnippet(text: string, term: string, maxLen = 180): string {
  const lower = text.toLowerCase();
  const idx = lower.indexOf(term.toLowerCase());
  if (idx === -1) return text.slice(0, maxLen).replace(/\s+/g, ' ').trim();
  const start = Math.max(0, idx - 48);
  const end = Math.min(text.length, idx + term.length + 96);
  const prefix = start > 0 ? '...' : '';
  const suffix = end < text.length ? '...' : '';
  return `${prefix}${text.slice(start, end).replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim()}${suffix}`;
}

function findSourceLocation(text: string, term: string): string | undefined {
  const lowerTerm = term.toLowerCase();
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].toLowerCase().includes(lowerTerm)) {
      return `Line ${i + 1}`;
    }
  }
  return undefined;
}

function matchPhrases(textLower: string, phrases: string[]): string[] {
  const hits: string[] = [];
  for (const p of phrases) {
    if (textLower.includes(p.toLowerCase())) {
      hits.push(p);
    }
  }
  return hits;
}

const URGENCY_TERMS = [
  'urgent',
  'immediately',
  'within 24 hours',
  'within 48 hours',
  'within 12 hours',
  'final notice',
  'final warning',
  'last chance',
  'act now',
  'action required',
  'immediate action',
  'expires today',
  'expire soon',
  'avoid suspension',
  'will be suspended',
  'will be locked',
  'permanently suspended',
  'account closed',
  'account terminated',
  'legal action',
  'overdue payment',
];

const ACCOUNT_THREAT_TERMS = [
  'your account will be suspended',
  'account has been suspended',
  'account will be locked',
  'account has been compromised',
  'account has been restricted',
  'account disabled',
  'unusual sign-in',
  'unusual activity',
  'unauthorized access',
  'unauthorized login',
  'failed delivery attempt',
  'mailbox full',
  'storage quota exceeded',
  'security alert',
];

const CREDENTIAL_TERMS = [
  'enter your password',
  'confirm your password',
  'verify your password',
  'reset your password',
  'update your password',
  'provide your login',
  'login credentials',
  'username and password',
  'sign in to verify',
  'sign in below',
  'log in to confirm',
  'log in immediately',
  're-enter your credentials',
  'one-time password',
  'verification code',
  '2fa code',
  'security code',
  'secret phrase',
  'seed phrase',
  'recovery phrase',
  'private key',
];

const VERIFICATION_LURE_TERMS = [
  'verify your account',
  'verify your identity',
  'confirm your identity',
  'validate your account',
  'update your account',
  'confirm your details',
  'verify now',
  'click here to verify',
  'click the link below',
  'follow the link below',
  'click below to',
  'open the link',
  'visit the portal',
];

const FINANCIAL_TERMS = [
  'bank account',
  'credit card',
  'debit card',
  'card number',
  'cvv',
  'routing number',
  'iban',
  'swift code',
  'wire transfer',
  'gift card',
  'bitcoin',
  'crypto wallet',
  'cryptocurrency',
  'send payment',
  'processing fee',
  'transfer fee',
  'release your funds',
  'tax refund',
  'unclaimed refund',
  'invoice overdue',
  'payment declined',
  'billing information',
  'social security number',
  'ssn',
  'pan number',
  'aadhaar',
  'atm pin',
  'bank pin',
];

const SPAM_SCAM_TERMS = [
  'you have won',
  'congratulations! you won',
  'congratulations, you',
  'winner of',
  'lottery',
  'sweepstakes',
  'claim your prize',
  'claim your reward',
  'cash prize',
  'free gift',
  'free money',
  '100% free',
  'guaranteed return',
  'double your money',
  'risk-free investment',
  'selected as a winner',
  'claim now',
  'work from home and earn',
  'dear beneficiary',
  'inheritance fund',
  'nigerian prince',
];

const CONFIDENTIAL_REQUEST_TERMS = [
  'send us your',
  'reply with your',
  'submit your',
  'share your',
  'provide your',
  'enter your',
  'fill out the form',
  'confirm your',
];

const DECEPTIVE_SENDER_TERMS = [
  'it helpdesk',
  'security department',
  'support team notice',
  'billing department',
  'official notice',
  'dear valued customer',
  'dear customer',
  'dear user',
  'dear account holder',
  'do not reply',
  'automated security message',
];

const INSTRUCTION_LURE_TERMS = [
  'enable macros',
  'enable content',
  'enable editing',
  'disable antivirus',
  'turn off windows defender',
  'run as administrator',
  'click enable',
  'allow active content',
  'copy and paste into powershell',
  'press win+r',
  'win + r',
];

const MITIGATING_CONTEXT_RULES: Array<{
  type: MitigatingContext['type'];
  label: string;
  phrases: string[];
  explanation: string;
}> = [
  {
    type: 'security_awareness_training',
    label: 'Security Awareness Training Context',
    phrases: [
      'security awareness training',
      'phishing awareness training',
      'tabletop exercise',
      'awareness exercise',
      'how to spot phishing',
      'recognizing phishing',
      'red flags to look for',
      'training material',
    ],
    explanation:
      'Document contains wording indicating security awareness or employee training material. Suspicious indicators are preserved for transparency but should be evaluated in that context.',
  },
  {
    type: 'educational_cybersecurity',
    label: 'Educational Cybersecurity Document',
    phrases: [
      'educational purposes only',
      'for educational purposes',
      'cybersecurity course',
      'research paper',
      'lecture notes',
      'study guide',
      'classroom example',
      'incident response playbook',
    ],
    explanation:
      'Document includes explicit educational or instructional cybersecurity context. Quoted phishing or attack terms may be illustrative rather than live lures.',
  },
  {
    type: 'simulated_phishing_sample',
    label: 'Simulated Phishing Test Sample',
    phrases: [
      'simulated phishing',
      'phishing simulation',
      'phishing test sample',
      'authorized phishing test',
      'sample phishing email',
      'example phishing message',
      'not a real phishing',
    ],
    explanation:
      'Text explicitly identifies itself as a simulated or sample phishing message. Indicators remain flagged because real attackers can also add fake disclaimers.',
  },
  {
    type: 'fictional_test_document',
    label: 'Fictional or Synthetic Test Fixture',
    phrases: [
      'fictional example',
      'fictional test',
      'this is a test document',
      'for testing purposes only',
      'test fixture',
      'mock phishing',
      'dummy content',
      'disclaimer:',
    ],
    explanation:
      'Document carries a fictional, test-fixture, or disclaimer statement. Actual indicators are still reported without suppression.',
  },
  {
    type: 'antivirus_test_documentation',
    label: 'Antivirus Testing Documentation',
    phrases: [
      'eicar test file',
      'antivirus test documentation',
      'av pipeline test',
      'harmless test signature',
      'standard antivirus test',
    ],
    explanation:
      'Document references standard antivirus testing procedures.',
  },
  {
    type: 'technical_documentation',
    label: 'Technical / Policy Documentation',
    phrases: [
      'password policy',
      'authentication specification',
      'api documentation',
      'onboarding guide',
      'developer guide',
      'runbook',
      'standard operating procedure',
    ],
    explanation:
      'Document uses phrasing characteristic of ordinary internal IT or developer documentation.',
  },
];

function detectMitigatingContext(text: string): MitigatingContext[] {
  const lower = text.toLowerCase();
  const contexts: MitigatingContext[] = [];
  for (const rule of MITIGATING_CONTEXT_RULES) {
    const matched = matchPhrases(lower, rule.phrases);
    if (matched.length === 0) continue;
    // Require at least 1 strong multi-word phrase match (all phrases above are multi-word except "disclaimer:")
    if (matched.length === 1 && matched[0] === 'disclaimer:') continue;
    contexts.push({
      type: rule.type,
      label: rule.label,
      matchedPhrases: matched.slice(0, 5),
      snippet: buildSafeSnippet(text, matched[0]),
      explanation: rule.explanation,
    });
  }
  return contexts;
}

function extractDomainSafe(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export async function analyzeExtractedContent(
  extraction: FileContentExtraction,
  options: { enableExternalIntel: boolean; maxUrlsToCheck?: number }
): Promise<FileContentAnalysis> {
  const maxUrls = options.maxUrlsToCheck ?? 12;
  const text = extraction.text || '';
  const textLower = text.toLowerCase();
  const indicators: ContentIndicator[] = [];
  const extractedUrls: ExtractedContentUrl[] = [];

  // 0. Detect mitigating/educational/simulated context (NEVER suppresses actual suspicious findings!)
  const mitigatingContexts = textLower.trim().length > 0 ? detectMitigatingContext(text) : [];
  const mitigatingSummaryNote =
    mitigatingContexts.length > 0
      ? `Mitigating context noted: ${mitigatingContexts.map((c) => c.label).join(', ')}. Evidence is retained because disclaimers can be fabricated.`
      : undefined;

  // 1. Inspect discovered URLs using the EXACT same LinkShield parser, reserved-domain, and phishing logic
  const uniqueUrls = new Map<string, { url: string; source: string }>();
  for (const cand of extraction.discoveredUrls) {
    const key = cand.url.toLowerCase();
    if (!uniqueUrls.has(key)) {
      uniqueUrls.set(key, cand);
    }
  }

  let suspiciousUrlCount = 0;
  let maliciousUrlCount = 0;
  let checkedUrlCount = 0;

  for (const cand of uniqueUrls.values()) {
    if (checkedUrlCount >= maxUrls) break;
    checkedUrlCount++;

    const parsed = parseAndValidateSubmittedUrl(cand.url);
    if (!parsed.valid || !parsed.parsed) {
      extractedUrls.push({
        url: cand.url,
        normalizedUrl: cand.url,
        source: cand.source,
        domain: extractDomainSafe(cand.url),
        riskLevel: 'Inconclusive',
        finalAssessment: 'Inconclusive',
        riskScore: 0,
        indicators: [parsed.error || 'Malformed or non-HTTP URL'],
        reputationStatus: 'not_checked',
        suspicious: false,
      });
      continue;
    }

    const embeddedRedirects = analyzeEmbeddedRedirects(parsed);
    const phishingFindings = detectPhishingIndicators(parsed, embeddedRedirects);
    let urlScore = phishingFindings.reduce((s, f) => s + f.scoreDelta, 0);
    const indicatorNames = phishingFindings
      .filter((f) => f.severity !== 'info')
      .map((f) => f.name);

    // Note reserved documentation/invalid domains explicitly without flagging them as phishing
    if (parsed.isReservedDomain) {
      indicatorNames.unshift(parsed.domainClassificationLabel);
    }

    let reputationStatus: ExtractedContentUrl['reputationStatus'] = 'not_checked';

    // Lookup reputation only if user enabled external intel (NEVER visits the extracted URL!)
    if (options.enableExternalIntel && checkedUrlCount <= 3 && !parsed.isReservedDomain) {
      const tiResults = await lookupUrlReputation(parsed.normalizedUrl, true);
      if (tiResults.some((t) => t.status === 'malicious')) {
        reputationStatus = 'malicious';
        urlScore = Math.max(urlScore, 90);
        indicatorNames.unshift('External Threat Intelligence: Malicious');
      } else if (tiResults.some((t) => t.status === 'suspicious')) {
        reputationStatus = 'suspicious';
        urlScore = Math.max(urlScore, 50);
        indicatorNames.unshift('External Threat Intelligence: Suspicious');
      } else if (tiResults.some((t) => t.status === 'clean')) {
        reputationStatus = 'clean';
      } else if (tiResults.some((t) => t.status === 'not_found')) {
        reputationStatus = 'not_found';
      } else if (tiResults.every((t) => t.status === 'missing_api_key')) {
        reputationStatus = 'missing_api_key';
      } else if (tiResults.every((t) => t.status === 'disabled')) {
        reputationStatus = 'disabled';
      } else {
        reputationStatus = 'unavailable';
      }
    }

    const cappedUrlScore = Math.min(reputationStatus === 'malicious' ? 100 : 79, Math.max(0, urlScore));
    const urlRisk = computeRiskLevelFromScore(cappedUrlScore, {
      isInconclusive: parsed.isReservedDomain && cappedUrlScore < 10,
      confirmedMalicious: reputationStatus === 'malicious',
    });
    const isMalicious = reputationStatus === 'malicious';
    const isSuspicious = !isMalicious && cappedUrlScore >= 10;
    if (isMalicious) maliciousUrlCount++;
    else if (isSuspicious) suspiciousUrlCount++;

    const finalAssessment: FinalAssessment = isMalicious
      ? 'Malicious'
      : isSuspicious
        ? 'Suspicious'
        : parsed.isReservedDomain
          ? 'Inconclusive'
          : 'Clean';

    const redirectParameters = embeddedRedirects
      .filter((e) => e.classification)
      .map((e) => ({
        paramName: e.paramName,
        decodedUrl: e.decodedUrl,
        host: e.host,
        classification: e.classification!,
      }));

    extractedUrls.push({
      url: cand.url,
      normalizedUrl: parsed.normalizedUrl,
      source: cand.source,
      domain: parsed.domain || parsed.hostname,
      domainClassification: parsed.domainClassification,
      riskLevel: urlRisk,
      finalAssessment,
      riskScore: cappedUrlScore,
      indicators: indicatorNames,
      redirectParameters: redirectParameters.length > 0 ? redirectParameters : undefined,
      reputationStatus,
      suspicious: isSuspicious || isMalicious,
    });
  }

  // 2. Context-aware multi-signal text analysis
  // Rule: Single isolated common words ("password", "urgent", "bank", "verify") NEVER trigger findings.
  if (textLower.trim().length > 0) {
    const urgencyHits = matchPhrases(textLower, URGENCY_TERMS);
    const accountThreatHits = matchPhrases(textLower, ACCOUNT_THREAT_TERMS);
    const credentialHits = matchPhrases(textLower, CREDENTIAL_TERMS);
    const verificationHits = matchPhrases(textLower, VERIFICATION_LURE_TERMS);
    const financialHits = matchPhrases(textLower, FINANCIAL_TERMS);
    const spamHits = matchPhrases(textLower, SPAM_SCAM_TERMS);
    const requestHits = matchPhrases(textLower, CONFIDENTIAL_REQUEST_TERMS);
    const senderHits = matchPhrases(textLower, DECEPTIVE_SENDER_TERMS);
    const instructionHits = matchPhrases(textLower, INSTRUCTION_LURE_TERMS);
    const hasUrls = extractedUrls.length > 0;
    const hasSuspiciousUrls = suspiciousUrlCount > 0 || maliciousUrlCount > 0;

    // A. Phishing combination
    if (
      (accountThreatHits.length > 0 && (urgencyHits.length > 0 || hasUrls || verificationHits.length > 0)) ||
      (verificationHits.length > 0 && hasSuspiciousUrls) ||
      (verificationHits.length >= 2 && hasUrls)
    ) {
      const terms = Array.from(
        new Set([...accountThreatHits, ...verificationHits, ...urgencyHits])
      ).slice(0, 6);
      indicators.push({
        id: 'content_phishing_lure',
        category: 'phishing',
        label: 'Contextual Phishing & Account-Threat Pattern',
        severity: hasSuspiciousUrls || credentialHits.length > 0 ? 'high' : 'medium',
        confidence: hasSuspiciousUrls || accountThreatHits.length >= 2 ? 'high' : 'medium',
        matchedTerms: terms,
        snippet: buildSafeSnippet(text, terms[0]),
        sourceLocation: findSourceLocation(text, terms[0]),
        explanation:
          'Text combines account-suspension/verification wording with urgency cues or external action links—a pattern typical of phishing lures.',
        whyItMatters:
          'Phishing documents use urgency and account threats to pressure recipients into clicking deceptive links or surrendering credentials.',
        recommendedAction:
          'Do not click links in unsolicited files. Verify the sender through an independent official channel.',
        mitigatingContext: mitigatingSummaryNote,
        detectionSource: 'FileSentry Context Content Analyzer',
      });
    }

    // B. Credential harvesting
    if (
      credentialHits.length > 0 &&
      (requestHits.length > 0 || hasUrls || urgencyHits.length > 0 || accountThreatHits.length > 0)
    ) {
      const terms = Array.from(new Set([...credentialHits, ...requestHits])).slice(0, 6);
      indicators.push({
        id: 'content_credential_harvesting',
        category: 'credential_harvesting',
        label: 'Credential Harvesting Indicators',
        severity: hasUrls || urgencyHits.length > 0 ? 'high' : 'medium',
        confidence: hasUrls ? 'high' : 'medium',
        matchedTerms: terms,
        snippet: buildSafeSnippet(text, credentialHits[0]),
        sourceLocation: findSourceLocation(text, credentialHits[0]),
        explanation:
          'Document explicitly requests passwords, login credentials, OTP codes, or recovery phrases alongside external links or urgent directives.',
        whyItMatters:
          'Legitimate organizations do not solicit passwords, MFA codes, or seed phrases via attached documents.',
        recommendedAction:
          'Never submit credentials or verification codes requested inside documents.',
        mitigatingContext: mitigatingSummaryNote,
        detectionSource: 'FileSentry Context Content Analyzer',
      });
    }

    // C. Financial / payment fraud
    if (
      financialHits.length > 0 &&
      (requestHits.length > 0 || urgencyHits.length > 0 || hasSuspiciousUrls || financialHits.length >= 3)
    ) {
      const terms = Array.from(new Set([...financialHits, ...requestHits])).slice(0, 6);
      indicators.push({
        id: 'content_financial_fraud',
        category: 'financial_fraud',
        label: 'Financial or Payment Fraud Indicators',
        severity: requestHits.length > 0 && hasUrls ? 'high' : 'medium',
        confidence: financialHits.length >= 2 ? 'high' : 'medium',
        matchedTerms: terms,
        snippet: buildSafeSnippet(text, financialHits[0]),
        sourceLocation: findSourceLocation(text, financialHits[0]),
        explanation:
          'Content pairs banking, payment, or tax/refund references with requests to submit details, act urgently, or transfer funds.',
        whyItMatters:
          'Invoice diversion and payment fraud attachments routinely request wire transfers, gift cards, or card details under time pressure.',
        recommendedAction:
          'Confirm any payment request verbally with the verified recipient before transferring funds.',
        mitigatingContext: mitigatingSummaryNote,
        detectionSource: 'FileSentry Context Content Analyzer',
      });
    }

    // D. Spam / lottery / prize / scam lures
    if (
      spamHits.length >= 2 ||
      (spamHits.length === 1 && (hasUrls || urgencyHits.length > 0 || financialHits.length > 0))
    ) {
      const terms = Array.from(new Set([...spamHits, ...urgencyHits])).slice(0, 6);
      indicators.push({
        id: 'content_spam_scam',
        category: 'spam_scam',
        label: 'Spam, Prize, or Scam Solicitation Pattern',
        severity: financialHits.length > 0 || hasSuspiciousUrls ? 'medium' : 'low',
        confidence: spamHits.length >= 2 ? 'high' : 'medium',
        matchedTerms: terms,
        snippet: buildSafeSnippet(text, spamHits[0]),
        sourceLocation: findSourceLocation(text, spamHits[0]),
        explanation:
          'Multiple promotional scam/prize phrases were detected alongside urgency, claim links, or fee/payment terminology.',
        whyItMatters:
          'Advance-fee and prize scam lures frequently lead victims to fraudulent payment portals or harvest personal data.',
        recommendedAction: 'Treat unsolicited prize or inheritance claims as fraudulent.',
        mitigatingContext: mitigatingSummaryNote,
        detectionSource: 'FileSentry Context Content Analyzer',
      });
    }

    // E. Confidential personal data solicitation
    if (
      requestHits.length > 0 &&
      (urgencyHits.length > 0 || senderHits.length > 0) &&
      credentialHits.length === 0 &&
      financialHits.length === 0 &&
      /ssn|passport|driver.?s license|tax id|dob|date of birth|mother.?s maiden|identity/.test(textLower)
    ) {
      indicators.push({
        id: 'content_confidential_request',
        category: 'confidential_data_request',
        label: 'Confidential Personal Data Solicitation',
        severity: 'medium',
        confidence: 'medium',
        matchedTerms: [...requestHits.slice(0, 2), ...urgencyHits.slice(0, 2)],
        snippet: buildSafeSnippet(text, requestHits[0]),
        sourceLocation: findSourceLocation(text, requestHits[0]),
        explanation:
          'Text requests sensitive personal identity records in combination with generic sender greetings or urgency language.',
        whyItMatters:
          'Identity theft campaigns gather government IDs and birth dates to impersonate victims.',
        recommendedAction: 'Confirm data requests through an official authenticated portal.',
        mitigatingContext: mitigatingSummaryNote,
        detectionSource: 'FileSentry Context Content Analyzer',
      });
    }

    // F. Suspicious user instructions
    if (instructionHits.length > 0) {
      const strong = instructionHits.some((t) =>
        /disable antivirus|turn off windows defender|powershell|win\+r|win \+ r/.test(t)
      );
      if (strong || instructionHits.length >= 2 || hasUrls) {
        indicators.push({
          id: 'content_suspicious_instructions',
          category: 'suspicious_instructions',
          label: 'Deceptive Security-Bypass or Macro-Enable Instructions',
          severity: strong ? 'high' : 'medium',
          confidence: 'high',
          matchedTerms: instructionHits.slice(0, 6),
          snippet: buildSafeSnippet(text, instructionHits[0]),
          sourceLocation: findSourceLocation(text, instructionHits[0]),
          explanation:
            'Content instructs the reader to weaken security controls, enable macros/active content, or execute commands manually.',
          whyItMatters:
            'Malicious attachments rely on convincing users to bypass Defender warnings, enable macros, or paste obfuscated commands.',
          recommendedAction:
            'Do not disable antivirus protections or run commands copied from untrusted documents.',
          mitigatingContext: mitigatingSummaryNote,
          detectionSource: 'FileSentry Context Content Analyzer',
        });
      }
    }

    // G. Deceptive generic sender paired with urgency/threat/link
    if (
      senderHits.length >= 2 &&
      (urgencyHits.length > 0 || accountThreatHits.length > 0 || hasUrls)
    ) {
      indicators.push({
        id: 'content_deceptive_sender',
        category: 'deceptive_sender',
        label: 'Generic Impersonation / Sender Cue',
        severity: 'low',
        confidence: 'low',
        matchedTerms: senderHits.slice(0, 4),
        snippet: buildSafeSnippet(text, senderHits[0]),
        sourceLocation: findSourceLocation(text, senderHits[0]),
        explanation:
          'Uses generic institutional greetings or department claims together with urgency cues or links commonly seen in impersonation messages.',
        whyItMatters:
          'Mass phishing notices often omit recipient names and claim to originate from generic departments.',
        recommendedAction: 'Check the actual sender identity and domain carefully.',
        mitigatingContext: mitigatingSummaryNote,
        detectionSource: 'FileSentry Context Content Analyzer',
      });
    }

    // H. Urgency pressure paired with external links
    if (
      urgencyHits.length >= 2 &&
      hasUrls &&
      !indicators.some((i) =>
        ['phishing', 'credential_harvesting', 'financial_fraud'].includes(i.category)
      )
    ) {
      indicators.push({
        id: 'content_urgency_external_link',
        category: 'urgency_pressure',
        label: 'Urgency Pressure Combined with External Link(s)',
        severity: hasSuspiciousUrls ? 'medium' : 'low',
        confidence: 'medium',
        matchedTerms: urgencyHits.slice(0, 4),
        snippet: buildSafeSnippet(text, urgencyHits[0]),
        sourceLocation: findSourceLocation(text, urgencyHits[0]),
        explanation:
          'Multiple time-pressure expressions appear alongside external links, which can indicate social engineering attempts.',
        whyItMatters:
          'Artificial urgency reduces scrutiny before clicking unfamiliar links.',
        recommendedAction: 'Pause and confirm the request independently before clicking.',
        mitigatingContext: mitigatingSummaryNote,
        detectionSource: 'FileSentry Context Content Analyzer',
      });
    }
  }

  // 3. Flag suspicious embedded URLs discovered via LinkShield
  if (maliciousUrlCount > 0 || suspiciousUrlCount > 0) {
    const flagged = extractedUrls.filter((u) => u.suspicious);
    indicators.push({
      id: 'content_suspicious_embedded_urls',
      category: 'external_link_lure',
      label:
        maliciousUrlCount > 0
          ? 'Malicious Embedded URL(s) Identified by LinkShield'
          : 'Suspicious Embedded URL(s) Identified by LinkShield',
      severity:
        maliciousUrlCount > 0
          ? 'critical'
          : flagged.some((u) => u.riskScore >= 55)
            ? 'high'
            : 'medium',
      confidence: 'high',
      matchedTerms: flagged.slice(0, 5).map((u) => u.domain || u.url.slice(0, 48)),
      snippet: flagged
        .slice(0, 3)
        .map((u) => `${u.normalizedUrl} (${u.riskLevel})`)
        .join(' | '),
      sourceLocation: flagged.map((u) => u.source).slice(0, 3).join(', '),
      explanation: `${flagged.length} URL(s) extracted from the file triggered LinkShield structural, contextual, or reputation checks.`,
      whyItMatters:
        'Embedded URLs inside PDFs, Office files, or HTML attachments bypass email gateway filters targeting message bodies.',
      recommendedAction:
        'Do not open extracted suspicious URLs directly; inspect them individually in LinkShield.',
      mitigatingContext: mitigatingSummaryNote,
      detectionSource: 'LinkShield URL Inspection Engine',
    });
  }

  // Score capped conservatively at 70 for content-only indicators
  const weightBySeverity: Record<ContentIndicator['severity'], number> = {
    info: 0,
    low: 10,
    medium: 20,
    high: 28,
    critical: 45,
  };
  let rawScore = indicators.reduce((sum, i) => sum + weightBySeverity[i.severity], 0);
  rawScore = maliciousUrlCount === 0 ? Math.min(rawScore, 70) : Math.min(rawScore, 90);

  const suspiciousContentDetected = indicators.length > 0;
  const contextSuffix =
    mitigatingContexts.length > 0
      ? ` Mitigating context detected: ${mitigatingContexts.map((c) => c.label).join(', ')}.`
      : '';

  const summary =
    extraction.extractionStatus === 'unsupported'
      ? extraction.limitation || 'Deep content analysis is unavailable for this file format.'
      : extraction.extractionStatus === 'password_protected'
        ? extraction.limitation || 'Content could not be extracted because the file is password-protected.'
        : extraction.extractionStatus === 'corrupted'
          ? extraction.limitation || 'Content extraction failed due to a corrupted or truncated file structure.'
          : extraction.extractionStatus === 'empty'
            ? 'No readable text content found in this file.'
            : suspiciousContentDetected
              ? `Detected ${indicators.length} contextual content indicator(s) and inspected ${extractedUrls.length} embedded URL(s) via LinkShield.${contextSuffix}`
              : `Inspected ${extraction.wordCount.toLocaleString()} word(s) and ${extractedUrls.length} embedded URL(s); no suspicious contextual content patterns found.${contextSuffix}`;

  return {
    extractionStatus: extraction.extractionStatus,
    extractorUsed: extraction.extractorUsed,
    contentTypeDetected: extraction.contentTypeDetected,
    pageCount: extraction.pageCount,
    lineCount: extraction.lineCount,
    wordCount: extraction.wordCount,
    charCount: extraction.charCount,
    truncated: extraction.truncated,
    ocrAvailable: extraction.ocrAvailable,
    ocrNote: extraction.ocrNote,
    limitation: extraction.limitation,
    extractedUrls,
    indicators,
    mitigatingContext: mitigatingContexts.length > 0 ? mitigatingContexts : undefined,
    summary,
    suspiciousContentDetected,
    analysisScore: rawScore,
  };
}
