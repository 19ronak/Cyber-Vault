export type ScanModule = 'file' | 'url';

export type ScanStatus = 'completed' | 'completed_with_limitations' | 'failed';

export type RiskLevel =
  | 'Minimal Risk'
  | 'No Suspicious Indicators Found' // Legacy persisted alias normalized to 'Minimal Risk'
  | 'Low Risk'
  | 'Medium Risk'
  | 'High Risk'
  | 'Critical Risk'
  | 'Inconclusive';

export type FinalAssessment =
  | 'Clean'
  | 'Suspicious'
  | 'Malicious'
  | 'Inconclusive'
  | 'Unsupported';

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type FindingConfidence = 'high' | 'medium' | 'low';

export interface ScanFinding {
  id: string;
  name: string;
  severity: FindingSeverity;
  category: string;
  confidence: FindingConfidence;
  riskContribution: number;
  explanation: string;
  evidence: string;
  whyItMatters: string;
  recommendedAction: string;
  detectionSource?: string;
  matchedSnippet?: string;
  sourceLocation?: string;
  mitigatingContext?: string;
}

export interface EvidenceCounts {
  totalEvidenceFindings: number;
  riskContributingFindings: number;
  informationalFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  confirmedThreatIntelMatches: number;
}

export type ThreatIntelStatus =
  | 'clean'
  | 'suspicious'
  | 'malicious'
  | 'not_found'
  | 'disabled'
  | 'missing_api_key'
  | 'rate_limited'
  | 'timeout'
  | 'auth_failed'
  | 'invalid_response'
  | 'unavailable'
  | 'error';

export interface ThreatIntelResult {
  provider: string;
  status: ThreatIntelStatus;
  configured: boolean;
  checkedAt: string;
  latencyMs?: number;
  httpStatus?: number;
  summary: string;
  detections?: number;
  totalEngines?: number;
  categories?: string[];
  referenceUrl?: string;
  note?: string;
}

export interface ArchiveEntrySummary {
  name: string;
  size: number;
  compressedSize: number;
  isDirectory: boolean;
  isEncrypted?: boolean;
  suspiciousReasons: string[];
}

export type ContentExtractionStatus =
  | 'extracted'
  | 'partial'
  | 'empty'
  | 'password_protected'
  | 'corrupted'
  | 'unsupported';

export type DomainClassification =
  | 'public_domain'
  | 'ip_literal'
  | 'reserved_documentation'
  | 'reserved_invalid'
  | 'reserved_test'
  | 'reserved_local'
  | 'reserved_special_use';

export type RedirectClassification =
  | 'external_redirect_parameter'
  | 'potential_open_redirect'
  | 'confirmed_open_redirect';

export interface ExtractedContentUrl {
  url: string;
  normalizedUrl: string;
  source: string;
  domain: string;
  domainClassification?: DomainClassification;
  riskLevel: RiskLevel;
  finalAssessment: FinalAssessment;
  riskScore: number;
  indicators: string[];
  redirectParameters?: Array<{
    paramName: string;
    decodedUrl: string;
    host: string;
    classification: RedirectClassification;
  }>;
  reputationStatus:
    | 'clean'
    | 'suspicious'
    | 'malicious'
    | 'not_found'
    | 'unavailable'
    | 'disabled'
    | 'missing_api_key'
    | 'not_checked';
  suspicious: boolean;
}

export interface MitigatingContext {
  type:
    | 'security_awareness_training'
    | 'educational_cybersecurity'
    | 'simulated_phishing_sample'
    | 'fictional_test_document'
    | 'antivirus_test_documentation'
    | 'technical_documentation';
  label: string;
  matchedPhrases: string[];
  snippet: string;
  explanation: string;
}

export interface ContentIndicator {
  id: string;
  category:
    | 'phishing'
    | 'credential_harvesting'
    | 'financial_fraud'
    | 'fake_verification'
    | 'urgency_pressure'
    | 'spam_scam'
    | 'social_engineering'
    | 'confidential_data_request'
    | 'external_link_lure'
    | 'deceptive_sender'
    | 'suspicious_instructions';
  label: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  matchedTerms: string[];
  snippet: string;
  sourceLocation?: string;
  explanation: string;
  whyItMatters?: string;
  recommendedAction?: string;
  mitigatingContext?: string;
  detectionSource: string;
}

export interface FileContentAnalysis {
  extractionStatus: ContentExtractionStatus;
  extractorUsed: string;
  contentTypeDetected: string;
  pageCount?: number | null;
  lineCount: number;
  wordCount: number;
  charCount: number;
  truncated: boolean;
  ocrAvailable: boolean;
  ocrNote?: string;
  limitation?: string;
  extractedUrls: ExtractedContentUrl[];
  indicators: ContentIndicator[];
  mitigatingContext?: MitigatingContext[];
  summary: string;
  suspiciousContentDetected: boolean;
  analysisScore: number;
}

export interface ClamAvScanResult {
  engine: 'clamav_daemon' | 'clamav_socket' | 'clamav_cli' | 'unavailable';
  status: 'clean' | 'infected' | 'unavailable' | 'error' | 'timeout';
  available: boolean;
  engineVersion?: string | null;
  signatureVersion?: string | null;
  signatureDate?: string | null;
  signatureMatch?: string | null;
  durationMs: number;
  message: string;
}

export interface YaraMatch {
  ruleId: string;
  ruleName: string;
  category: string;
  severity: FindingSeverity;
  isTestSignature: boolean;
  description: string;
  matchedStrings: string[];
  falsePositiveNote: string;
  engine: 'native_yara' | 'builtin_yara_ruleset';
}

export interface YaraScanResult {
  engine: 'native_yara' | 'builtin_yara_ruleset' | 'unavailable';
  status: 'clean' | 'matched' | 'unavailable' | 'error';
  available: boolean;
  rulesLoaded: number;
  nativeBinaryAvailable: boolean;
  nativeEngineStatus?: 'executed' | 'unavailable' | 'rule_load_failed' | 'execution_failed';
  builtinMatcherStatus?: 'completed' | 'failed' | 'skipped';
  executionModeLabel?: string;
  customRulesLoaded: number;
  ruleErrors?: string[];
  durationMs: number;
  matches: YaraMatch[];
  message: string;
}

export interface MalwareInspectionSummary {
  clamav: ClamAvScanResult;
  yara: YaraScanResult;
  malwareConfirmed: boolean;
  testSignatureDetected: boolean;
  summary: string;
  coverageNote: string;
}

export interface YaraRuleSummary {
  id: string;
  name: string;
  category: string;
  severity: FindingSeverity;
  isTestSignature: boolean;
  description: string;
  falsePositiveNote: string;
  tags: string[];
}

export interface FileSentryCapabilities {
  clamav: {
    available: boolean;
    mode: ClamAvScanResult['engine'];
    engineVersion?: string | null;
    signatureVersion?: string | null;
    signatureDate?: string | null;
    note: string;
  };
  yara: {
    available: boolean;
    mode: YaraScanResult['engine'];
    nativeBinaryAvailable: boolean;
    rulesCount: number;
    customRulesCount: number;
    note: string;
  };
  ocr: {
    available: boolean;
    note: string;
  };
  supportedContentFormats: string[];
  threatIntel: {
    virusTotalConfigured: boolean;
    googleSafeBrowsingConfigured: boolean;
  };
}

export interface PdfEmbeddedAttachment {
  name: string;
  subtypeMime: string | null;
  declaredSizeBytes: number | null;
  extractedSizeBytes: number | null;
  sha256: string | null;
  inspectionStatus: 'inspected' | 'hash_only' | 'uninspected';
  note: string;
}

export interface PdfSecurityFeatures {
  pdfVersion: string | null;
  pageCount: number | null;
  encrypted: boolean;
  hasEmbeddedFiles: boolean;
  embeddedFileCount: number;
  hasJavaScript: boolean;
  hasOpenAction: boolean;
  hasAdditionalActions: boolean;
  hasLaunchAction: boolean;
  uriAnnotationCount: number;
  attachments: PdfEmbeddedAttachment[];
}

export interface FileAnalysisDetails {
  originalFilename: string;
  extension: string;
  declaredMime: string;
  detectedType: string;
  detectedMime: string;
  fileCategory: string;
  sizeBytes: number;
  uploadTimestamp: string;
  sha256: string;
  sha1: string;
  md5: string;
  entropy: number;
  entropyNote?: string;
  signatureMatch: 'matched' | 'mismatch' | 'generic_text' | 'unknown';
  signatureDetails: string;
  magicBytesHex: string;
  isPasswordProtected?: boolean;
  metadata: Record<string, string | number | boolean | string[]>;
  metadataSupported: boolean;
  metadataLimitation?: string;
  embeddedAttachments?: PdfEmbeddedAttachment[];
  pdfSecurityFeatures?: PdfSecurityFeatures;
  archiveSummary?: {
    isArchive: boolean;
    supported: boolean;
    format: string;
    totalEntries: number;
    totalUncompressedBytes: number;
    maxCompressionRatio: number;
    entries: ArchiveEntrySummary[];
    limitation?: string;
  };
  characteristics: {
    hasDoubleExtension: boolean;
    isExecutable: boolean;
    hasMacros: boolean;
    hasEmbeddedScripts: boolean;
    embeddedUrls: string[];
    anomalies: string[];
  };
  contentAnalysis?: FileContentAnalysis;
  malwareInspection?: MalwareInspectionSummary;
}

export type NetworkOutcome =
  | 'completed'
  | 'reserved_domain'
  | 'dns_resolution_failed'
  | 'connection_timeout'
  | 'connection_refused'
  | 'tls_validation_failed'
  | 'redirect_inspection_completed'
  | 'redirect_inspection_unavailable'
  | 'ssrf_policy_blocked';

export type DnsOutcomeStatus =
  | 'resolved'
  | 'nxdomain'
  | 'timeout'
  | 'servfail'
  | 'network_error'
  | 'reserved_domain'
  | 'private_or_restricted_ip'
  | 'missing_a_record'
  | 'missing_aaaa_record'
  | 'no_records'
  | 'not_applicable';

export type TlsOutcomeStatus =
  | 'valid'
  | 'expired'
  | 'not_yet_valid'
  | 'hostname_mismatch'
  | 'untrusted'
  | 'unavailable'
  | 'skipped'
  | 'connection_failed'
  | 'not_applicable';

export type RedirectOutcomeStatus =
  | 'skipped_dns_failure'
  | 'skipped_reserved_domain'
  | 'skipped_ssrf_blocked'
  | 'disabled'
  | 'no_redirect_observed'
  | 'redirects_observed'
  | 'failed';

export interface EmbeddedRedirectParam {
  paramName: string;
  rawValue: string;
  decodedUrl: string;
  nestedChain?: string[];
  encodingDepth?: number;
  host: string;
  protocol: string;
  isExternalHost: boolean;
  isReservedDestination?: boolean;
  isIpLiteral: boolean;
  isDangerousScheme: boolean;
  classification?: RedirectClassification;
  suspiciousReasons: string[];
}

export interface UrlDomainInfo {
  registrar: string | null;
  registrationDate: string | null;
  expirationDate: string | null;
  domainAgeDays: number | null;
  nameservers: string[];
  aRecords: string[];
  aaaaRecords: string[];
  cnameRecords?: string[];
  mxRecords: string[];
  txtRecords: string[];
  status: 'available' | 'partial' | 'unavailable';
  dnsStatus?: DnsOutcomeStatus;
  dnsErrorCode?: string | null;
  missingARecord?: boolean;
  missingAAAARecord?: boolean;
  durationMs?: number;
  note?: string;
}

export interface UrlTlsInfo {
  httpsUsed: boolean;
  available: boolean;
  valid: boolean | null;
  tlsStatus?: TlsOutcomeStatus;
  issuer: string | null;
  subject: string | null;
  subjectAltNames?: string[];
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  protocol: string | null;
  hostnameMatch: boolean | null;
  errorCode?: string | null;
  durationMs?: number;
  warnings: string[];
  note: string;
}

export interface UrlRedirectHop {
  step: number;
  url: string;
  statusCode: number;
  host: string;
  isCrossDomain: boolean;
}

export interface UrlRedirectChain {
  checked: boolean;
  blocked: boolean;
  blockedReason?: string;
  loopDetected?: boolean;
  outcome?: NetworkOutcome;
  redirectStatus?: RedirectOutcomeStatus;
  errorCode?: string;
  hops: UrlRedirectHop[];
  finalUrl: string;
  totalRedirects: number;
  durationMs?: number;
  note?: string;
}

export interface UrlAnalysisDetails {
  submittedUrl: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  unicodeHostname: string;
  domain: string;
  subdomain: string;
  publicSuffix: string;
  domainClassification?: DomainClassification;
  domainClassificationLabel?: string;
  port: string;
  isUnusualPort?: boolean;
  path: string;
  queryParams: Array<{ key: string; value: string }>;
  fragment: string;
  fragmentParams?: Array<{ key: string; value: string }>;
  urlLength: number;
  encodedCharCount: number;
  encodingDepth?: number;
  hasDoubleEncoding?: boolean;
  hasMixedCaseHost?: boolean;
  hasTrailingDot?: boolean;
  hasCredentials?: boolean;
  normalizationNotes?: string[];
  isIpLiteral: boolean;
  isIdn: boolean;
  isShortener: boolean;
  networkOutcome: NetworkOutcome;
  networkOutcomeDetail: string;
  embeddedRedirects: EmbeddedRedirectParam[];
  domainInfo: UrlDomainInfo;
  tlsInfo: UrlTlsInfo;
  redirectChain: UrlRedirectChain;
  phishingIndicators: string[];
}

export interface ScanStageResult {
  name: string;
  status: 'pending' | 'running' | 'completed' | 'skipped' | 'warning' | 'failed' | 'unavailable';
  detail: string;
  startedAt?: string;
  completedAt?: string;
  durationMs?: number;
  cached?: boolean;
}

export interface PlainExplanationItem {
  id: string;
  title: string;
  kind: 'finding' | 'limitation' | 'coverage' | 'context' | 'reassurance';
  severity: FindingSeverity;
  certaintyLabel: string;
  points: string[];
}

export interface PlainExplanationSection {
  heading: string;
  overview: string;
  certaintySummary: string;
  items: PlainExplanationItem[];
  recommendations: string[];
}

export interface ScanRecord {
  id: string;
  userId?: string;
  module: ScanModule;
  scanStatus: ScanStatus;
  limitations?: string[];
  target: string;
  targetSecondary: string;
  riskLevel: RiskLevel;
  finalAssessment: FinalAssessment;
  riskScore: number;
  summary: string;
  createdAt: string;
  durationMs: number;
  evidenceCounts?: EvidenceCounts;
  engineVersions?: Record<string, string>;
  contextualAssessment?: string;
  scoringNotes?: string[];
  plainExplanation?: PlainExplanationSection;
  stages: ScanStageResult[];
  findings: ScanFinding[];
  threatIntel: ThreatIntelResult[];
  fileDetails?: FileAnalysisDetails;
  urlDetails?: UrlAnalysisDetails;
}

export interface DashboardStats {
  totals: {
    totalScans: number;
    totalFileScans: number;
    totalUrlScans: number;
    suspiciousFiles: number;
    suspiciousUrls: number;
    maliciousDetected: number;
    cleanAssessments: number;
    inconclusiveAssessments: number;
  };
  fileActivityOverTime: Array<{ date: string; count: number; suspicious: number }>;
  urlActivityOverTime: Array<{ date: string; count: number; suspicious: number }>;
  riskDistribution: Array<{ riskLevel: string; count: number }>;
  fileTypeDistribution: Array<{ category: string; count: number }>;
  threatCategoryDistribution: Array<{ category: string; count: number }>;
  recentScans: ScanRecord[];
  recentThreatIndicators: Array<{
    id: string;
    scanId: string;
    module: ScanModule;
    target: string;
    findingName: string;
    severity: FindingSeverity;
    category: string;
    createdAt: string;
  }>;
}

export interface AppSettings {
  theme: 'dark' | 'light';
  maxUploadMb: number;
  enableExternalIntel: boolean;
  enableRedirectInspection: boolean;
  retentionDays: number;
  privacyMinimizeLogs: boolean;
  apiStatus?: {
    virusTotalConfigured: boolean;
    googleSafeBrowsingConfigured: boolean;
  };
}

export type NotificationCategory = 'file' | 'url' | 'security' | 'account';

export interface AppNotification {
  id: string;
  title: string;
  message: string;
  severity: 'info' | 'warning' | 'critical' | 'success';
  category: NotificationCategory;
  scanId?: string;
  module?: ScanModule;
  linkPath?: string;
  read: boolean;
  createdAt: string;
}

export interface ThreatIntelSummary {
  suspiciousFiles: ScanRecord[];
  suspiciousUrls: ScanRecord[];
  repeatedHashes: Array<{ sha256: string; count: number; latestTarget: string; highestRisk: RiskLevel; lastSeen: string }>;
  repeatedDomains: Array<{ domain: string; count: number; latestUrl: string; highestRisk: RiskLevel; lastSeen: string }>;
  commonIndicators: Array<{ name: string; category: string; severity: FindingSeverity; count: number; module: ScanModule }>;
}

export interface AuthUser {
  id: string;
  fullName: string;
  email: string;
  pendingEmail: string | null;
  emailVerified: boolean;
  emailVerifiedAt: string | null;
  loginNotificationsEnabled: boolean;
  createdAt: string;
}

export interface UserSessionInfo {
  id: string;
  deviceLabel: string;
  ipAddress: string;
  rememberMe: boolean;
  current: boolean;
  lastSeenAt: string;
  expiresAt: string;
  createdAt: string;
}

export interface LoginActivityRecord {
  id: string;
  email: string;
  ipAddress: string;
  deviceLabel: string;
  locationSummary: string;
  status: string;
  emailNotificationStatus: string;
  createdAt: string;
}

export interface EmailDeliveryInfo {
  status: 'sent' | 'unconfigured' | 'failed' | 'throttled' | 'disabled';
  configured: boolean;
  provider?: string;
  message: string;
}

export interface EmailDiagnosticStep {
  status: 'pass' | 'warn' | 'fail' | 'skipped';
  message: string;
  latencyMs?: number;
  errorCode?: string;
  responseCode?: number;
}

export interface EmailDiagnosticReport {
  timestamp: string;
  configured: boolean;
  activeTransport: 'custom' | 'smtp' | 'resend' | 'brevo' | 'sendgrid' | 'unconfigured';
  env: {
    SMTP_HOST: boolean;
    SMTP_PORT: boolean;
    SMTP_SECURE: boolean;
    SMTP_USER: boolean;
    SMTP_PASS: boolean;
    SMTP_FROM: boolean;
    EMAIL_FROM: boolean;
    EMAIL_PROVIDER: boolean;
    RESEND_API_KEY: boolean;
    BREVO_API_KEY: boolean;
    SENDGRID_API_KEY: boolean;
  };
  smtpConfig: {
    port: number;
    tlsMode: 'implicit_tls' | 'starttls' | 'plain_or_opportunistic';
    hasValidFrom: boolean;
    configWarnings: string[];
  };
  httpsProvidersConfigured: Array<'resend' | 'brevo' | 'sendgrid'>;
  checks: {
    envConfig: EmailDiagnosticStep;
    dnsResolution: EmailDiagnosticStep;
    tcpConnection: EmailDiagnosticStep;
    smtpAuthVerify: EmailDiagnosticStep;
    httpsApiReachability: EmailDiagnosticStep;
    testSend?: EmailDiagnosticStep;
  };
  recommendations: string[];
}
