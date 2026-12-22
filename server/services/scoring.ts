import type {
  EvidenceCounts,
  RiskLevel,
  ScanFinding,
  ThreatIntelResult,
} from '../../src/types/security.ts';

/**
 * Shared documented CyberVault risk score thresholds.
 * Consistent across LinkShield, FileSentry, History, Dashboard, API, and PDF reports.
 *
 *   0 -  9 : Minimal Risk
 *  10 - 29 : Low Risk
 *  30 - 54 : Medium Risk
 *  55 - 79 : High Risk
 *  80 - 100: Critical Risk
 *
 * Note: A high numeric score reflects accumulated suspicious indicators and
 * never by itself confirms malware/maliciousness without verified evidence
 * (e.g., confirmed threat intelligence match or active antivirus signature match).
 */
export const RISK_THRESHOLDS = {
  LOW_MIN: 10,
  MEDIUM_MIN: 30,
  HIGH_MIN: 55,
  CRITICAL_MIN: 80,
} as const;

export function normalizeStoredRiskLevel(level: string | null | undefined): RiskLevel {
  if (!level) return 'Inconclusive';
  if (level === 'No Suspicious Indicators Found' || level === 'Minimal Risk') {
    return 'Minimal Risk';
  }
  if (
    level === 'Low Risk' ||
    level === 'Medium Risk' ||
    level === 'High Risk' ||
    level === 'Critical Risk' ||
    level === 'Inconclusive'
  ) {
    return level;
  }
  return 'Inconclusive';
}

export function computeRiskLevelFromScore(
  score: number,
  options: { isInconclusive?: boolean; confirmedMalicious?: boolean } = {}
): RiskLevel {
  if (options.confirmedMalicious) return 'Critical Risk';
  const safeScore = Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : 0;
  if (options.isInconclusive && safeScore < RISK_THRESHOLDS.LOW_MIN) {
    return 'Inconclusive';
  }
  if (safeScore >= RISK_THRESHOLDS.CRITICAL_MIN) return 'Critical Risk';
  if (safeScore >= RISK_THRESHOLDS.HIGH_MIN) return 'High Risk';
  if (safeScore >= RISK_THRESHOLDS.MEDIUM_MIN) return 'Medium Risk';
  if (safeScore >= RISK_THRESHOLDS.LOW_MIN) return 'Low Risk';
  return 'Minimal Risk';
}

export function isRiskContributingFinding(finding: ScanFinding): boolean {
  return (
    finding.severity !== 'info' &&
    typeof finding.riskContribution === 'number' &&
    finding.riskContribution > 0
  );
}

export function computeEvidenceCounts(
  findings: ScanFinding[] = [],
  threatIntel: ThreatIntelResult[] = []
): EvidenceCounts {
  let riskContributingFindings = 0;
  let informationalFindings = 0;
  let criticalFindings = 0;
  let highFindings = 0;
  let mediumFindings = 0;
  let lowFindings = 0;

  for (const f of findings) {
    if (isRiskContributingFinding(f)) {
      riskContributingFindings++;
    } else {
      informationalFindings++;
    }

    switch (f.severity) {
      case 'critical':
        criticalFindings++;
        break;
      case 'high':
        highFindings++;
        break;
      case 'medium':
        mediumFindings++;
        break;
      case 'low':
        lowFindings++;
        break;
      case 'info':
      default:
        break;
    }
  }

  const confirmedThreatIntelMatches = threatIntel.filter(
    (t) => t.status === 'malicious'
  ).length;

  return {
    totalEvidenceFindings: findings.length,
    riskContributingFindings,
    informationalFindings,
    criticalFindings,
    highFindings,
    mediumFindings,
    lowFindings,
    confirmedThreatIntelMatches,
  };
}
