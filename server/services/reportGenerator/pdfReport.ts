import type { PlainExplanationItem, ScanFinding, ScanRecord, ScanStageResult } from '../../../src/types/security.ts';
import {
  computeEvidenceCounts,
  isRiskContributingFinding,
  normalizeStoredRiskLevel,
} from '../scoring.ts';
import { buildPlainExplanation } from '../explanationEngine.ts';
import {
  CONTENT_W,
  createReportDocument,
  MARGIN,
  PALETTE,
  PdfLayout,
  severityColors,
  statusColors,
} from './pdfLayout.ts';

function formatStatusLabel(status: string): string {
  switch (status) {
    case 'completed_with_limitations':
      return 'Completed with Limitations';
    case 'failed':
      return 'Failed';
    default:
      return 'Completed';
  }
}

function assessmentColor(assessment: string): string {
  switch (assessment) {
    case 'Malicious':
      return PALETTE.red;
    case 'Suspicious':
      return PALETTE.amber;
    case 'Clean':
      return PALETTE.lime;
    default:
      return PALETTE.slateText;
  }
}

function drawExecutiveSummaryCard(layout: PdfLayout, scan: ScanRecord, riskLevel: string): void {
  const assessment = scan.finalAssessment || 'Inconclusive';
  const aColor = assessmentColor(assessment);
  const leftW = CONTENT_W - 168;
  const targetText = scan.target || 'Unavailable';
  const targetH = layout.measure(targetText, leftW - 16, 8.2, 'Courier', 1.4);
  const summaryH = layout.measure(scan.summary || 'No summary available.', leftW - 16, 8, 'Helvetica', 1.5);
  const cardH = Math.max(82, 20 + targetH + 8 + summaryH + 12);

  layout.ensureSpace(cardH + 8);
  const top = layout.y;
  layout.doc.rect(MARGIN, top, CONTENT_W, cardH).fillAndStroke(PALETTE.surface, PALETTE.border);
  layout.doc
    .strokeColor(PALETTE.border)
    .lineWidth(0.75)
    .moveTo(MARGIN + leftW, top + 8)
    .lineTo(MARGIN + leftW, top + cardH - 8)
    .stroke();

  layout.drawTextAt('TARGET ASSET', MARGIN + 10, top + 8, leftW - 20, {
    font: 'Helvetica-Bold',
    size: 6.4,
    color: PALETTE.subtle,
    lineBreak: false,
  });
  const usedTarget = layout.drawTextAt(targetText, MARGIN + 10, top + 18, leftW - 20, {
    font: 'Courier',
    size: 8.2,
    color: PALETTE.ink,
    lineGap: 1.4,
  });
  layout.drawTextAt(scan.summary || 'No summary available.', MARGIN + 10, top + 24 + usedTarget, leftW - 20, {
    font: 'Helvetica',
    size: 8,
    color: PALETTE.body,
    lineGap: 1.5,
  });

  const rightX = MARGIN + leftW + 12;
  const rightW = 144;
  layout.drawTextAt('FINAL ASSESSMENT', rightX, top + 8, rightW, {
    font: 'Helvetica-Bold',
    size: 6.4,
    color: PALETTE.subtle,
    lineBreak: false,
  });
  layout.drawTextAt(assessment.toUpperCase(), rightX, top + 19, rightW, {
    font: 'Helvetica-Bold',
    size: 13,
    color: aColor,
    lineBreak: false,
  });
  layout.drawTextAt(riskLevel, rightX, top + 36, rightW, {
    font: 'Helvetica-Bold',
    size: 8.2,
    color: PALETTE.ink,
    lineBreak: false,
  });
  layout.drawTextAt(`Composite Score: ${scan.riskScore} / 100`, rightX, top + 49, rightW, {
    font: 'Courier',
    size: 7.4,
    color: PALETTE.muted,
    lineBreak: false,
  });

  // Score progress bar
  const barY = top + 63;
  layout.doc.rect(rightX, barY, rightW - 4, 7).fill('#E4E4E7');
  const fillW = Math.max(0, Math.min(100, scan.riskScore)) / 100 * (rightW - 4);
  const barColor =
    scan.riskScore >= 80
      ? PALETTE.red
      : scan.riskScore >= 55
        ? '#C2410C'
        : scan.riskScore >= 30
          ? PALETTE.amberBright
          : scan.riskScore >= 10
            ? PALETTE.blue
            : PALETTE.lime;
  if (fillW > 0) {
    layout.doc.rect(rightX, barY, fillW, 7).fill(barColor);
  }

  layout.y = top + cardH + 8;
  layout.resetCursor();

  if (scan.contextualAssessment) {
    layout.drawCallout(scan.contextualAssessment, {
      title: 'CONTEXTUAL INTERPRETATION',
      bg: PALETTE.surfaceAlt,
      border: PALETTE.borderSoft,
      accentBar: aColor,
      size: 7.9,
      gapAfter: 6,
    });
  }
}

function drawFindingCards(layout: PdfLayout, findings: ScanFinding[], emptyMessage: string): void {
  if (findings.length === 0) {
    layout.drawParagraph(emptyMessage, { color: PALETTE.subtle, size: 8.2, gapAfter: 6 });
    return;
  }

  for (const f of findings) {
    const col = severityColors(f.severity);
    const impact =
      isRiskContributingFinding(f) ? `+${f.riskContribution} score` : 'Informational (+0)';
    const innerW = CONTENT_W - 22;

    const lines: Array<{ label: string; text: string; mono?: boolean }> = [
      { label: 'EXPLANATION', text: f.explanation },
      { label: 'EVIDENCE', text: f.evidence, mono: true },
    ];
    if (f.sourceLocation) lines.push({ label: 'SOURCE LOCATION', text: f.sourceLocation });
    if (f.detectionSource) lines.push({ label: 'DETECTION SOURCE', text: f.detectionSource });
    if (f.matchedSnippet) lines.push({ label: 'MATCHED SNIPPET', text: f.matchedSnippet.slice(0, 420), mono: true });
    if (f.mitigatingContext) lines.push({ label: 'MITIGATING CONTEXT', text: f.mitigatingContext });
    lines.push({ label: 'WHY IT MATTERS', text: f.whyItMatters });
    lines.push({ label: 'RECOMMENDED ACTION', text: f.recommendedAction });

    const headerTitle = `${f.name}`;
    const titleH = layout.measure(headerTitle, innerW - 140, 8.6, 'Helvetica-Bold', 1.2);
    let bodyTotal = 0;
    const measuredLines = lines.map((l) => {
      const fSize = l.mono ? 7.2 : 7.6;
      const font = l.mono ? 'Courier' : 'Helvetica';
      const lh = layout.measure(l.text, innerW - 92, fSize, font, 1.35);
      bodyTotal += lh + 4;
      return { ...l, h: lh, fSize, font };
    });
    const cardH = Math.max(44, titleH + 22 + bodyTotal + 8);

    layout.ensureSpace(Math.min(cardH, 240));
    const top = layout.y;
    layout.doc.rect(MARGIN, top, CONTENT_W, cardH).fillAndStroke(PALETTE.white, col.border);
    layout.doc.rect(MARGIN, top, 4, cardH).fill(col.fg);

    // Header bar
    const hdrH = titleH + 14;
    layout.doc.rect(MARGIN + 4, top, CONTENT_W - 4, hdrH).fill(col.bg);
    layout.drawTextAt(headerTitle, MARGIN + 12, top + 6, innerW - 150, {
      font: 'Helvetica-Bold',
      size: 8.6,
      color: PALETTE.ink,
      lineGap: 1.2,
    });
    layout.drawTextAt(
      `${f.severity.toUpperCase()} | ${impact}`,
      MARGIN + CONTENT_W - 148,
      top + 6,
      140,
      {
        font: 'Helvetica-Bold',
        size: 6.9,
        color: col.fg,
        align: 'right',
        lineBreak: false,
      }
    );

    let cy = top + hdrH + 5;
    layout.drawTextAt(
      `Category: ${f.category}   |   Confidence: ${(f.confidence || 'medium').toUpperCase()}   |   ID: ${f.id}`,
      MARGIN + 12,
      cy,
      innerW,
      {
        font: 'Helvetica',
        size: 6.8,
        color: PALETTE.subtle,
        lineBreak: false,
      }
    );
    cy += 11;

    for (const ml of measuredLines) {
      if (cy + ml.h > layout.y + cardH) break;
      layout.drawTextAt(ml.label, MARGIN + 12, cy + 0.5, 86, {
        font: 'Helvetica-Bold',
        size: 6.2,
        color: PALETTE.muted,
        lineBreak: false,
      });
      layout.drawTextAt(ml.text, MARGIN + 100, cy, innerW - 92, {
        font: ml.font as 'Helvetica' | 'Courier',
        size: ml.fSize,
        color: PALETTE.body,
        lineGap: 1.35,
      });
      cy += ml.h + 4;
    }

    layout.y = top + cardH + 6;
    layout.resetCursor();
  }
}

function drawStageTelemetryTable(layout: PdfLayout, stages: ScanStageResult[]): void {
  if (!stages || stages.length === 0) {
    layout.drawParagraph('No pipeline telemetry recorded.', { color: PALETTE.subtle });
    return;
  }
  const rows = stages.map((st) => {
    const sc = statusColors(st.status);
    const dur = st.durationMs !== undefined ? `${st.durationMs} ms` : 'N/A';
    return [
      { text: st.name, font: 'Helvetica-Bold' as const, size: 7.1, color: PALETTE.ink },
      { text: st.status.toUpperCase(), font: 'Helvetica-Bold' as const, size: 6.6, color: sc.fg },
      { text: dur, font: 'Courier' as const, size: 6.9, color: PALETTE.muted },
      { text: st.detail || '-', font: 'Helvetica' as const, size: 7, color: PALETTE.body },
    ];
  });

  layout.drawSimpleTable(
    [
      { label: 'Stage', width: 150 },
      { label: 'Status', width: 72 },
      { label: 'Duration', width: 52, align: 'right' },
      { label: 'Detail', width: CONTENT_W - 274 },
    ],
    rows
  );
}

function drawThreatIntelSection(layout: PdfLayout, scan: ScanRecord): void {
  if (!scan.threatIntel || scan.threatIntel.length === 0) {
    layout.drawParagraph('No external threat intelligence checks recorded.', { color: PALETTE.subtle });
    return;
  }
  const rows = scan.threatIntel.map((ti) => {
    const sc = statusColors(ti.status);
    const det =
      ti.detections !== undefined && ti.totalEngines !== undefined
        ? `${ti.detections}/${ti.totalEngines}`
        : 'N/A';
    const metaParts: string[] = [];
    if (ti.httpStatus) metaParts.push(`HTTP ${ti.httpStatus}`);
    if (ti.latencyMs !== undefined) metaParts.push(`${ti.latencyMs} ms`);
    const summary = `${ti.summary}${ti.referenceUrl ? `\nRef: ${ti.referenceUrl}` : ''}${ti.note ? `\nNote: ${ti.note}` : ''}`;
    return [
      { text: ti.provider, font: 'Helvetica-Bold' as const, size: 7.2, color: PALETTE.ink },
      { text: ti.status.toUpperCase(), font: 'Helvetica-Bold' as const, size: 6.6, color: sc.fg },
      { text: det, font: 'Courier' as const, size: 7, color: PALETTE.muted },
      { text: metaParts.join(' | ') || 'N/A', font: 'Courier' as const, size: 6.7, color: PALETTE.subtle },
      { text: summary, font: 'Helvetica' as const, size: 7, color: PALETTE.body },
    ];
  });

  layout.drawSimpleTable(
    [
      { label: 'Provider', width: 112 },
      { label: 'Status', width: 72 },
      { label: 'Hits', width: 42 },
      { label: 'HTTP / Time', width: 66 },
      { label: 'Result Summary', width: CONTENT_W - 292 },
    ],
    rows
  );
}

function explanationItemColors(item: PlainExplanationItem): { fg: string; bg: string; border: string } {
  if (item.kind === 'coverage' || item.kind === 'limitation') {
    return { fg: PALETTE.amber, bg: PALETTE.amberBg, border: '#FDE68A' };
  }
  if (item.kind === 'reassurance') {
    return { fg: PALETTE.lime, bg: PALETTE.limeBg, border: '#D9F99D' };
  }
  if (item.kind === 'context') {
    return { fg: PALETTE.blue, bg: PALETTE.blueBg, border: '#BFDBFE' };
  }
  return severityColors(item.severity);
}

function drawPlainExplanationSection(layout: PdfLayout, scan: ScanRecord): void {
  const px = scan.plainExplanation || buildPlainExplanation(scan);
  layout.drawCallout(`${px.overview}\n\n${px.certaintySummary}`, {
    title: 'PLAIN-LANGUAGE SUMMARY & CERTAINTY LEVEL',
    bg: PALETTE.surfaceAlt,
    border: PALETTE.border,
    accentBar: assessmentColor(scan.finalAssessment),
    size: 7.9,
    gapAfter: 7,
  });

  for (const item of px.items) {
    const col = explanationItemColors(item);
    const innerW = CONTENT_W - 22;
    const titleH = layout.measure(item.title, innerW - 155, 8.3, 'Helvetica-Bold', 1.2);
    let pointsH = 0;
    const measuredPts = item.points.map((pt) => {
      const h = layout.measure(pt, innerW - 12, 7.6, 'Helvetica', 1.45);
      pointsH += h + 3;
      return { text: pt, h };
    });
    const badgeText = item.certaintyLabel.toUpperCase();
    const badgeH = layout.measure(badgeText, 150, 6.1, 'Helvetica-Bold', 1.15);
    const hdrH = Math.max(18, Math.max(titleH, badgeH) + 10);
    const cardH = hdrH + 7 + pointsH + 5;

    layout.ensureSpace(Math.min(cardH, 220));
    const top = layout.y;
    layout.doc.rect(MARGIN, top, CONTENT_W, cardH).fillAndStroke(PALETTE.white, col.border);
    layout.doc.rect(MARGIN, top, 3.5, cardH).fill(col.fg);
    layout.doc.rect(MARGIN + 3.5, top, CONTENT_W - 3.5, hdrH).fill(col.bg);

    layout.drawTextAt(item.title, MARGIN + 11, top + 5, innerW - 155, {
      font: 'Helvetica-Bold',
      size: 8.2,
      color: PALETTE.ink,
      lineGap: 1.2,
    });
    layout.drawTextAt(badgeText, MARGIN + CONTENT_W - 158, top + 5.5, 150, {
      font: 'Helvetica-Bold',
      size: 6.1,
      color: col.fg,
      align: 'right',
      lineGap: 1.15,
    });

    let cy = top + hdrH + 6;
    for (const mp of measuredPts) {
      if (cy + mp.h > top + cardH) break;
      layout.drawTextAt('*', MARGIN + 11, cy, 8, {
        font: 'Helvetica-Bold',
        size: 8,
        color: col.fg,
        lineBreak: false,
      });
      layout.drawTextAt(mp.text, MARGIN + 20, cy, innerW - 12, {
        font: 'Helvetica',
        size: 7.6,
        color: PALETTE.body,
        lineGap: 1.45,
      });
      cy += mp.h + 3;
    }

    layout.y = top + cardH + 6;
    layout.resetCursor();
  }

  layout.drawParagraph(
    'Reading this report: Severity rates how serious an issue could be; Confidence reflects how strongly the evidence supports it; Risk Score sums weighted risk-contributing findings; Assessment is the overall interpretation.',
    { size: 7.0, color: PALETTE.subtle, gapAfter: 6 }
  );
}

function drawRecommendedActions(layout: PdfLayout, scan: ScanRecord): void {
  const px = scan.plainExplanation || buildPlainExplanation(scan);
  const actions =
    px.recommendations && px.recommendations.length > 0
      ? px.recommendations
      : Array.from(
          new Set(
            (scan.findings || [])
              .filter((f) => f.severity !== 'info' && f.recommendedAction)
              .map((f) => `[${f.severity.toUpperCase()}] ${f.recommendedAction}`)
          )
        );
  if (actions.length === 0) {
    layout.drawBulletList([
      'No urgent remediation actions are required based on the executed checks. Continue applying standard security hygiene and verify untrusted sources before opening links or documents.',
    ]);
    return;
  }
  layout.drawBulletList(actions);
}

function drawEvidenceCounters(layout: PdfLayout, scan: ScanRecord): void {
  const ec = scan.evidenceCounts || computeEvidenceCounts(scan.findings || [], scan.threatIntel || []);
  layout.drawStatsStrip([
    { label: 'Total', value: ec.totalEvidenceFindings },
    { label: 'Risk-Contrib', value: ec.riskContributingFindings, color: ec.riskContributingFindings > 0 ? PALETTE.amber : PALETTE.lime },
    { label: 'Info (+0)', value: ec.informationalFindings, color: PALETTE.slateText },
    { label: 'Critical', value: ec.criticalFindings, color: ec.criticalFindings > 0 ? PALETTE.red : PALETTE.muted },
    { label: 'High', value: ec.highFindings, color: ec.highFindings > 0 ? '#C2410C' : PALETTE.muted },
    { label: 'Medium', value: ec.mediumFindings, color: ec.mediumFindings > 0 ? PALETTE.amber : PALETTE.muted },
    { label: 'Low', value: ec.lowFindings, color: ec.lowFindings > 0 ? PALETTE.blue : PALETTE.muted },
    { label: 'TI Matches', value: ec.confirmedThreatIntelMatches, color: ec.confirmedThreatIntelMatches > 0 ? PALETTE.red : PALETTE.muted },
  ]);
}

function drawRiskBreakdown(layout: PdfLayout, scan: ScanRecord, riskLevel: string): void {
  const riskFindings = (scan.findings || []).filter(isRiskContributingFinding);
  const sum = riskFindings.reduce((s, f) => s + (f.riskContribution || 0), 0);
  layout.drawParagraph(
    'CyberVault Score Thresholds: 0-9 Minimal Risk | 10-29 Low Risk | 30-54 Medium Risk | 55-79 High Risk | 80-100 Critical Risk. Only risk-contributing findings add score points; informational observations contribute +0 pts. A high composite score reflects accumulated indicators and never confirms maliciousness without verified malware or threat-intelligence evidence.',
    { size: 7.7, color: PALETTE.muted, gapAfter: 5 }
  );
  layout.drawKeyValueTable([
    ['Composite Risk Score', `${scan.riskScore} / 100 (${riskLevel})`, false],
    ['Sum of Finding Contributions', `${sum} raw pts across ${riskFindings.length} risk-contributing finding(s)${sum !== scan.riskScore ? ` (adjusted/capped to ${scan.riskScore})` : ''}`, false],
    ['Final Assessment', scan.finalAssessment || 'Inconclusive', false],
  ]);

  if (scan.scoringNotes && scan.scoringNotes.length > 0) {
    layout.drawBulletList(scan.scoringNotes, { color: PALETTE.muted, size: 7.7 });
  }
}

function renderLinkShieldReport(layout: PdfLayout, scan: ScanRecord, riskLevel: string): void {
  const ud = scan.urlDetails;
  const riskFindings = (scan.findings || []).filter(isRiskContributingFinding);
  const infoFindings = (scan.findings || []).filter((f) => !isRiskContributingFinding(f));
  const engineVer = scan.engineVersions?.linkshield || '2.0.0';

  // 1. Cover / Report Header
  layout.drawReportBanner({
    moduleLabel: 'LINKSHIELD // URL & NETWORK TELEMETRY FORENSICS',
    title: 'Evidence-Based URL Investigation Report',
    scanId: scan.id,
    statusLabel: formatStatusLabel(scan.scanStatus),
    timestamp: scan.createdAt,
    engineLine: `LinkShield v${engineVer} | Scoring v${scan.engineVersions?.scoringModel || '2.0.0'} | ${scan.durationMs} ms`,
  });

  // 2. Executive Assessment Summary
  layout.drawSectionHeading(2, 'Executive Assessment Summary');
  drawExecutiveSummaryCard(layout, scan, riskLevel);

  // 3. Risk Scoring Breakdown & Thresholds
  layout.drawSectionHeading(3, 'Risk Scoring Breakdown & Thresholds');
  drawRiskBreakdown(layout, scan, riskLevel);

  // 4. What This Link Means for You (Non-Technical Guide)
  layout.drawSectionHeading(
    4,
    'What This Link Means for You',
    'Plain-language explanation generated directly from the actual indicators, context, and limitations of this scan.'
  );
  drawPlainExplanationSection(layout, scan);

  // 5. Recommended Actions
  layout.drawSectionHeading(5, 'Recommended Actions');
  drawRecommendedActions(layout, scan);

  // 6. Submitted vs Normalized URL
  layout.drawSectionHeading(6, 'Submitted vs Normalized URL');
  if (ud) {
    layout.drawFullWidthValueBlock('Submitted URL', ud.submittedUrl, { mono: true, size: 7.6 });
    layout.drawFullWidthValueBlock('Normalized URL', ud.normalizedUrl, { mono: true, size: 7.6 });
    if (ud.normalizationNotes && ud.normalizationNotes.length > 0) {
      layout.drawBulletList(ud.normalizationNotes, { size: 7.6, color: PALETTE.muted });
    }
  } else {
    layout.drawParagraph('URL telemetry unavailable.');
  }

  // 7. URL Structural & Component Breakdown
  layout.drawSectionHeading(7, 'URL Structural & Component Breakdown');
  if (ud) {
    layout.drawKeyValueTable([
      ['Protocol / Scheme', `${ud.protocol} (Port ${ud.port}${ud.isUnusualPort ? ' - non-standard' : ''})`, true],
      ['Hostname (ASCII)', ud.hostname, true],
      ['Hostname (Unicode / IDN)', `${ud.unicodeHostname}${ud.isIdn ? ' (IDN/Punycode detected)' : ''}`, true],
      ['Registrable Domain', ud.domain || 'N/A', true],
      ['Subdomain', ud.subdomain || '(none)', true],
      ['Public Suffix / TLD', ud.publicSuffix ? `.${ud.publicSuffix}` : 'N/A', true],
      ['Domain Classification', ud.domainClassificationLabel || ud.domainClassification || 'public_domain', false],
      ['Path', ud.path || '/', true],
      ['Fragment', ud.fragment || '(none)', true],
      ['URL Length / Encoding', `${ud.urlLength} chars | ${ud.encodedCharCount} encoded seq(s) | decode depth ${ud.encodingDepth ?? 0}${ud.hasDoubleEncoding ? ' (double-encoded)' : ''}`, false],
      ['Flags', `IP literal: ${ud.isIpLiteral ? 'Yes' : 'No'} | Shortener: ${ud.isShortener ? 'Yes' : 'No'} | Credentials (@): ${ud.hasCredentials ? 'Yes' : 'No'} | Mixed-case host: ${ud.hasMixedCaseHost ? 'Yes' : 'No'} | Trailing dot: ${ud.hasTrailingDot ? 'Yes' : 'No'}`, false],
    ]);

    if (ud.queryParams && ud.queryParams.length > 0) {
      layout.drawSimpleTable(
        [
          { label: 'Query Key', width: 130 },
          { label: 'Decoded Value', width: CONTENT_W - 130 },
        ],
        ud.queryParams.map((p) => [
          { text: p.key, font: 'Courier' as const, size: 7.2, color: PALETTE.ink },
          { text: p.value || '(empty)', font: 'Courier' as const, size: 7.1, color: PALETTE.body },
        ])
      );
    }
  }

  // 8. Redirect Parameter Analysis
  layout.drawSectionHeading(8, 'Redirect Parameter Analysis', 'Presence of a redirect parameter alone does not confirm server-side open-redirect behavior.');
  if (ud && ud.embeddedRedirects && ud.embeddedRedirects.length > 0) {
    layout.drawSimpleTable(
      [
        { label: 'Param', width: 78 },
        { label: 'Decoded Target URL', width: 205 },
        { label: 'Classification', width: 112 },
        { label: 'Context / Flags', width: CONTENT_W - 395 },
      ],
      ud.embeddedRedirects.map((er) => {
        const flags: string[] = [];
        if (er.isReservedDestination) flags.push('Reserved target');
        if (er.isIpLiteral) flags.push('IP literal');
        if (er.isDangerousScheme) flags.push('Dangerous scheme');
        if ((er.encodingDepth ?? 0) > 1) flags.push(`Enc depth ${er.encodingDepth}`);
        if (er.nestedChain?.length) flags.push(`Nested: ${er.nestedChain.join(' -> ')}`);
        return [
          { text: er.paramName, font: 'Courier' as const, size: 7.2, color: PALETTE.ink },
          { text: er.decodedUrl, font: 'Courier' as const, size: 6.9, color: PALETTE.body },
          { text: (er.classification || 'external_redirect_parameter').replace(/_/g, ' '), font: 'Helvetica-Bold' as const, size: 6.7, color: PALETTE.amber },
          { text: flags.join('; ') || 'Standard external param', font: 'Helvetica' as const, size: 6.8, color: PALETTE.muted },
        ];
      })
    );
  } else {
    layout.drawParagraph('No embedded redirect query or fragment parameters detected.', { color: PALETTE.subtle });
  }

  // 9. Live Redirect Tracing Results
  layout.drawSectionHeading(9, 'Live Redirect Tracing Results');
  if (ud?.redirectChain) {
    const rc = ud.redirectChain;
    const rcStatusLabel = (rc.redirectStatus || (rc.checked ? 'completed' : 'skipped')).replace(/_/g, ' ').toUpperCase();
    layout.drawKeyValueTable([
      ['Tracing Status', rcStatusLabel, false],
      ['Redirect Loop Detected', rc.loopDetected ? 'Yes (tracing halted safely)' : 'No', false],
      ['Observed Redirects', rc.checked ? String(rc.totalRedirects) : 'Not probed / unknown', false],
      ['Final URL', rc.finalUrl || ud.normalizedUrl, true],
      ['Duration / Code', `${rc.durationMs !== undefined ? `${rc.durationMs} ms` : 'N/A'}${rc.errorCode ? ` | ${rc.errorCode}` : ''}`, true],
      ['Notes', rc.note || rc.blockedReason || 'None', false],
    ]);

    if (rc.hops && rc.hops.length > 0) {
      layout.drawSimpleTable(
        [
          { label: 'Step', width: 38, align: 'center' },
          { label: 'HTTP', width: 42, align: 'center' },
          { label: 'Host', width: 138 },
          { label: 'Cross-Domain', width: 64, align: 'center' },
          { label: 'Hop URL', width: CONTENT_W - 282 },
        ],
        rc.hops.map((h) => [
          { text: String(h.step), font: 'Courier' as const, size: 7.1 },
          { text: String(h.statusCode), font: 'Courier' as const, size: 7.1 },
          { text: h.host, font: 'Courier' as const, size: 6.9 },
          { text: h.isCrossDomain ? 'Yes' : 'No', font: 'Helvetica-Bold' as const, size: 6.8, color: h.isCrossDomain ? PALETTE.amber : PALETTE.muted },
          { text: h.url, font: 'Courier' as const, size: 6.7 },
        ])
      );
    }
  }

  // 10. DNS Inspection Results
  layout.drawSectionHeading(10, 'DNS Inspection Results');
  if (ud?.domainInfo) {
    const di = ud.domainInfo;
    layout.drawKeyValueTable([
      ['DNS Status', `${(di.dnsStatus || di.status).toUpperCase()}${di.dnsErrorCode ? ` (${di.dnsErrorCode})` : ''}`, false],
      ['Lookup Duration', di.durationMs !== undefined ? `${di.durationMs} ms` : 'N/A', true],
      ['A Records (IPv4)', di.aRecords?.length ? di.aRecords.join(', ') : di.missingARecord ? 'None (missing A record)' : 'Unavailable', true],
      ['AAAA Records (IPv6)', di.aaaaRecords?.length ? di.aaaaRecords.join(', ') : di.missingAAAARecord ? 'None (missing AAAA record)' : 'Unavailable', true],
      ['CNAME Records', di.cnameRecords?.length ? di.cnameRecords.join(', ') : 'None', true],
      ['Nameservers (NS)', di.nameservers?.length ? di.nameservers.join(', ') : 'Unavailable', true],
      ['MX Records', di.mxRecords?.length ? di.mxRecords.join(', ') : 'None / Unavailable', true],
      ['TXT Records', di.txtRecords?.length ? di.txtRecords.slice(0, 4).join(' | ') : 'None / Unavailable', true],
      ['Registrar (RDAP)', di.registrar || 'Unavailable', false],
      ['Domain Age / Dates', di.domainAgeDays !== null ? `${di.domainAgeDays} days (Reg: ${di.registrationDate?.slice(0, 10) || 'N/A'}, Exp: ${di.expirationDate?.slice(0, 10) || 'N/A'})` : 'Unavailable', false],
      ['DNS / RDAP Note', di.note || 'None', false],
    ]);
  }

  // 11. TLS / HTTPS Certificate Results
  layout.drawSectionHeading(11, 'TLS / HTTPS Certificate Results');
  if (ud?.tlsInfo) {
    const ti = ud.tlsInfo;
    layout.drawKeyValueTable([
      ['TLS Status', `${(ti.tlsStatus || (ti.httpsUsed ? (ti.valid ? 'valid' : 'warning') : 'not_applicable')).toUpperCase()}${ti.errorCode ? ` (${ti.errorCode})` : ''}`, false],
      ['Protocol / Handshake', `${ti.protocol || 'N/A'}${ti.durationMs !== undefined ? ` | ${ti.durationMs} ms` : ''}`, true],
      ['Issuer', ti.issuer || 'Unavailable', false],
      ['Subject (CN)', ti.subject || 'Unavailable', true],
      ['Subject Alt Names (SAN)', ti.subjectAltNames?.length ? ti.subjectAltNames.join(', ') : 'Unavailable', true],
      ['Hostname Match', ti.hostnameMatch === null ? 'N/A' : ti.hostnameMatch ? 'Yes' : 'No (mismatch)', false],
      ['Validity Period', ti.validFrom && ti.validTo ? `${ti.validFrom.slice(0, 10)} to ${ti.validTo.slice(0, 10)} (${ti.daysRemaining ?? 'N/A'} day(s) remaining)` : 'Unavailable', false],
      ['Warnings', ti.warnings?.length ? ti.warnings.join(' | ') : 'None', false],
      ['Important Note', ti.note || 'HTTPS encrypts traffic in transit, but a valid certificate does not guarantee trustworthiness.', false],
    ]);
  }

  // 12. Threat Intelligence Provider Results
  layout.drawSectionHeading(12, 'Threat Intelligence Provider Results');
  drawThreatIntelSection(layout, scan);

  // 13. Evidence Summary Counters
  layout.drawSectionHeading(13, 'Evidence Summary Counters');
  drawEvidenceCounters(layout, scan);

  // 14. Risk-Contributing Findings
  layout.drawSectionHeading(14, `Risk-Contributing Findings (${riskFindings.length})`);
  drawFindingCards(layout, riskFindings, 'No risk-contributing indicators were triggered during this URL investigation.');

  // 15. Informational Observations
  layout.drawSectionHeading(15, `Informational Observations (${infoFindings.length})`, 'Informational observations contribute +0 score points and provide transparency context.');
  drawFindingCards(layout, infoFindings, 'No informational observations were recorded.');

  // 16. Inspection Pipeline Telemetry
  layout.drawSectionHeading(16, 'Inspection Pipeline Telemetry', 'Displayed 0 ms durations represent sub-millisecond operations rounded to the nearest millisecond.');
  drawStageTelemetryTable(layout, scan.stages || []);

  // 17. Inspection Limitations & Coverage Notes
  layout.drawSectionHeading(17, 'Inspection Limitations & Coverage Notes');
  if (scan.limitations && scan.limitations.length > 0) {
    layout.drawBulletList(scan.limitations, { bulletColor: PALETTE.amber, color: PALETTE.body });
  } else {
    layout.drawParagraph('All configured LinkShield checks executed without recorded limitations.', { color: PALETTE.subtle });
  }

  // 18. Technical Disclaimer & Methodology
  layout.drawSectionHeading(18, 'Technical Disclaimer & Methodology');
  layout.drawCallout(
    'CyberVault LinkShield performs static URL normalization, structural/contextual phishing analysis, SSRF-guarded DNS/TLS inspection, safe IP-pinned HTTP redirect tracing, and optional external threat-intelligence lookups. It does not render remote JavaScript or bypass authentication walls. Absence of suspicious indicators does not certify a website as safe, nor does a valid HTTPS certificate verify website legitimacy.',
    { bg: PALETTE.surfaceAlt, accentBar: PALETTE.charcoal, size: 7.7 }
  );
}

function renderFileSentryReport(layout: PdfLayout, scan: ScanRecord, riskLevel: string): void {
  const fd = scan.fileDetails;
  const riskFindings = (scan.findings || []).filter(isRiskContributingFinding);
  const infoFindings = (scan.findings || []).filter((f) => !isRiskContributingFinding(f));
  const engineVer = scan.engineVersions?.filesentry || '2.0.0';

  // 1. Cover / Report Header
  layout.drawReportBanner({
    moduleLabel: 'FILESENTRY // STATIC ARTIFACT & CONTENT FORENSICS',
    title: 'Evidence-Based File Security Inspection Report',
    scanId: scan.id,
    statusLabel: formatStatusLabel(scan.scanStatus),
    timestamp: scan.createdAt,
    engineLine: `FileSentry v${engineVer} | Scoring v${scan.engineVersions?.scoringModel || '2.0.0'} | ${scan.durationMs} ms`,
  });

  // 2. Executive Assessment Summary
  layout.drawSectionHeading(2, 'Executive Assessment Summary');
  drawExecutiveSummaryCard(layout, scan, riskLevel);

  // 3. Risk Scoring Breakdown & Thresholds
  layout.drawSectionHeading(3, 'Risk Scoring Breakdown & Thresholds');
  drawRiskBreakdown(layout, scan, riskLevel);

  // 4. What This File Means for You (Non-Technical Guide)
  layout.drawSectionHeading(
    4,
    'What This File Means for You',
    'Plain-language explanation generated directly from the actual indicators, context, and scanner coverage of this inspection.'
  );
  drawPlainExplanationSection(layout, scan);

  // 5. Recommended Actions
  layout.drawSectionHeading(5, 'Recommended Actions');
  drawRecommendedActions(layout, scan);

  // 6. File Identity & Format Profile
  layout.drawSectionHeading(6, 'File Identity & Format Profile');
  if (fd) {
    layout.drawFullWidthValueBlock('Original Filename', fd.originalFilename, { mono: true, size: 7.8 });
    layout.drawKeyValueTable([
      ['Declared Extension', fd.extension ? `.${fd.extension}` : '(none)', true],
      ['Declared MIME Type', fd.declaredMime || 'application/octet-stream', true],
      ['Detected File Type', fd.detectedType, false],
      ['Detected MIME Type', fd.detectedMime, true],
      ['File Category', fd.fileCategory, false],
      ['File Size', `${(fd.sizeBytes ?? 0).toLocaleString()} bytes`, true],
      ['Upload Timestamp (UTC)', fd.uploadTimestamp, true],
      ['Signature Match', `${fd.signatureMatch.toUpperCase()} - ${fd.signatureDetails}`, false],
      ['Leading Magic Bytes (Hex)', fd.magicBytesHex || 'N/A', true],
      ['Password / Encryption Flag', fd.isPasswordProtected ? 'Detected' : 'None observed', false],
    ]);
  }

  // 7. Cryptographic Fingerprints
  layout.drawSectionHeading(7, 'Cryptographic Fingerprints', 'Full exact hashes rendered on unbroken lines for verification and threat-intelligence lookup.');
  if (fd) {
    layout.drawFullWidthValueBlock('SHA-256 (Primary)', fd.sha256, { mono: true, size: 7.6 });
    layout.drawFullWidthValueBlock('SHA-1 (Legacy)', fd.sha1, { mono: true, size: 7.6 });
    layout.drawFullWidthValueBlock('MD5 (Legacy)', fd.md5, { mono: true, size: 7.6 });
  }

  // 8. Entropy Analysis
  layout.ensureSpace(92);
  layout.drawSectionHeading(8, 'Entropy Analysis');
  if (fd) {
    layout.ensureSpace(34);
    const barTop = layout.y;
    layout.drawTextAt(`Shannon Entropy: ${fd.entropy} / 8.0 bits/byte`, MARGIN, barTop, 260, {
      font: 'Helvetica-Bold',
      size: 8.2,
      color: PALETTE.ink,
      lineBreak: false,
    });
    const barW = 240;
    const barX = MARGIN + CONTENT_W - barW;
    layout.doc.rect(barX, barTop + 2, barW, 8).fill('#E4E4E7');
    const entFill = Math.max(0, Math.min(8, fd.entropy)) / 8 * barW;
    layout.doc.rect(barX, barTop + 2, entFill, 8).fill(fd.entropy >= 7.2 ? PALETTE.amberBright : PALETTE.lime);
    layout.y = barTop + 16;
    layout.resetCursor();
    layout.drawCallout(
      fd.entropyNote ||
        'Entropy measures byte randomness (0-8 bits/byte). Compressed documents, images, and archives normally show high entropy (7.2-7.95). High entropy alone does not confirm encryption, obfuscation, or malware.',
      { bg: PALETTE.surfaceAlt, accentBar: fd.entropy >= 7.2 ? PALETTE.amberBright : PALETTE.lime, size: 7.7 }
    );
  }

  // 9. Document Metadata
  layout.drawSectionHeading(9, 'Document Metadata');
  if (fd?.metadata && Object.keys(fd.metadata).length > 0) {
    layout.drawKeyValueTable(
      Object.entries(fd.metadata).map(([k, v]) => [
        k,
        Array.isArray(v) ? v.join(', ') : String(v),
        false,
      ])
    );
  } else {
    layout.drawParagraph(fd?.metadataLimitation || 'No embedded document or EXIF metadata attributes were extracted.', {
      color: PALETTE.subtle,
    });
  }

  // 10. Content Extraction Status & Statistics
  layout.drawSectionHeading(10, 'Content Extraction Status & Statistics');
  const ca = fd?.contentAnalysis;
  if (ca) {
    layout.drawKeyValueTable([
      ['Extraction Status', ca.extractionStatus.toUpperCase(), false],
      ['Extractor Used', ca.extractorUsed, true],
      ['Content Type Detected', ca.contentTypeDetected, false],
      ['Pages / Lines / Words / Chars', `${ca.pageCount ?? 'N/A'} page(s) | ${ca.lineCount.toLocaleString()} line(s) | ${ca.wordCount.toLocaleString()} word(s) | ${ca.charCount.toLocaleString()} char(s)`, true],
      ['Truncated by Safety Limit', ca.truncated ? 'Yes' : 'No', false],
      ['OCR Availability', ca.ocrAvailable ? 'Available' : 'Unavailable (tesseract not installed)', false],
      ['Extraction Summary', ca.summary, false],
    ]);
    if (ca.ocrNote) layout.drawParagraph(`OCR Note: ${ca.ocrNote}`, { size: 7.5, color: PALETTE.muted });
  } else {
    layout.drawParagraph('No content extraction record available.', { color: PALETTE.subtle });
  }

  // 11. PDF Structural Security Features & Embedded Attachments
  layout.drawSectionHeading(11, 'PDF Structural Security Features & Embedded Attachments');
  if (fd?.pdfSecurityFeatures) {
    const pf = fd.pdfSecurityFeatures;
    layout.drawKeyValueTable([
      ['PDF Version / Pages', `${pf.pdfVersion || 'Unknown'} | ${pf.pageCount ?? 'N/A'} page(s)`, true],
      ['Encryption (/Encrypt)', pf.encrypted ? 'Present' : 'Not detected', false],
      ['Embedded Files (/EmbeddedFile)', pf.hasEmbeddedFiles ? `Detected (${pf.embeddedFileCount})` : 'None detected', false],
      ['JavaScript (/JavaScript or /JS)', pf.hasJavaScript ? 'Detected' : 'None detected', false],
      ['Auto-Action (/OpenAction / /AA)', pf.hasOpenAction || pf.hasAdditionalActions ? 'Detected' : 'None detected', false],
      ['Launch Action (/Launch)', pf.hasLaunchAction ? 'Detected' : 'None detected', false],
      ['URI Annotations (/URI)', String(pf.uriAnnotationCount), true],
    ]);

    const atts = fd.embeddedAttachments || pf.attachments || [];
    if (atts.length > 0) {
      layout.drawSimpleTable(
        [
          { label: 'Attachment Name', width: 120 },
          { label: 'MIME Type', width: 70 },
          { label: 'Size (B)', width: 46, align: 'right' },
          { label: 'Status', width: 56 },
          { label: 'SHA-256 / Disclosure', width: CONTENT_W - 292 },
        ],
        atts.map((a) => [
          { text: a.name, font: 'Courier' as const, size: 6.9, color: PALETTE.ink },
          { text: a.subtypeMime || 'Unknown', font: 'Courier' as const, size: 6.8 },
          {
            text:
              a.extractedSizeBytes !== null
                ? a.extractedSizeBytes.toLocaleString()
                : a.declaredSizeBytes !== null
                  ? `${a.declaredSizeBytes.toLocaleString()}*`
                  : 'N/A',
            font: 'Courier' as const,
            size: 6.9,
          },
          {
            text: a.inspectionStatus.toUpperCase(),
            font: 'Helvetica-Bold' as const,
            size: 6.4,
            color: a.inspectionStatus === 'inspected' ? PALETTE.lime : PALETTE.amber,
          },
          {
            text: `${a.sha256 ? `SHA-256: ${a.sha256}\n` : ''}${a.note}`,
            font: a.sha256 ? ('Courier' as const) : ('Helvetica' as const),
            size: 6.3,
            color: PALETTE.body,
          },
        ])
      );
    }
  } else {
    layout.drawParagraph('Not applicable (artifact is not a PDF document).', { color: PALETTE.subtle });
  }

  // 12. Archive Structure
  layout.drawSectionHeading(12, 'Archive Structure');
  if (fd?.archiveSummary?.isArchive) {
    const ar = fd.archiveSummary;
    layout.drawKeyValueTable([
      ['Archive Format', ar.format, false],
      ['Deep Inspection Supported', ar.supported ? 'Yes' : 'Limited / Unsupported', false],
      ['Total Entries', String(ar.totalEntries), true],
      ['Total Uncompressed Size', `${ar.totalUncompressedBytes.toLocaleString()} bytes`, true],
      ['Max Compression Ratio', `${ar.maxCompressionRatio}:1`, true],
      ['Limitation', ar.limitation || 'None', false],
    ]);
    if (ar.entries.length > 0) {
      layout.drawSimpleTable(
        [
          { label: 'Entry Path', width: 230 },
          { label: 'Size (B)', width: 64, align: 'right' },
          { label: 'Comp (B)', width: 64, align: 'right' },
          { label: 'Flags', width: CONTENT_W - 358 },
        ],
        ar.entries.slice(0, 25).map((e) => [
          { text: e.name, font: 'Courier' as const, size: 6.8 },
          { text: e.size.toLocaleString(), font: 'Courier' as const, size: 6.8 },
          { text: e.compressedSize.toLocaleString(), font: 'Courier' as const, size: 6.8 },
          {
            text: e.suspiciousReasons.join('; ') || (e.isEncrypted ? 'Encrypted' : 'Normal'),
            font: 'Helvetica' as const,
            size: 6.8,
            color: e.suspiciousReasons.length > 0 ? PALETTE.amber : PALETTE.muted,
          },
        ])
      );
    }
  } else {
    layout.drawParagraph('Artifact is not an archive container.', { color: PALETTE.subtle });
  }

  // 13. Extracted URLs & LinkShield Results
  layout.drawSectionHeading(13, 'Extracted URLs & LinkShield Results');
  if (ca && ca.extractedUrls.length > 0) {
    layout.drawSimpleTable(
      [
        { label: 'Extracted URL', width: 215 },
        { label: 'Source', width: 72 },
        { label: 'Assessment', width: 70 },
        { label: 'Score', width: 38, align: 'right' },
        { label: 'Context / Indicators', width: CONTENT_W - 395 },
      ],
      ca.extractedUrls.slice(0, 20).map((u) => [
        { text: u.normalizedUrl, font: 'Courier' as const, size: 6.6, color: u.suspicious ? PALETTE.amber : PALETTE.body },
        { text: u.source, font: 'Helvetica' as const, size: 6.6, color: PALETTE.muted },
        { text: u.finalAssessment, font: 'Helvetica-Bold' as const, size: 6.7, color: assessmentColor(u.finalAssessment) },
        { text: `${u.riskScore}`, font: 'Courier' as const, size: 6.9 },
        { text: `${u.domainClassification ? `[${u.domainClassification}] ` : ''}${u.indicators.slice(0, 3).join('; ') || 'No risk indicators'}`, font: 'Helvetica' as const, size: 6.6 },
      ])
    );
  } else {
    layout.drawParagraph('No embedded URLs were extracted from the inspected content.', { color: PALETTE.subtle });
  }

  // 14. Contextual Content Analysis & Mitigating Context
  layout.drawSectionHeading(14, 'Contextual Content Analysis & Mitigating Context');
  if (ca) {
    layout.drawParagraph(
      `Content indicators detected: ${ca.indicators.length}. Content analysis score: ${ca.analysisScore}/100 (capped conservatively so wording alone never confirms malware).`,
      { size: 8, color: PALETTE.body }
    );
    if (ca.mitigatingContext && ca.mitigatingContext.length > 0) {
      for (const mc of ca.mitigatingContext) {
        layout.drawCallout(`${mc.explanation}\nMatched phrases: ${mc.matchedPhrases.join(', ')}`, {
          title: `MITIGATING CONTEXT: ${mc.label.toUpperCase()}`,
          bg: PALETTE.blueBg,
          border: '#BFDBFE',
          accentBar: PALETTE.blue,
          titleColor: PALETTE.blue,
          size: 7.5,
        });
      }
    }
  } else {
    layout.drawParagraph('Content analysis was not executed.', { color: PALETTE.subtle });
  }

  // 15. Malware & Pattern-Based Analysis (Distinct Engine Separation)
  layout.drawSectionHeading(15, 'Malware & Pattern-Based Analysis', 'Each engine is reported separately. Built-in JS pattern matching is NOT native YARA. Unavailable engines are never treated as a clean verdict.');
  const mi = fd?.malwareInspection;
  if (mi) {
    const tiSummary = (scan.threatIntel || []).map((t) => `${t.provider}: ${t.status.toUpperCase()}`).join(' | ') || 'Not checked';
    layout.drawSimpleTable(
      [
        { label: 'Inspection Layer', width: 145 },
        { label: 'Status', width: 82 },
        { label: 'Engine / Details', width: CONTENT_W - 227 },
      ],
      [
        [
          { text: 'ClamAV Antivirus', font: 'Helvetica-Bold' as const, size: 7.2 },
          { text: mi.clamav.status.toUpperCase(), font: 'Helvetica-Bold' as const, size: 6.7, color: statusColors(mi.clamav.status).fg },
          { text: `${mi.clamav.message}${mi.clamav.signatureVersion ? ` (DB: ${mi.clamav.signatureVersion})` : ''}`, size: 7 },
        ],
        [
          { text: 'Native YARA Engine', font: 'Helvetica-Bold' as const, size: 7.2 },
          { text: (mi.yara.nativeEngineStatus || (mi.yara.nativeBinaryAvailable ? 'executed' : 'unavailable')).toUpperCase(), font: 'Helvetica-Bold' as const, size: 6.7, color: statusColors(mi.yara.nativeEngineStatus || (mi.yara.nativeBinaryAvailable ? 'executed' : 'unavailable')).fg },
          { text: mi.yara.nativeBinaryAvailable ? 'Native YARA CLI executed against uploaded artifact.' : 'Native YARA binary is not installed on this host.', size: 7 },
        ],
        [
          { text: 'Built-in JS Pattern Matcher', font: 'Helvetica-Bold' as const, size: 7.2 },
          { text: (mi.yara.builtinMatcherStatus || (mi.yara.available ? 'completed' : 'skipped')).toUpperCase(), font: 'Helvetica-Bold' as const, size: 6.7, color: statusColors(mi.yara.builtinMatcherStatus || (mi.yara.available ? 'completed' : 'skipped')).fg },
          { text: `${mi.yara.rulesLoaded} rule(s) evaluated, ${mi.yara.matches.length} match(es). Distinct from native YARA.`, size: 7 },
        ],
        [
          { text: 'Threat Intelligence (Hash)', font: 'Helvetica-Bold' as const, size: 7.2 },
          { text: (scan.threatIntel?.[0]?.status || 'disabled').toUpperCase(), font: 'Helvetica-Bold' as const, size: 6.7, color: statusColors(scan.threatIntel?.[0]?.status || 'disabled').fg },
          { text: tiSummary, size: 7 },
        ],
      ]
    );
    layout.drawCallout(mi.coverageNote, {
      title: 'SCANNER COVERAGE DISCLOSURE',
      bg: PALETTE.amberBg,
      border: '#FDE68A',
      accentBar: PALETTE.amberBright,
      titleColor: PALETTE.amber,
      size: 7.6,
    });
  }

  // 16. Evidence Summary Counters
  layout.drawSectionHeading(16, 'Evidence Summary Counters');
  drawEvidenceCounters(layout, scan);

  // 17. Risk-Contributing Findings
  layout.drawSectionHeading(17, `Risk-Contributing Findings (${riskFindings.length})`);
  drawFindingCards(layout, riskFindings, 'No risk-contributing indicators were flagged during static inspection.');

  // 18. Informational Observations
  layout.drawSectionHeading(18, `Informational Observations (${infoFindings.length})`, 'Informational observations contribute +0 score points.');
  drawFindingCards(layout, infoFindings, 'No informational observations were recorded.');

  // 19. Inspection Pipeline Telemetry
  layout.drawSectionHeading(19, 'Inspection Pipeline Telemetry', 'Displayed 0 ms durations represent sub-millisecond operations rounded to the nearest millisecond.');
  drawStageTelemetryTable(layout, scan.stages || []);

  // 20. Limitations, Coverage Notes & Technical Disclaimer
  layout.drawSectionHeading(20, 'Limitations, Coverage Notes & Technical Disclaimer');
  if (scan.limitations && scan.limitations.length > 0) {
    layout.drawBulletList(scan.limitations, { bulletColor: PALETTE.amber, color: PALETTE.body });
  }
  layout.drawCallout(
    'CyberVault FileSentry performs static file fingerprinting, format/metadata validation, structural inspection, safe text/URL extraction, and optional antivirus/YARA/threat-intelligence checks. Uploaded files, scripts, macros, and extracted URLs are never executed or visited automatically. Absence of suspicious indicators does not certify a file as safe or malware-free.',
    { bg: PALETTE.surfaceAlt, accentBar: PALETTE.charcoal, size: 7.7 }
  );
}

export function generateScanPdfBuffer(scan: ScanRecord): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const isFile = scan.module === 'file';
    const moduleName = isFile ? 'FileSentry' : 'LinkShield';
    const doc = createReportDocument(
      `CyberVault Forensic Report - ${scan.id}`,
      `${moduleName} Investigation Report`
    );

    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const accent = isFile ? '#65A30D' : '#D97706';
    const riskLevel = normalizeStoredRiskLevel(scan.riskLevel);
    const layout = new PdfLayout(doc, accent);

    try {
      if (isFile) {
        renderFileSentryReport(layout, scan, riskLevel);
      } else {
        renderLinkShieldReport(layout, scan, riskLevel);
      }
      layout.applyRunningHeadersAndFooters(scan.id, moduleName);
      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}
