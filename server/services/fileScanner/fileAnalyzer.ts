import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { sanitizeDisplayFilename } from '../../security/fileSafety.ts';
import { computeHashesAndEntropy } from './hasher.ts';
import { detectFileSignature } from './magicBytes.ts';
import { extractFileMetadata } from './metadataExtractor.ts';
import { inspectArchiveFile } from './archiveInspector.ts';
import { extractFileContent } from './contentExtractor.ts';
import { analyzeExtractedContent } from './contentAnalyzer.ts';
import { runClamAvScan } from './clamavScanner.ts';
import { runYaraScan } from './yaraScanner.ts';
import { lookupFileHashReputation } from '../threatIntelligence/provider.ts';
import {
  computeEvidenceCounts,
  computeRiskLevelFromScore,
} from '../scoring.ts';
import { buildPlainExplanation } from '../explanationEngine.ts';
import type {
  FileAnalysisDetails,
  FinalAssessment,
  MalwareInspectionSummary,
  RiskLevel,
  ScanFinding,
  ScanRecord,
  ScanStageResult,
  ScanStatus,
} from '../../../src/types/security.ts';

export interface AnalyzeFileInput {
  tempFilePath: string;
  originalFilename: string;
  declaredMime: string;
  enableExternalIntel: boolean;
}

const EXECUTABLE_EXTENSIONS = new Set([
  'exe', 'dll', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse',
  'wsf', 'wsh', 'hta', 'msi', 'com', 'pif', 'apk', 'jar', 'elf', 'sys', 'cpl',
]);

const MACRO_EXTENSIONS = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'ppt']);

export function computeFileRiskFromScore(
  score: number,
  isInconclusive: boolean,
  malwareConfirmed = false
): RiskLevel {
  return computeRiskLevelFromScore(score, {
    isInconclusive,
    confirmedMalicious: malwareConfirmed,
  });
}

export function deriveFileFinalAssessment(params: {
  malwareConfirmed: boolean;
  hasSuspiciousIndicators: boolean;
  isUnsupported: boolean;
  isInconclusive: boolean;
  sizeBytes: number;
  extractionStatus: string;
  clamavAvailable: boolean;
  yaraAvailable: boolean;
}): FinalAssessment {
  if (params.malwareConfirmed) return 'Malicious';
  if (params.hasSuspiciousIndicators) return 'Suspicious';
  if (params.sizeBytes === 0) return 'Inconclusive';
  if (params.isUnsupported) return 'Unsupported';
  if (
    params.extractionStatus === 'password_protected' ||
    params.extractionStatus === 'corrupted' ||
    params.isInconclusive
  ) {
    return 'Inconclusive';
  }
  // Never falsely label a file Clean if neither antivirus nor YARA ran
  if (!params.clamavAvailable && !params.yaraAvailable) {
    return 'Inconclusive';
  }
  return 'Clean';
}

function addDeduplicatedFinding(
  findings: ScanFinding[],
  seenIds: Set<string>,
  finding: ScanFinding
): void {
  if (seenIds.has(finding.id)) return;
  seenIds.add(finding.id);
  findings.push(finding);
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

export async function analyzeUploadedFile(
  input: AnalyzeFileInput
): Promise<ScanRecord> {
  const start = Date.now();
  const scanId = `fs_${crypto.randomUUID().slice(0, 12)}`;
  const uploadTimestamp = new Date().toISOString();
  const stages: ScanStageResult[] = [];
  const findings: ScanFinding[] = [];
  const seenFindingIds = new Set<string>();
  const limitations: string[] = [];

  const s1Start = Date.now();
  const s1Iso = new Date(s1Start).toISOString();
  const safeName = sanitizeDisplayFilename(input.originalFilename);
  const rawExt = path.extname(safeName).replace(/^\./, '').toLowerCase();
  const stat = fs.statSync(input.tempFilePath);
  const sizeBytes = stat.size;

  // Stage 01: Receiving File
  stages.push(
    makeStage(
      '01 Receiving File',
      'completed',
      `Stored isolated temporary copy (${sizeBytes.toLocaleString()} bytes) outside web root.`,
      s1Start,
      s1Iso
    )
  );

  // Stage 02: Validating File
  const s2Start = Date.now();
  const s2Iso = new Date(s2Start).toISOString();
  const validReadable = stat.isFile() && sizeBytes >= 0;
  stages.push(
    makeStage(
      '02 Validating File',
      sizeBytes === 0 ? 'warning' : validReadable ? 'completed' : 'failed',
      sizeBytes === 0
        ? 'Empty 0-byte artifact received; payload checks will be limited.'
        : `Validated file readability and sanitized display filename (${safeName}).`,
      s2Start,
      s2Iso
    )
  );

  // Read header bytes (up to 64KB for ISO/magic detection)
  const s3Start = Date.now();
  const s3Iso = new Date(s3Start).toISOString();
  const headerLen = Math.min(sizeBytes, 65536);
  const headerBuf = Buffer.alloc(headerLen);
  if (headerLen > 0) {
    const fd = fs.openSync(input.tempFilePath, 'r');
    try {
      fs.readSync(fd, headerBuf, 0, headerLen, 0);
    } finally {
      fs.closeSync(fd);
    }
  }

  // Stage 03: Identifying File Format
  const sig = detectFileSignature(headerBuf, rawExt);
  let signatureMatch: FileAnalysisDetails['signatureMatch'] = 'unknown';
  let signatureDetails = '';
  let isUnsupportedFormat = false;

  if (sizeBytes === 0) {
    signatureMatch = 'unknown';
    signatureDetails = 'File is 0 bytes; no magic-byte header exists to identify format.';
    limitations.push('Empty 0-byte artifact contains no payload or magic-byte header.');
  } else if (sig.expectedExtensions.length > 0) {
    if (!rawExt || sig.expectedExtensions.includes(rawExt)) {
      signatureMatch = sig.isTextLike ? 'generic_text' : 'matched';
      signatureDetails = `File signature (${sig.detectedType}) aligns with declared extension${rawExt ? ` (.${rawExt})` : ''}.`;
    } else {
      signatureMatch = 'mismatch';
      signatureDetails = `Declared extension .${rawExt} conflicts with detected binary signature (${sig.detectedType}).`;
    }
  } else {
    signatureMatch = 'unknown';
    isUnsupportedFormat = sig.detectedType === 'Unrecognized Binary Format';
    signatureDetails = `Unrecognized magic bytes (${sig.magicBytesHex.slice(0, 16) || 'none'}); deep format parser unavailable.`;
    limitations.push(
      `Format "${sig.detectedType}" is not covered by a deep structural parser; hashing, magic-byte inspection, entropy, ClamAV (when available), and built-in pattern matching checks still ran.`
    );
  }

  stages.push(
    makeStage(
      '03 Identifying File Format',
      signatureMatch === 'mismatch' ? 'warning' : isUnsupportedFormat ? 'unavailable' : 'completed',
      `${sig.detectedType} (${sig.detectedMime})`,
      s3Start,
      s3Iso
    )
  );

  // Stage 04: Calculating Cryptographic Fingerprints
  const s4Start = Date.now();
  const s4Iso = new Date(s4Start).toISOString();
  const { sha256, sha1, md5, entropy } = computeHashesAndEntropy(input.tempFilePath);
  stages.push(
    makeStage(
      '04 Calculating Cryptographic Fingerprints',
      'completed',
      `SHA-256 ${sha256.slice(0, 16)}... · Shannon entropy ${entropy}/8.0`,
      s4Start,
      s4Iso
    )
  );

  // Stage 05: Inspecting Metadata
  const s5Start = Date.now();
  const s5Iso = new Date(s5Start).toISOString();
  const metaResult = extractFileMetadata(
    input.tempFilePath,
    sig.detectedType,
    sig.isTextLike
  );
  if (metaResult.limitation) {
    limitations.push(metaResult.limitation);
  }
  stages.push(
    makeStage(
      '05 Inspecting Metadata',
      metaResult.supported
        ? metaResult.limitation
          ? 'warning'
          : 'completed'
        : 'unavailable',
      metaResult.supported
        ? `Extracted ${Object.keys(metaResult.metadata).length} metadata attribute(s).`
        : metaResult.limitation || 'Metadata parser unavailable for format.',
      s5Start,
      s5Iso
    )
  );

  // Stage 06: Extracting File Contents
  const s6Start = Date.now();
  const s6Iso = new Date(s6Start).toISOString();
  const archive = inspectArchiveFile(input.tempFilePath, sig.detectedType, rawExt);
  if (archive.isArchive && archive.limitation) {
    limitations.push(archive.limitation);
  }

  const isPasswordProtected =
    metaResult.isPasswordProtected || archive.hasEncryptedEntries;

  const extraction = await extractFileContent({
    filePath: input.tempFilePath,
    extension: rawExt,
    detectedType: sig.detectedType,
    fileCategory: sig.fileCategory,
    sizeBytes,
    isTextLike: sig.isTextLike,
    isPasswordProtected,
  });

  if (extraction.pageCount !== null && extraction.pageCount !== undefined) {
    if (metaResult.metadata['Page Count'] === undefined) {
      metaResult.metadata['Page Count'] = extraction.pageCount;
    }
    if (metaResult.pdfSecurityFeatures) {
      metaResult.pdfSecurityFeatures.pageCount = extraction.pageCount;
    }
  }

  if (extraction.limitation) {
    limitations.push(extraction.limitation);
  }

  stages.push(
    makeStage(
      '06 Extracting File Contents',
      extraction.extractionStatus === 'extracted'
        ? 'completed'
        : extraction.extractionStatus === 'partial'
          ? 'warning'
          : extraction.extractionStatus === 'unsupported'
            ? 'unavailable'
            : extraction.extractionStatus === 'corrupted'
              ? 'failed'
              : 'skipped',
      extraction.extractionStatus === 'extracted'
        ? `Extracted ${extraction.wordCount.toLocaleString()} word(s)${extraction.pageCount ? ` across ${extraction.pageCount} page(s)` : ''} and ${extraction.discoveredUrls.length} URL candidate(s) using ${extraction.extractorUsed}.`
        : extraction.limitation || `Status: ${extraction.extractionStatus}`,
      s6Start,
      s6Iso
    )
  );

  // Stage 07: Analysing Text and Embedded URLs
  const s7Start = Date.now();
  const s7Iso = new Date(s7Start).toISOString();
  const contentAnalysis = await analyzeExtractedContent(extraction, {
    enableExternalIntel: input.enableExternalIntel,
  });

  for (const ind of contentAnalysis.indicators) {
    const scoreBySeverity: Record<typeof ind.severity, number> = {
      info: 0,
      low: 10,
      medium: 20,
      high: 28,
      critical: 45,
    };
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: ind.id,
      name: ind.label,
      severity: ind.severity,
      category: 'Content Analysis',
      confidence: ind.confidence,
      riskContribution: scoreBySeverity[ind.severity],
      explanation: ind.explanation,
      evidence:
        ind.matchedTerms.length > 0
          ? `Matched cues: ${ind.matchedTerms.join(', ')}`
          : 'Contextual content combination matched.',
      whyItMatters:
        ind.whyItMatters ||
        'Deceptive documents, phishing notices, and spam attachments often embed urgent wording, credential requests, or malicious links without executing binary code.',
      recommendedAction:
        ind.recommendedAction ||
        'Do not click links or submit personal/financial data requested inside this document. Verify the sender out-of-band.',
      detectionSource: ind.detectionSource,
      matchedSnippet: ind.snippet,
      sourceLocation: ind.sourceLocation,
      mitigatingContext: ind.mitigatingContext,
    });
  }

  stages.push(
    makeStage(
      '07 Analysing Text and Embedded URLs',
      extraction.extractionStatus === 'unsupported'
        ? 'unavailable'
        : extraction.extractionStatus === 'password_protected' ||
            extraction.extractionStatus === 'corrupted' ||
            extraction.extractionStatus === 'empty'
          ? 'skipped'
          : contentAnalysis.suspiciousContentDetected
            ? 'warning'
            : 'completed',
      contentAnalysis.summary,
      s7Start,
      s7Iso
    )
  );

  // Stage 08: Inspecting File Structure
  const s8Start = Date.now();
  const s8Iso = new Date(s8Start).toISOString();
  const hasDoubleExtension =
    /\.[a-z0-9]{2,5}\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|msi|apk)$/i.test(safeName);
  const isExecutable =
    sig.fileCategory === 'Executable' || EXECUTABLE_EXTENSIONS.has(rawExt);
  const hasMacros = metaResult.hasMacros || MACRO_EXTENSIONS.has(rawExt);
  const hasEmbeddedScripts = metaResult.hasEmbeddedScripts;

  let isInconclusive = false;

  if (sizeBytes === 0) {
    isInconclusive = true;
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'empty_file',
      name: 'Empty (0-Byte) File',
      severity: 'info',
      category: 'File Structure',
      confidence: 'high',
      riskContribution: 0,
      explanation: 'The uploaded file contains 0 bytes of data.',
      evidence: `Filename: ${safeName}, Size: 0 bytes, SHA-256: ${sha256}`,
      whyItMatters:
        'Zero-byte files cannot execute code, but an empty upload often indicates a broken export, stripped attachment, or truncated artifact.',
      recommendedAction:
        'Verify the source artifact was uploaded intact and re-submit if unexpected.',
      detectionSource: 'FileSentry Validation Engine',
    });
  }

  if (signatureMatch === 'mismatch') {
    const isExeSpoof = sig.fileCategory === 'Executable';
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'extension_spoofing',
      name: isExeSpoof
        ? 'Executable Masquerading as Non-Executable Extension'
        : 'File Signature / Extension Mismatch',
      severity: isExeSpoof ? 'critical' : 'high',
      category: 'Signature Spoofing',
      confidence: 'high',
      riskContribution: isExeSpoof ? 65 : 35,
      explanation: `The file extension ".${rawExt}" does not match the actual binary header detected inside the file (${sig.detectedType}).`,
      evidence: `Declared extension: .${rawExt} | Declared MIME: ${input.declaredMime || 'unknown'} | Magic bytes: ${sig.magicBytesHex.slice(0, 24)} | Detected: ${sig.detectedType}`,
      whyItMatters:
        'Attackers routinely rename executable binaries or scripts with document/image extensions (e.g., .pdf or .jpg) to deceive users into opening malicious payloads.',
      recommendedAction:
        'Do not open this file. Quarantine it and verify its provenance with the sender through an out-of-band channel.',
      detectionSource: 'FileSentry Magic-Byte Inspector',
    });
  }

  if (hasDoubleExtension) {
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'double_extension',
      name: 'Double File Extension Pattern',
      severity: 'high',
      category: 'Masquerading',
      confidence: 'high',
      riskContribution: 45,
      explanation:
        'The filename uses stacked extensions ending in an executable or script suffix.',
      evidence: `Filename: ${safeName}`,
      whyItMatters:
        'Operating systems that hide known extensions by default may display only the inner document extension while executing the trailing program extension.',
      recommendedAction:
        'Treat as high risk; inspect in an isolated sandbox and do not launch directly.',
      detectionSource: 'FileSentry Filename Inspector',
    });
  }

  if (isExecutable) {
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'executable_format',
      name: 'Executable or Active Code Format',
      severity: 'medium',
      category: 'Executable Indicators',
      confidence: 'high',
      riskContribution: 30,
      explanation: `The file is identified as an executable binary or active script container (${sig.detectedType}).`,
      evidence: `Category: ${sig.fileCategory}, Extension: .${rawExt || 'none'}, Magic: ${sig.magicBytesHex.slice(0, 16) || 'text'}`,
      whyItMatters:
        'Executable binaries and installers can modify system files, establish persistence, or access local credentials when run.',
      recommendedAction:
        'Only execute binaries from verified publishers with valid code signatures; verify SHA-256 against the vendor checksum.',
      detectionSource: 'FileSentry Static Structure Inspector',
    });
  }

  if (hasMacros) {
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'macro_enabled_document',
      name: 'Office Macro Indicators Detected',
      severity: 'high',
      category: 'Embedded Macros',
      confidence: 'high',
      riskContribution: 35,
      explanation:
        'The document uses a macro-enabled format or contains VBA macro binary storage.',
      evidence:
        metaResult.anomalies.find((a) => /macro|vba/i.test(a)) ||
        `Macro-capable extension (.${rawExt})`,
      whyItMatters:
        'Malicious Office documents frequently use VBA macros to download and execute secondary payloads upon opening.',
      recommendedAction:
        'Keep macros disabled by default and inspect VBA project source safely before trusting the document.',
      detectionSource: 'FileSentry Metadata & OOXML Inspector',
    });
  }

  if (hasEmbeddedScripts) {
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'embedded_scripts',
      name: 'Embedded Script or Active Content Indicators',
      severity: 'high',
      category: 'Embedded Scripts',
      confidence: 'high',
      riskContribution: 35,
      explanation:
        'Static inspection detected script execution directives or dynamic code evaluation patterns.',
      evidence:
        metaResult.anomalies
          .filter((a) => /script|javascript|eval|obfuscation/i.test(a))
          .join('; ') || 'Script markers detected in content stream',
      whyItMatters:
        'Embedded JavaScript in PDFs/SVGs or obfuscated evaluation calls in scripts can trigger unauthorized actions or browser exploits.',
      recommendedAction:
        'Open only in a hardened viewer with JavaScript disabled, or review the plain source in a text editor.',
      detectionSource: 'FileSentry Static Structure Inspector',
    });
  }

  if (isPasswordProtected) {
    isInconclusive = true;
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'encrypted_protected_artifact',
      name: 'Encrypted or Password-Protected Content',
      severity: 'low',
      category: 'Inspection Coverage',
      confidence: 'high',
      riskContribution: 10,
      explanation:
        'Password protection or stream encryption prevents static parsers from inspecting encrypted inner content.',
      evidence:
        metaResult.limitation ||
        archive.limitation ||
        'Encrypted document or archive header flags present.',
      whyItMatters:
        'Encrypted attachments are frequently used both for legitimate confidentiality and to evade automated security gateways.',
      recommendedAction:
        'Verify the sender out-of-band and inspect extracted contents inside an isolated environment.',
      detectionSource: 'FileSentry Static Structure Inspector',
    });
  }

  if (metaResult.embeddedAttachments && metaResult.embeddedAttachments.length > 0) {
    const atts = metaResult.embeddedAttachments;
    const uninspectedCount = atts.filter((a) => a.inspectionStatus !== 'inspected').length;
    const attSummaryLines = atts
      .slice(0, 5)
      .map((a) => {
        const sizeLabel =
          a.extractedSizeBytes !== null
            ? `${a.extractedSizeBytes.toLocaleString()} B`
            : a.declaredSizeBytes !== null
              ? `${a.declaredSizeBytes.toLocaleString()} B declared`
              : 'size unknown';
        const mimeLabel = a.subtypeMime || 'MIME unknown';
        const hashLabel = a.sha256 ? ` · SHA-256 ${a.sha256.slice(0, 16)}...` : '';
        return `${a.name} (${mimeLabel}, ${sizeLabel}${hashLabel})`;
      })
      .join('; ');
    const disclosureNote =
      uninspectedCount > 0
        ? 'Embedded attachment detected; attachment content was not inspected.'
        : 'All detected attachments were inspected statically.';
    if (uninspectedCount > 0) {
      limitations.push(
        `Embedded attachment detected; attachment content was not inspected (${atts.length} attachment(s) referenced in PDF).`
      );
    }
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'pdf_embedded_file_attachment',
      name: `PDF Embedded File Attachment (${atts.length})`,
      severity: 'medium',
      category: 'Structural Anomaly',
      confidence: 'high',
      riskContribution: 15,
      explanation: `PDF contains ${atts.length} embedded file attachment reference(s) (/EmbeddedFile). ${disclosureNote} Presence of an embedded attachment is a structural indicator—not confirmation of malware.`,
      evidence: `Attachments (${atts.length}): ${attSummaryLines}`,
      whyItMatters:
        'Embedded files inside PDFs are legitimately used for portfolios, spreadsheets, or invoices, but attackers can also bundle secondary payloads or scripts that bypass shallow document scanners.',
      recommendedAction:
        'Verify whether embedded attachments are expected for this document and inspect any extracted attachment separately in an isolated environment.',
      detectionSource: 'FileSentry PDF Structure Inspector',
    });
  }

  for (const anomaly of metaResult.anomalies) {
    if (/macro|vba|script|javascript|eval|obfuscation/i.test(anomaly)) continue;
    if (/\/EmbeddedFile\b/i.test(anomaly) && seenFindingIds.has('pdf_embedded_file_attachment')) continue;
    const isHigh = /Launch|packer|External remote/i.test(anomaly);
    const isMalformed = /Truncated|Malformed|corrupted/i.test(anomaly);
    if (isMalformed) isInconclusive = true;
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: `anomaly_${anomaly.toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 32)}`,
      name: anomaly.slice(0, 72),
      severity: isHigh ? 'high' : isMalformed ? 'low' : 'medium',
      category: 'Structural Anomaly',
      confidence: isHigh ? 'high' : 'medium',
      riskContribution: isHigh ? 25 : isMalformed ? 10 : 15,
      explanation: anomaly,
      evidence: `Detected during static inspection of ${sig.detectedType}.`,
      whyItMatters:
        'Unusual structural directives, malformed headers, packers, or external references can indicate evasion, auto-trigger behavior, or corrupted payloads.',
      recommendedAction:
        'Review the artifact metadata and verify whether these directives are expected for your workflow.',
      detectionSource: 'FileSentry Static Structure Inspector',
    });
  }

  if (archive.isArchive) {
    if (!archive.supported && archive.limitation) {
      isInconclusive = true;
      addDeduplicatedFinding(findings, seenFindingIds, {
        id: 'archive_unsupported',
        name: 'Archive Deep Inspection Limited',
        severity: 'info',
        category: 'Archive Inspection',
        confidence: 'high',
        riskContribution: 0,
        explanation: archive.limitation,
        evidence: `Detected format: ${archive.format}`,
        whyItMatters:
          'Contents inside unsupported or malformed archive formats could not be enumerated automatically.',
        recommendedAction:
          'Inspect contents inside an isolated container or verify archive integrity.',
        detectionSource: 'FileSentry Archive Inspector',
      });
    } else {
      if (archive.hasPathTraversal) {
        addDeduplicatedFinding(findings, seenFindingIds, {
          id: 'archive_path_traversal',
          name: 'Archive Path Traversal Entries ("Zip Slip")',
          severity: 'critical',
          category: 'Archive Threat',
          confidence: 'high',
          riskContribution: 55,
          explanation:
            'One or more archive entries contain parent directory traversal ("../") or absolute path prefixes.',
          evidence: archive.entries
            .filter((e) => e.suspiciousReasons.some((r) => r.includes('traversal')))
            .map((e) => e.name)
            .slice(0, 5)
            .join(', '),
          whyItMatters:
            'Vulnerable archive extractors can overwrite system or application files outside the destination directory.',
          recommendedAction:
            'Do not extract this archive using standard tools; discard or inspect strictly from headers.',
          detectionSource: 'FileSentry Archive Inspector',
        });
      }
      if (archive.hasZipBombRisk) {
        addDeduplicatedFinding(findings, seenFindingIds, {
          id: 'archive_zip_bomb',
          name: 'Excessive Compression Ratio / Decompression Limit Risk',
          severity: 'high',
          category: 'Archive Threat',
          confidence: 'high',
          riskContribution: 50,
          explanation:
            'Archive exhibits extreme compression ratios or exceeds safe entry/uncompressed size thresholds.',
          evidence: `Entries: ${archive.totalEntries}, Uncompressed: ${archive.totalUncompressedBytes.toLocaleString()} bytes, Max ratio: ${archive.maxCompressionRatio}:1`,
          whyItMatters:
            'Decompression bombs ("zip bombs") can exhaust disk space and memory on automated scanners or user workstations.',
          recommendedAction:
            'Do not extract automatically; verify archive legitimacy before unpacking.',
          detectionSource: 'FileSentry Archive Inspector',
        });
      }
      if (archive.hasDangerousEntries) {
        addDeduplicatedFinding(findings, seenFindingIds, {
          id: 'archive_dangerous_entries',
          name: 'Executable or Script Files Inside Archive',
          severity: 'high',
          category: 'Archive Contents',
          confidence: 'high',
          riskContribution: 35,
          explanation:
            'The archive bundles executable binaries, installers, or script files.',
          evidence: archive.entries
            .filter((e) => e.suspiciousReasons.length > 0)
            .map((e) => `${e.name} (${e.suspiciousReasons[0]})`)
            .slice(0, 5)
            .join('; '),
          whyItMatters:
            'Attackers distribute executables inside ZIP archives to bypass email attachment filters.',
          recommendedAction:
            'Extract only in an isolated sandbox and scan inner executables individually.',
          detectionSource: 'FileSentry Archive Inspector',
        });
      }
      if (archive.hasNestedArchives) {
        addDeduplicatedFinding(findings, seenFindingIds, {
          id: 'archive_nested',
          name: 'Nested Archive Detected',
          severity: 'low',
          category: 'Archive Contents',
          confidence: 'high',
          riskContribution: 15,
          explanation: 'The archive contains one or more nested archive files.',
          evidence: archive.entries
            .filter((e) => e.suspiciousReasons.some((r) => r.includes('Nested')))
            .map((e) => e.name)
            .slice(0, 5)
            .join(', '),
          whyItMatters:
            'Multi-layer archive nesting is sometimes used to evade shallow inspection gateways.',
          recommendedAction:
            'Inspect nested archives separately before opening contained files.',
          detectionSource: 'FileSentry Archive Inspector',
        });
      }
    }
  }

  const normallyCompressed =
    ['Archive', 'Image', 'Media', 'Disk Image'].includes(sig.fileCategory) ||
    sig.detectedType.includes('OOXML') ||
    sig.detectedType === 'PDF Document';

  // Entropy alone is strictly an informational/low-weight anomaly—never proof of malware.
  if (entropy >= 7.4 && !normallyCompressed && sizeBytes > 512) {
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'high_entropy',
      name: 'Elevated Shannon Entropy (Possible Packing or Encryption)',
      severity: 'low',
      category: 'Entropy Anomaly',
      confidence: 'medium',
      riskContribution: 15,
      explanation: `Byte entropy measured ${entropy}/8.0, which is unusually high for ${sig.detectedType}. Entropy alone does not confirm malware.`,
      evidence: `Entropy: ${entropy} bits/byte across ${sizeBytes.toLocaleString()} bytes`,
      whyItMatters:
        'Packed executables, obfuscated payloads, or legitimately encrypted/compressed data exhibit near-random byte distributions.',
      recommendedAction:
        'Verify whether this file is legitimately encrypted or compressed; inspect unknown binaries in an isolated sandbox.',
      detectionSource: 'FileSentry Entropy Analyzer',
    });
  }

  if (isUnsupportedFormat && sizeBytes > 0) {
    isInconclusive = true;
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'unknown_format',
      name: 'Unrecognized File Signature',
      severity: 'info',
      category: 'Format Coverage',
      confidence: 'high',
      riskContribution: 0,
      explanation:
        'The uploaded file does not match a known magic-byte signature or UTF-8 text profile.',
      evidence: `Declared extension: .${rawExt || 'none'}, Leading bytes: ${sig.magicBytesHex.slice(0, 16)}`,
      whyItMatters:
        'Custom, proprietary, or obfuscated binary formats cannot be deeply parsed by generic static analyzers.',
      recommendedAction:
        'Treat unverified custom binaries with caution and confirm format expectations with the file author.',
      detectionSource: 'FileSentry Magic-Byte Inspector',
    });
  }

  const entropyNote =
    entropy >= 7.2 && normallyCompressed
      ? `High entropy (${entropy}/8.0) is normal for ${sig.detectedType} because compressed streams, images, or container entries exhibit near-random byte distributions. High entropy alone does NOT indicate encryption, packing, obfuscation, or malware.`
      : entropy >= 7.4 && !normallyCompressed && sizeBytes > 512
        ? `Elevated entropy (${entropy}/8.0) is unusual for ${sig.detectedType} and may reflect packing, compression, or encryption. Entropy alone does not confirm malware.`
        : `Entropy (${entropy}/8.0 bits/byte) falls within the typical range expected for ${sig.detectedType}.`;

  stages.push(
    makeStage(
      '08 Inspecting File Structure',
      findings.some(
        (f) =>
          (f.detectionSource?.includes('Structure') ||
            f.detectionSource?.includes('Archive') ||
            f.detectionSource?.includes('Magic-Byte') ||
            f.detectionSource?.includes('Filename') ||
            f.detectionSource?.includes('OOXML')) &&
          (f.severity === 'high' || f.severity === 'critical')
      )
        ? 'warning'
        : 'completed',
      `Evaluated magic bytes, entropy (${entropy}/8.0), macros, embedded scripts, attachments, and archive structure.`,
      s8Start,
      s8Iso
    )
  );

  // Stage 09: Running Antivirus Scan (ClamAV)
  const s9Start = Date.now();
  const s9Iso = new Date(s9Start).toISOString();
  const clamav = await runClamAvScan(input.tempFilePath);
  if (clamav.status === 'infected') {
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: 'clamav_malware_detected',
      name: `Confirmed Malware Detection (ClamAV: ${clamav.signatureMatch || 'Match'})`,
      severity: 'critical',
      category: 'Malware Signature',
      confidence: 'high',
      riskContribution: 100,
      explanation: clamav.message,
      evidence: `Engine: ${clamav.engineVersion || 'ClamAV'} | DB: ${clamav.signatureVersion || 'unknown'} | Signature: ${clamav.signatureMatch || 'MATCH'}`,
      whyItMatters:
        'An active ClamAV antivirus signature database matched this exact file content as known malware or an antivirus test signature.',
      recommendedAction:
        'Do not open or execute this file. Quarantine and remove untrusted copies immediately.',
      detectionSource: `ClamAV (${clamav.engineVersion || clamav.engine})`,
      matchedSnippet: clamav.signatureMatch || undefined,
    });
  } else if (clamav.status !== 'clean') {
    limitations.push(clamav.message);
  }

  stages.push(
    makeStage(
      '09 Running Antivirus Scan',
      clamav.status === 'clean'
        ? 'completed'
        : clamav.status === 'infected'
          ? 'warning'
          : clamav.status === 'unavailable'
            ? 'unavailable'
            : 'failed',
      clamav.message,
      s9Start,
      s9Iso
    )
  );

  // Stage 10: Running YARA Analysis
  const s10Start = Date.now();
  const s10Iso = new Date(s10Start).toISOString();
  const isPlainTextFile = sig.isTextLike && !['html', 'htm', 'svg', 'php', 'ps1', 'js', 'vbs', 'sh', 'bat', 'cmd'].includes(rawExt);
  const yara = await runYaraScan({
    filePath: input.tempFilePath,
    fileCategory: sig.fileCategory,
    extractedText: extraction.text,
    isPlainTextFile,
  });

  let testSignatureDetected = false;
  for (const m of yara.matches) {
    if (m.isTestSignature) {
      testSignatureDetected = true;
    }
    const yaraContribution = m.isTestSignature
      ? 60
      : m.severity === 'critical'
        ? 85
        : m.severity === 'high'
          ? 40
          : 25;

    const isNativeYara = m.engine === 'native_yara';
    addDeduplicatedFinding(findings, seenFindingIds, {
      id: `yara_${m.ruleId.toLowerCase()}`,
      name: m.isTestSignature
        ? `${isNativeYara ? 'YARA' : 'Pattern'} Test Signature Match: ${m.ruleName}`
        : `${isNativeYara ? 'YARA Rule' : 'Pattern'} Match: ${m.ruleName}`,
      severity: m.severity,
      category: m.isTestSignature
        ? 'Test Signature'
        : isNativeYara
          ? 'YARA Detection'
          : 'Pattern Detection',
      confidence: m.isTestSignature ? 'high' : 'medium',
      riskContribution: yaraContribution,
      explanation: `${m.description} Note: ${m.falsePositiveNote}`,
      evidence: `Rule ID: ${m.ruleId} | Engine: ${isNativeYara ? 'Native YARA' : 'Built-in JS Pattern Matcher'} | Matched: ${m.matchedStrings.join(', ')}`,
      whyItMatters: m.isTestSignature
        ? 'This harmless standard test string verifies that signature-matching rules are functioning.'
        : 'Pattern rules highlight byte and structural indicators commonly used in malicious documents, droppers, webshells, or obfuscated scripts.',
      recommendedAction: m.isTestSignature
        ? 'If this is an intentional antivirus pipeline test file, no remediation is required. Otherwise confirm why a test signature is present.'
        : 'Treat with caution, inspect matched indicators safely, and avoid running the file outside an isolated sandbox.',
      detectionSource: isNativeYara
        ? 'Native YARA Engine'
        : 'Built-in JS Pattern Matcher (Native YARA Unavailable)',
      matchedSnippet: m.matchedStrings.join(' | '),
    });
  }

  stages.push(
    makeStage(
      yara.nativeEngineStatus === 'executed'
        ? '10 Running YARA & Pattern Analysis'
        : '10 Running Pattern-Based Malware Analysis',
      yara.status === 'clean'
        ? 'completed'
        : yara.status === 'matched'
          ? 'warning'
          : yara.status === 'unavailable'
            ? 'unavailable'
            : 'failed',
      yara.message,
      s10Start,
      s10Iso
    )
  );

  // Stage 11: Checking Threat Intelligence
  const s11Start = Date.now();
  const s11Iso = new Date(s11Start).toISOString();
  const threatIntel = await lookupFileHashReputation(
    sha256,
    input.enableExternalIntel
  );
  let tiConfirmedMalicious = false;
  for (const ti of threatIntel) {
    if (ti.status === 'malicious') {
      tiConfirmedMalicious = true;
      addDeduplicatedFinding(findings, seenFindingIds, {
        id: 'external_intel_malicious',
        name: `External Threat Intelligence Match (${ti.provider})`,
        severity: 'critical',
        category: 'External Reputation',
        confidence: 'high',
        riskContribution: 95,
        explanation: ti.summary,
        evidence: `SHA-256: ${sha256} | Detections: ${ti.detections}/${ti.totalEngines}`,
        whyItMatters:
          'Independent threat intelligence engines have classified this exact file hash as malicious.',
        recommendedAction:
          'Immediately quarantine and delete local copies unless performing controlled malware analysis.',
        detectionSource: ti.provider,
      });
    } else if (ti.status === 'suspicious') {
      addDeduplicatedFinding(findings, seenFindingIds, {
        id: 'external_intel_suspicious',
        name: `Suspicious External Reputation (${ti.provider})`,
        severity: 'high',
        category: 'External Reputation',
        confidence: 'medium',
        riskContribution: 35,
        explanation: ti.summary,
        evidence: `SHA-256: ${sha256} | Detections: ${ti.detections}/${ti.totalEngines}`,
        whyItMatters:
          'At least one external security vendor flagged this file hash as suspicious.',
        recommendedAction: 'Avoid running this file until verified safe.',
        detectionSource: ti.provider,
      });
    } else if (
      ti.status === 'error' ||
      ti.status === 'timeout' ||
      ti.status === 'rate_limited' ||
      ti.status === 'auth_failed' ||
      ti.status === 'invalid_response' ||
      (input.enableExternalIntel && (ti.status === 'unavailable' || ti.status === 'missing_api_key'))
    ) {
      limitations.push(`${ti.provider} (${ti.status}): ${ti.summary}`);
    }
  }

  stages.push(
    makeStage(
      '11 Checking Threat Intelligence',
      threatIntel.every((t) => t.status === 'disabled')
        ? 'skipped'
        : threatIntel.some((t) => t.status === 'unavailable' || t.status === 'missing_api_key')
          ? 'unavailable'
          : threatIntel.some((t) =>
                ['error', 'timeout', 'rate_limited', 'auth_failed', 'invalid_response'].includes(t.status)
              )
            ? 'failed'
            : threatIntel.some((t) => t.status === 'malicious' || t.status === 'suspicious')
              ? 'warning'
              : 'completed',
      threatIntel[0]?.summary || 'External reputation check completed.',
      s11Start,
      s11Iso
    )
  );

  // Confirmed malware ONLY from real AV match or external TI malicious verdict
  const clamavInfected = clamav.status === 'infected';
  const malwareConfirmed = clamavInfected || tiConfirmedMalicious;

  const malwareInspection: MalwareInspectionSummary = {
    clamav,
    yara,
    malwareConfirmed,
    testSignatureDetected,
    summary: malwareConfirmed
      ? `Confirmed malicious signature detected (${clamavInfected ? `ClamAV: ${clamav.signatureMatch}` : 'External Threat Intelligence'}).`
      : testSignatureDetected
        ? 'Standard harmless test signature (EICAR) detected by built-in pattern ruleset. Not confirmed real malware unless flagged by active ClamAV.'
        : clamav.available
          ? `ClamAV reported clean; ${yara.executionModeLabel || 'Pattern-based analysis'} reported ${yara.matches.length} match(es).`
          : `ClamAV unavailable on host (signature AV scan not performed). ${yara.executionModeLabel || 'Built-in JS pattern matcher'} reported ${yara.matches.length} match(es).`,
    coverageNote: clamav.available
      ? 'Active ClamAV antivirus scanning and pattern analysis both executed.'
      : 'Real antivirus signature scanning (ClamAV) is not available on this host. Results reflect static inspection, content analysis, and built-in pattern matching only (native YARA unavailable unless installed).',
  };

  // Stage 12: Calculating Risk Assessment
  const s12Start = Date.now();
  const s12Iso = new Date(s12Start).toISOString();
  const rawContributionSum = findings.reduce(
    (sum, f) => sum + (Number.isFinite(f.riskContribution) ? f.riskContribution : 0),
    0
  );
  // Keep suspicious wording-only files below Critical Risk (>= 80) unless confirmed malware/spoofing/AV/TI
  const hasSevereBinaryFinding =
    malwareConfirmed ||
    findings.some(
      (f) =>
        f.category === 'Signature Spoofing' ||
        f.category === 'Archive Threat' ||
        f.category === 'External Reputation' ||
        f.id === 'yara_cv_webshell_signatures'
    );
  const cappedRaw = hasSevereBinaryFinding ? rawContributionSum : Math.min(rawContributionSum, 74);
  const finalScore = malwareConfirmed ? Math.max(95, Math.min(100, cappedRaw)) : Math.min(100, Math.max(0, cappedRaw));

  const hasSuspiciousIndicators = findings.some((f) => f.severity !== 'info');
  const finalAssessment = deriveFileFinalAssessment({
    malwareConfirmed,
    hasSuspiciousIndicators,
    isUnsupported: isUnsupportedFormat && !hasSuspiciousIndicators,
    isInconclusive,
    sizeBytes,
    extractionStatus: extraction.extractionStatus,
    clamavAvailable: clamav.available,
    yaraAvailable: yara.available,
  });
  const riskLevel = computeFileRiskFromScore(
    finalScore,
    finalAssessment === 'Inconclusive' || finalAssessment === 'Unsupported',
    malwareConfirmed
  );

  const scoringNotes: string[] = [];
  if (
    finalScore >= 10 &&
    finalScore < 30 &&
    findings.some((f) => f.severity === 'medium' || f.severity === 'high')
  ) {
    scoringNotes.push(
      `An individual finding carries elevated severity while the overall composite score (${finalScore}/100) lands in the Low Risk band (10–29) because composite risk reflects summed evidence weights rather than the highest single finding label.`
    );
  }
  if (seenFindingIds.has('pdf_embedded_file_attachment')) {
    scoringNotes.push(
      'Embedded PDF attachment(s) are treated as structural inspection findings—not confirmed malware. Embedded attachment detected; attachment content was not deeply inspected.'
    );
  }
  if (entropy >= 7.2 && normallyCompressed) {
    scoringNotes.push(entropyNote);
  }
  if (!clamav.available || !yara.nativeBinaryAvailable) {
    const missing = [
      !clamav.available ? 'ClamAV antivirus unavailable' : null,
      !yara.nativeBinaryAvailable
        ? 'native YARA unavailable (built-in JavaScript pattern matcher executed instead)'
        : null,
    ].filter(Boolean);
    scoringNotes.push(
      `Scanner coverage note: ${missing.join('; ')}. Unavailable engines are never treated as a clean verdict.`
    );
  }

  const contextualAssessment = malwareConfirmed
    ? `Confirmed malicious signature detected in ${safeName}.`
    : seenFindingIds.has('pdf_embedded_file_attachment') && findings.length === 1
      ? `One structural finding (/EmbeddedFile) was detected in ${safeName}, yielding ${finalScore}/100 (${riskLevel}). This does NOT confirm malware; embedded attachment content was not deeply inspected.`
      : hasSuspiciousIndicators
        ? `${findings.filter((f) => f.severity !== 'info').length} risk-contributing finding(s) produced a composite score of ${finalScore}/100 (${riskLevel}).${!clamav.available ? ' Antivirus signature verification (ClamAV) was unavailable.' : ''}`
        : `No risk-contributing indicators were identified in ${safeName} across performed static checks.${!clamav.available ? ' Note: ClamAV AV engine was unavailable.' : ''}`;

  stages.push(
    makeStage(
      '12 Calculating Risk Assessment',
      'completed',
      `Final assessment: ${finalAssessment} · Risk tier: ${riskLevel} (Score ${finalScore}/100).`,
      s12Start,
      s12Iso
    )
  );

  // Stage 13: Preparing Final Report
  const s13Start = Date.now();
  const s13Iso = new Date(s13Start).toISOString();
  const uniqueLimitations = Array.from(new Set(limitations));
  const scanStatus: ScanStatus =
    uniqueLimitations.length > 0 ||
    finalAssessment === 'Inconclusive' ||
    finalAssessment === 'Unsupported' ||
    !clamav.available
      ? 'completed_with_limitations'
      : 'completed';

  stages.push(
    makeStage(
      '13 Preparing Final Report',
      'completed',
      `Persisted evidence report with ${findings.length} finding(s), ${contentAnalysis.extractedUrls.length} extracted URL(s), and coverage status (${scanStatus === 'completed' ? 'Full' : 'With limitations'}).`,
      s13Start,
      s13Iso
    )
  );

  const combinedUrls = Array.from(
    new Set([
      ...metaResult.embeddedUrls,
      ...contentAnalysis.extractedUrls.map((u) => u.normalizedUrl),
    ])
  ).slice(0, 60);

  const fileDetails: FileAnalysisDetails = {
    originalFilename: safeName,
    extension: rawExt,
    declaredMime: input.declaredMime || 'application/octet-stream',
    detectedType: sig.detectedType,
    detectedMime: sig.detectedMime,
    fileCategory: sig.fileCategory,
    sizeBytes,
    uploadTimestamp,
    sha256,
    sha1,
    md5,
    entropy,
    entropyNote,
    signatureMatch,
    signatureDetails,
    magicBytesHex: sig.magicBytesHex,
    isPasswordProtected,
    metadata: metaResult.metadata,
    metadataSupported: metaResult.supported,
    metadataLimitation: metaResult.limitation,
    embeddedAttachments: metaResult.embeddedAttachments,
    pdfSecurityFeatures: metaResult.pdfSecurityFeatures,
    archiveSummary: archive.isArchive
      ? {
          isArchive: true,
          supported: archive.supported,
          format: archive.format,
          totalEntries: archive.totalEntries,
          totalUncompressedBytes: archive.totalUncompressedBytes,
          maxCompressionRatio: archive.maxCompressionRatio,
          entries: archive.entries,
          limitation: archive.limitation,
        }
      : undefined,
    characteristics: {
      hasDoubleExtension,
      isExecutable,
      hasMacros,
      hasEmbeddedScripts,
      embeddedUrls: combinedUrls,
      anomalies: metaResult.anomalies,
    },
    contentAnalysis,
    malwareInspection,
  };

  const evidenceCounts = computeEvidenceCounts(findings, threatIntel);
  const summary =
    finalAssessment === 'Malicious'
      ? `Confirmed malicious indicator detected in ${safeName} (${sig.detectedType}). ${malwareInspection.summary}`
      : finalAssessment === 'Suspicious'
        ? `${evidenceCounts.riskContributingFindings} risk-contributing finding(s) and ${evidenceCounts.informationalFindings} informational observation(s) identified in ${safeName} (${sig.detectedType}), rated ${riskLevel} (${finalScore}/100).${!clamav.available ? ' Note: ClamAV AV engine unavailable on host.' : ''}`
        : finalAssessment === 'Unsupported'
          ? `Deep format/content parsing is unsupported for ${safeName} (${sig.detectedType}); static identity, hashing, and available signature checks completed.`
          : finalAssessment === 'Inconclusive'
            ? `Assessment of ${safeName} is inconclusive (${uniqueLimitations[0] || 'partial inspection coverage'}).`
            : `No risk-contributing indicators were found in ${safeName} (${sig.detectedType}) across content analysis, structure checks, and built-in pattern rules.${!clamav.available ? ' Note: ClamAV signature AV engine was unavailable on this host.' : ''}`;

  const record: ScanRecord = {
    id: scanId,
    module: 'file',
    scanStatus,
    limitations: uniqueLimitations.length > 0 ? uniqueLimitations : undefined,
    target: safeName,
    targetSecondary: sha256,
    riskLevel,
    finalAssessment,
    riskScore: finalScore,
    summary,
    createdAt: uploadTimestamp,
    durationMs: Math.max(1, Date.now() - start),
    evidenceCounts,
    engineVersions: {
      filesentry: '2.0.0',
      scoringModel: '2.0.0',
      yaraMode: yara.engine,
      clamavMode: clamav.engine,
      ...(clamav.engineVersion ? { clamavVersion: clamav.engineVersion } : {}),
    },
    contextualAssessment,
    scoringNotes: scoringNotes.length > 0 ? scoringNotes : undefined,
    stages,
    findings,
    threatIntel,
    fileDetails,
  };
  record.plainExplanation = buildPlainExplanation(record);
  return record;
}
