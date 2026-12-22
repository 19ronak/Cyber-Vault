import crypto from 'node:crypto';
import express from 'express';
import multer from 'multer';
import { rateLimit } from 'express-rate-limit';
import fs from 'node:fs';
import { config } from '../config.ts';
import {
  checkDatabaseHealth,
  clearAllScansForUser,
  DatabaseNotConfiguredError,
  deleteScanByIdForUser,
  dismissNotification,
  getDashboardStatsForUser,
  getScanByIdForUser,
  getSettingsForUser,
  getThreatIntelSummaryForUser,
  listNotifications,
  listScans,
  markAllNotificationsRead,
  markNotificationRead,
  purgeExpiredScansForUser,
  saveScanRecord,
  updateSettingsForUser,
} from '../db/database.ts';
import {
  createConfinedTempPath,
  safeCleanupFile,
} from '../security/fileSafety.ts';
import {
  analyzeUploadedFile,
  computeFileRiskFromScore,
  deriveFileFinalAssessment,
} from '../services/fileScanner/fileAnalyzer.ts';
import { probeClamAvStatus } from '../services/fileScanner/clamavScanner.ts';
import { listYaraRules, probeYaraStatus } from '../services/fileScanner/yaraScanner.ts';
import {
  analyzeSubmittedUrl,
  UrlValidationError,
} from '../services/urlScanner/urlAnalyzer.ts';
import { lookupFileHashReputation } from '../services/threatIntelligence/provider.ts';
import { computeEvidenceCounts } from '../services/scoring.ts';
import { buildPlainExplanation } from '../services/explanationEngine.ts';
import { generateScanPdfBuffer } from '../services/reportGenerator/pdfReport.ts';
import {
  attachSession,
  csrfProtection,
  requireAuth,
} from '../middleware/auth.ts';
import { createAuthRouter } from './auth.ts';
import type { ScanRecord, ScanStatus } from '../../src/types/security.ts';

export interface ApiRouterOptions {
  scanRateLimitMax?: number;
  authRateLimitMax?: number;
}

function handleApiError(res: express.Response, fallbackPrefix: string, err: unknown): void {
  if (err instanceof DatabaseNotConfiguredError) {
    res.status(503).json({ error: err.message });
    return;
  }
  res.status(500).json({ error: `${fallbackPrefix}: ${(err as Error).message}` });
}

export function createApiRouter(options: ApiRouterOptions = {}): express.Router {
  const router = express.Router();

  const scanLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: options.scanRateLimitMax ?? 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: 'Rate limit exceeded. Please wait briefly before submitting additional scans.',
    },
  });

  const generalLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 400,
    standardHeaders: true,
    legacyHeaders: false,
  });

  router.use(generalLimiter);
  router.use(attachSession);

  router.get('/health', async (_req, res) => {
    const dbHealth = await checkDatabaseHealth();
    const ok = dbHealth.connected;
    res.status(ok ? 200 : 503).json({
      status: ok ? 'ok' : 'degraded',
      service: 'CyberVault',
      database: !dbHealth.configured
        ? 'unconfigured'
        : dbHealth.connected
          ? 'connected'
          : 'disconnected',
      ...(dbHealth.error ? { databaseError: dbHealth.error } : {}),
    });
  });

  // Authentication & Account Security routes
  router.use('/auth', createAuthRouter({ authRateLimitMax: options.authRateLimitMax }));

  // All workspace endpoints require an authenticated user + CSRF protection on mutations
  router.use(requireAuth);
  router.use(csrfProtection);

  router.get('/dashboard', async (req, res) => {
    try {
      res.json(await getDashboardStatsForUser(req.authUser!.id));
    } catch (err) {
      handleApiError(res, 'Failed to load dashboard metrics', err);
    }
  });

  router.get('/filesentry/capabilities', async (_req, res) => {
    try {
      const [clamav, yara] = await Promise.all([
        probeClamAvStatus(),
        probeYaraStatus(),
      ]);
      res.json({
        clamav,
        yara,
        ocr: {
          available: false,
          note: 'Tesseract OCR is not installed on this server; image pixel text extraction is unavailable.',
        },
        supportedContentFormats: [
          'TXT', 'LOG', 'MD', 'CSV', 'JSON', 'HTML', 'XML', 'SVG',
          'PDF', 'DOCX', 'XLSX', 'PPTX', 'DOC', 'XLS', 'PPT', 'RTF', 'ZIP',
          'PNG/JPEG metadata chunks',
        ],
        threatIntel: {
          virusTotalConfigured: Boolean(config.virusTotalApiKey),
          googleSafeBrowsingConfigured: Boolean(config.googleSafeBrowsingApiKey),
        },
      });
    } catch (err) {
      handleApiError(res, 'Failed to query FileSentry capabilities', err);
    }
  });

  router.get('/filesentry/rules', (_req, res) => {
    res.json({ rules: listYaraRules() });
  });

  // FileSentry: Multer isolated temporary disk storage (purged immediately after analysis)
  const storage = multer.diskStorage({
    destination: (_req, _file, cb) => {
      try {
        createConfinedTempPath();
        cb(null, config.tempUploadDir);
      } catch (err) {
        cb(err as Error, config.tempUploadDir);
      }
    },
    filename: (_req, _file, cb) => {
      try {
        const full = createConfinedTempPath();
        cb(null, full.split(/[/\\]/).pop() || 'upload.bin');
      } catch (err) {
        cb(err as Error, 'upload.bin');
      }
    },
  });

  router.post('/filesentry/scan', scanLimiter, async (req, res) => {
    let settings;
    const userId = req.authUser!.id;
    try {
      settings = await getSettingsForUser(userId);
    } catch (err) {
      handleApiError(res, 'Failed to load upload settings', err);
      return;
    }

    const maxBytes = settings.maxUploadMb * 1024 * 1024;
    const upload = multer({
      storage,
      limits: {
        fileSize: maxBytes,
        files: 10,
      },
    }).array('files', 10);

    upload(req, res, async (uploadErr) => {
      const uploadedFiles = (req.files as Express.Multer.File[] | undefined) || [];
      try {
        if (uploadErr) {
          if (uploadErr instanceof multer.MulterError && uploadErr.code === 'LIMIT_FILE_SIZE') {
            return res.status(413).json({
              error: `File exceeds the configured maximum upload limit of ${settings.maxUploadMb} MB.`,
            });
          }
          return res.status(400).json({ error: uploadErr.message || 'Upload error.' });
        }

        if (uploadedFiles.length === 0) {
          return res.status(400).json({ error: 'No files were uploaded for inspection.' });
        }

        const enableExternalIntel =
          req.body?.enableExternalIntel === 'true' ||
          req.body?.enableExternalIntel === true ||
          (req.body?.enableExternalIntel === undefined && settings.enableExternalIntel);

        const scans: ScanRecord[] = [];
        for (const f of uploadedFiles) {
          const result = await analyzeUploadedFile({
            tempFilePath: f.path,
            originalFilename: f.originalname,
            declaredMime: f.mimetype,
            enableExternalIntel,
          });
          scans.push(await saveScanRecord(result, userId));
        }

        return res.status(201).json({ scans });
      } catch (err) {
        return handleApiError(res, 'File analysis failed', err);
      } finally {
        for (const f of uploadedFiles) {
          safeCleanupFile(f.path);
        }
      }
    });
  });

  router.post('/filesentry/rescan/:id', scanLimiter, async (req, res) => {
    try {
      const userId = req.authUser!.id;
      const existing = await getScanByIdForUser(req.params.id, userId);
      if (!existing || existing.module !== 'file' || !existing.fileDetails) {
        return res.status(404).json({ error: 'File scan record not found.' });
      }

      const settings = await getSettingsForUser(userId);
      const enableExternalIntel =
        typeof req.body?.enableExternalIntel === 'boolean'
          ? req.body.enableExternalIntel
          : settings.enableExternalIntel;

      const updatedIntel = await lookupFileHashReputation(
        existing.fileDetails.sha256,
        enableExternalIntel
      );

      const findings = existing.findings.filter(
        (f) => !f.id.includes('external_intel_')
      );
      const limitations = (existing.limitations || []).filter(
        (l) => !l.startsWith('VirusTotal')
      );

      for (const ti of updatedIntel) {
        if (ti.status === 'malicious') {
          findings.push({
            id: 'external_intel_malicious',
            name: `External Threat Intelligence Match (${ti.provider})`,
            severity: 'critical',
            category: 'External Reputation',
            confidence: 'high',
            riskContribution: 85,
            explanation: ti.summary,
            evidence: `SHA-256: ${existing.fileDetails.sha256} | Detections: ${ti.detections}/${ti.totalEngines}`,
            whyItMatters:
              'Multiple independent threat intelligence engines have classified this exact file hash as malicious.',
            recommendedAction:
              'Immediately quarantine and delete local copies unless performing controlled malware analysis.',
          });
        } else if (ti.status === 'suspicious') {
          findings.push({
            id: 'external_intel_suspicious',
            name: `Suspicious External Reputation (${ti.provider})`,
            severity: 'high',
            category: 'External Reputation',
            confidence: 'medium',
            riskContribution: 35,
            explanation: ti.summary,
            evidence: `SHA-256: ${existing.fileDetails.sha256} | Detections: ${ti.detections}/${ti.totalEngines}`,
            whyItMatters:
              'At least one external security vendor flagged this file hash as suspicious.',
            recommendedAction: 'Avoid running this file until verified safe.',
          });
        } else if (
          ti.status === 'error' ||
          ti.status === 'timeout' ||
          ti.status === 'rate_limited' ||
          ti.status === 'auth_failed' ||
          ti.status === 'invalid_response' ||
          (enableExternalIntel && (ti.status === 'unavailable' || ti.status === 'missing_api_key'))
        ) {
          limitations.push(`${ti.provider} (${ti.status}): ${ti.summary}`);
        }
      }

      const rawContribution = findings.reduce(
        (sum, f) => sum + (Number.isFinite(f.riskContribution) ? f.riskContribution : 0),
        0
      );
      const riskScore = Math.min(100, Math.max(0, rawContribution));
      const tiMalicious = updatedIntel.some((t) => t.status === 'malicious');
      const clamavInfected =
        existing.fileDetails.malwareInspection?.clamav?.status === 'infected';
      const malwareConfirmed = tiMalicious || clamavInfected;
      const isInconclusive =
        existing.riskLevel === 'Inconclusive' ||
        existing.fileDetails.sizeBytes === 0 ||
        existing.fileDetails.detectedType === 'Unrecognized Binary Format';
      const hasSuspicious = findings.some((f) => f.severity !== 'info');
      const finalAssessment = deriveFileFinalAssessment({
        malwareConfirmed,
        hasSuspiciousIndicators: hasSuspicious,
        isUnsupported:
          existing.fileDetails.detectedType === 'Unrecognized Binary Format' &&
          !hasSuspicious,
        isInconclusive,
        sizeBytes: existing.fileDetails.sizeBytes,
        extractionStatus:
          existing.fileDetails.contentAnalysis?.extractionStatus || 'extracted',
        clamavAvailable: Boolean(
          existing.fileDetails.malwareInspection?.clamav?.available
        ),
        yaraAvailable:
          existing.fileDetails.malwareInspection?.yara?.available ?? true,
      });
      const riskLevel = computeFileRiskFromScore(
        malwareConfirmed ? Math.max(95, riskScore) : riskScore,
        finalAssessment === 'Inconclusive' || finalAssessment === 'Unsupported',
        malwareConfirmed
      );
      const uniqueLimitations = Array.from(new Set(limitations));
      const scanStatus: ScanStatus =
        uniqueLimitations.length > 0 ||
        finalAssessment === 'Inconclusive' ||
        finalAssessment === 'Unsupported'
          ? 'completed_with_limitations'
          : 'completed';
      const riskFindingsCount = findings.filter((f) => f.severity !== 'info').length;

      const summary =
        finalAssessment === 'Malicious'
          ? `Confirmed malicious indicator detected in ${existing.target} (${existing.fileDetails.detectedType}).`
          : finalAssessment === 'Clean'
            ? `No suspicious indicators were detected in ${existing.target} (${existing.fileDetails.detectedType}).`
            : finalAssessment === 'Inconclusive' || finalAssessment === 'Unsupported'
              ? `Re-analysis of ${existing.target} completed as ${finalAssessment} (${uniqueLimitations[0] || 'partial coverage'}).`
              : `${riskFindingsCount} risk indicator(s) detected in ${existing.target} (${existing.fileDetails.detectedType}), classified as ${riskLevel} (${riskScore}/100).`;

      const evidenceCounts = computeEvidenceCounts(findings, updatedIntel);
      const newRecord: ScanRecord = {
        ...existing,
        id: `fs_${crypto.randomUUID().slice(0, 12)}`,
        userId,
        scanStatus,
        limitations: uniqueLimitations.length > 0 ? uniqueLimitations : undefined,
        createdAt: new Date().toISOString(),
        riskScore: malwareConfirmed ? Math.max(95, riskScore) : riskScore,
        riskLevel,
        finalAssessment,
        summary,
        evidenceCounts,
        threatIntel: updatedIntel,
        findings,
      };
      newRecord.plainExplanation = buildPlainExplanation(newRecord);
      const saved = await saveScanRecord(newRecord, userId);
      return res.status(201).json({ scan: saved });
    } catch (err) {
      return handleApiError(res, 'Rescan failed', err);
    }
  });

  // LinkShield: URL inspection endpoints
  router.post('/linkshield/scan', scanLimiter, async (req, res) => {
    try {
      const userId = req.authUser!.id;
      const settings = await getSettingsForUser(userId);
      const rawSingle = typeof req.body?.url === 'string' ? req.body.url : null;
      const rawBatch = Array.isArray(req.body?.urls)
        ? req.body.urls.filter((u: unknown): u is string => typeof u === 'string')
        : [];

      const urls = rawSingle ? [rawSingle] : rawBatch;
      if (urls.length === 0) {
        return res.status(400).json({ error: 'Provide at least one URL for inspection.' });
      }
      if (urls.length > 15) {
        return res.status(400).json({ error: 'Batch limit is 15 URLs per request.' });
      }

      const enableExternalIntel =
        typeof req.body?.enableExternalIntel === 'boolean'
          ? req.body.enableExternalIntel
          : settings.enableExternalIntel;
      const enableRedirectInspection =
        typeof req.body?.enableRedirectInspection === 'boolean'
          ? req.body.enableRedirectInspection
          : settings.enableRedirectInspection;

      const scans: ScanRecord[] = [];
      const errors: Array<{ url: string; error: string }> = [];

      for (const u of urls) {
        try {
          const result = await analyzeSubmittedUrl({
            url: u,
            enableExternalIntel,
            enableRedirectInspection,
          });
          scans.push(await saveScanRecord(result, userId));
        } catch (err) {
          if (err instanceof UrlValidationError) {
            errors.push({ url: u, error: err.message });
          } else if (err instanceof DatabaseNotConfiguredError) {
            throw err;
          } else {
            errors.push({ url: u, error: (err as Error).message });
          }
        }
      }

      if (scans.length === 0 && errors.length > 0) {
        return res.status(400).json({ error: errors[0].error, errors });
      }

      return res.status(201).json({ scans, errors });
    } catch (err) {
      return handleApiError(res, 'URL scan failed', err);
    }
  });

  router.post('/linkshield/rescan/:id', scanLimiter, async (req, res) => {
    try {
      const userId = req.authUser!.id;
      const existing = await getScanByIdForUser(req.params.id, userId);
      if (!existing || existing.module !== 'url' || !existing.urlDetails) {
        return res.status(404).json({ error: 'URL scan record not found.' });
      }
      const settings = await getSettingsForUser(userId);
      const result = await analyzeSubmittedUrl({
        url: existing.urlDetails.submittedUrl,
        enableExternalIntel: settings.enableExternalIntel,
        enableRedirectInspection: settings.enableRedirectInspection,
      });
      const saved = await saveScanRecord(result, userId);
      return res.status(201).json({ scan: saved });
    } catch (err) {
      return handleApiError(res, 'URL rescan failed', err);
    }
  });

  // Scan History & Records (strictly scoped by req.authUser.id)
  router.get('/scans', async (req, res) => {
    try {
      const q = req.query;
      const result = await listScans({
        userId: req.authUser!.id,
        module: q.module === 'file' || q.module === 'url' ? q.module : 'all',
        riskLevel: typeof q.riskLevel === 'string' ? q.riskLevel : 'all',
        fileType: typeof q.fileType === 'string' ? q.fileType : 'all',
        search: typeof q.search === 'string' ? q.search : '',
        dateFrom: typeof q.dateFrom === 'string' ? q.dateFrom : undefined,
        dateTo: typeof q.dateTo === 'string' ? q.dateTo : undefined,
        highRiskOnly: q.highRiskOnly === 'true',
        inconclusiveOnly: q.inconclusiveOnly === 'true',
        sortBy:
          q.sortBy === 'risk_score' || q.sortBy === 'target'
            ? q.sortBy
            : 'created_at',
        sortDir: q.sortDir === 'asc' ? 'asc' : 'desc',
        page: Number(q.page || 1),
        pageSize: Number(q.pageSize || 15),
      });
      res.json(result);
    } catch (err) {
      handleApiError(res, 'Failed to query scans', err);
    }
  });

  router.get('/scans/:id', async (req, res) => {
    try {
      const scan = await getScanByIdForUser(req.params.id, req.authUser!.id);
      if (!scan) {
        return res.status(404).json({ error: 'Scan record not found.' });
      }
      return res.json({ scan });
    } catch (err) {
      return handleApiError(res, 'Failed to fetch scan record', err);
    }
  });

  router.delete('/scans/:id', async (req, res) => {
    try {
      const deleted = await deleteScanByIdForUser(req.params.id, req.authUser!.id);
      if (!deleted) {
        return res.status(404).json({ error: 'Scan record not found.' });
      }
      return res.json({ deleted: true, id: req.params.id });
    } catch (err) {
      return handleApiError(res, 'Failed to delete scan record', err);
    }
  });

  router.delete('/scans', async (req, res) => {
    try {
      const count = await clearAllScansForUser(req.authUser!.id);
      return res.json({ deletedCount: count });
    } catch (err) {
      return handleApiError(res, 'Failed to clear scans', err);
    }
  });

  router.get('/scans/:id/report.pdf', async (req, res) => {
    try {
      const scan = await getScanByIdForUser(req.params.id, req.authUser!.id);
      if (!scan) {
        return res.status(404).json({ error: 'Scan record not found.' });
      }
      const pdfBuffer = await generateScanPdfBuffer(scan);
      const safeId = scan.id.replace(/[^a-zA-Z0-9_-]/g, '');
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="cybervault-report-${safeId}.pdf"`
      );
      res.setHeader('Content-Length', String(pdfBuffer.length));
      return res.send(pdfBuffer);
    } catch (err) {
      return handleApiError(res, 'Failed to generate PDF report', err);
    }
  });

  // Threat Intelligence Centre
  router.get('/threat-intel', async (req, res) => {
    try {
      const search = typeof req.query.search === 'string' ? req.query.search : '';
      res.json(await getThreatIntelSummaryForUser(req.authUser!.id, search));
    } catch (err) {
      handleApiError(res, 'Failed to load threat intelligence', err);
    }
  });

  // Settings & Maintenance (no developer API env status exposed to user UI)
  router.get('/settings', async (req, res) => {
    try {
      const { apiStatus: _omitted, ...userSettings } = await getSettingsForUser(req.authUser!.id);
      res.json(userSettings);
    } catch (err) {
      handleApiError(res, 'Failed to load settings', err);
    }
  });

  router.patch('/settings', async (req, res) => {
    try {
      const updated = await updateSettingsForUser(req.authUser!.id, req.body || {});
      const { apiStatus: _omitted, ...userSettings } = updated;
      res.json(userSettings);
    } catch (err) {
      if (err instanceof DatabaseNotConfiguredError) {
        res.status(503).json({ error: err.message });
        return;
      }
      res
        .status(400)
        .json({ error: `Invalid settings payload: ${(err as Error).message}` });
    }
  });

  router.post('/settings/purge', async (req, res) => {
    try {
      const userId = req.authUser!.id;
      const settings = await getSettingsForUser(userId);
      const deletedCount = await purgeExpiredScansForUser(settings.retentionDays, userId);
      if (fs.existsSync(config.tempUploadDir)) {
        const cutoff = Date.now() - 3600_000;
        for (const entry of fs.readdirSync(config.tempUploadDir)) {
          const p = `${config.tempUploadDir}/${entry}`;
          try {
            if (fs.statSync(p).mtimeMs < cutoff) {
              safeCleanupFile(p);
            }
          } catch {
            // ignore
          }
        }
      }
      res.json({ deletedCount, retentionDays: settings.retentionDays });
    } catch (err) {
      handleApiError(res, 'Failed to purge expired scans', err);
    }
  });

  // Notifications
  router.get('/notifications', async (req, res) => {
    try {
      res.json({ notifications: await listNotifications(req.authUser!.id) });
    } catch (err) {
      handleApiError(res, 'Failed to load notifications', err);
    }
  });

  router.post('/notifications/:id/read', async (req, res) => {
    try {
      const updated = await markNotificationRead(req.params.id, req.authUser!.id);
      if (!updated) {
        return res.status(404).json({ error: 'Notification not found.' });
      }
      return res.json({ ok: true });
    } catch (err) {
      return handleApiError(res, 'Failed to update notification', err);
    }
  });

  router.delete('/notifications/:id', async (req, res) => {
    try {
      const removed = await dismissNotification(req.params.id, req.authUser!.id);
      if (!removed) {
        return res.status(404).json({ error: 'Notification not found.' });
      }
      return res.json({ ok: true });
    } catch (err) {
      return handleApiError(res, 'Failed to dismiss notification', err);
    }
  });

  router.post('/notifications/read-all', async (req, res) => {
    try {
      await markAllNotificationsRead(req.authUser!.id);
      res.json({ ok: true });
    } catch (err) {
      handleApiError(res, 'Failed to mark notifications read', err);
    }
  });

  return router;
}
