import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type pg from 'pg';
import AdmZip from 'adm-zip';
import type { Server } from 'node:http';
import { createCyberVaultApp } from '../../server.ts';
import { config } from '../config.ts';
import { scanBufferWithClamd } from '../services/fileScanner/clamavScanner.ts';
import { runYaraScan } from '../services/fileScanner/yaraScanner.ts';
import { EICAR_TEST_SIGNATURE } from '../services/fileScanner/yaraRules.ts';
import {
  authedFetch,
  registerAndVerifyUser,
  TestMailbox,
  type TestSessionAgent,
} from './testAuthHelper.ts';
import {
  cleanupTestUsersByEmails,
  setupTestPostgres,
  teardownTestPostgres,
} from './testDbHelper.ts';

let server: Server | null = null;
let baseUrl = '';
let pgPool: pg.Pool | null = null;
let agent: TestSessionAgent;
const mailbox = new TestMailbox();
const TEST_EMAILS = ['filesentry@cybervault.test'];

const dbIt = (name: string, fn: () => Promise<void> | void) =>
  it(name, async (t) => {
    if (!pgPool) return t.skip('Live PostgreSQL DATABASE_URL / TEST_DATABASE_URL not configured');
    return fn();
  });

before(async () => {
  mailbox.install();
  pgPool = await setupTestPostgres();
  if (!pgPool) {
    console.warn(
      '[filesentry.test] TEST_DATABASE_URL / DATABASE_URL not set — live PostgreSQL FileSentry tests will be skipped.'
    );
    return;
  }
  await cleanupTestUsersByEmails(pgPool, TEST_EMAILS);
  const app = createCyberVaultApp({ scanRateLimitMax: 200, authRateLimitMax: 200 });
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server!.address();
      if (addr && typeof addr === 'object') {
        baseUrl = `http://127.0.0.1:${addr.port}`;
      }
      resolve();
    });
  });

  agent = await registerAndVerifyUser(baseUrl, mailbox, {
    fullName: 'FileSentry Analyst',
    email: 'filesentry@cybervault.test',
    password: 'StrongPassword#2026!',
  });
});

after(async () => {
  mailbox.uninstall();
  if (server) {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
  }
  await teardownTestPostgres(pgPool, TEST_EMAILS);
});

async function uploadBuffer(
  filename: string,
  buffer: Buffer,
  mime = 'application/octet-stream'
): Promise<Response> {
  const form = new FormData();
  const blob = new Blob([new Uint8Array(buffer)], { type: mime });
  form.append('files', blob, filename);
  return authedFetch(baseUrl, agent, '/api/filesentry/scan', {
    method: 'POST',
    body: form,
  });
}

function createMockClamdServer(verdict: 'clean' | 'infected', signature = 'Win.Test.EICAR_HDB-1') {
  const tcpServer = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);
    let inStream = false;

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!inStream) {
        const text = buffer.toString('ascii');
        if (text.includes('zVERSION\0')) {
          socket.write('ClamAV 1.4.2/27500/Fri Dec 18 09:00:00 2026\0');
          socket.end();
          return;
        }
        const idx = text.indexOf('zINSTREAM\0');
        if (idx !== -1) {
          inStream = true;
          buffer = buffer.subarray(idx + 'zINSTREAM\0'.length);
        }
      }

      if (inStream) {
        while (buffer.length >= 4) {
          const size = buffer.readUInt32BE(0);
          if (size === 0) {
            if (verdict === 'infected') {
              socket.write(`stream: ${signature} FOUND\0`);
            } else {
              socket.write('stream: OK\0');
            }
            socket.end();
            return;
          }
          if (buffer.length < 4 + size) {
            break;
          }
          buffer = buffer.subarray(4 + size);
        }
      }
    });
  });

  return new Promise<{ server: net.Server; port: number }>((resolve) => {
    tcpServer.listen(0, '127.0.0.1', () => {
      const addr = tcpServer.address() as net.AddressInfo;
      resolve({ server: tcpServer, port: addr.port });
    });
  });
}

describe('FileSentry File Analysis, Content Inspection, YARA, ClamAV & API', () => {
  dbIt('exposes authenticated FileSentry capabilities and YARA rule inventory without secrets', async () => {
    const unauthCap = await fetch(`${baseUrl}/api/filesentry/capabilities`);
    assert.equal(unauthCap.status, 401);

    const capRes = await authedFetch(baseUrl, agent, '/api/filesentry/capabilities');
    assert.equal(capRes.status, 200);
    const caps = (await capRes.json()) as any;
    assert.equal(typeof caps.clamav.available, 'boolean');
    assert.equal(typeof caps.yara.rulesCount, 'number');
    assert.ok(caps.yara.rulesCount >= 10);
    assert.equal(caps.ocr.available, false);

    const rulesRes = await authedFetch(baseUrl, agent, '/api/filesentry/rules');
    assert.equal(rulesRes.status, 200);
    const rulesData = (await rulesRes.json()) as { rules: any[] };
    assert.ok(rulesData.rules.some((r) => r.id === 'CV_EICAR_TEST_FILE' && r.isTestSignature));
  });

  dbIt('classifies benign text documents mentioning single words like password/urgent as Clean (no false positives)', async () => {
    const benignText = Buffer.from(
      [
        'IT Onboarding Guide - Password Policy Notes',
        'Please review our urgent care contact list and update your workstation password every 90 days.',
        'Direct deposit setup is handled internally through HR during orientation.',
      ].join('\n'),
      'utf8'
    );

    const res = await uploadBuffer('onboarding-notes.txt', benignText, 'text/plain');
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    assert.equal(scan.finalAssessment, 'Clean');
    assert.equal(scan.riskLevel, 'Minimal Risk');
    assert.equal(scan.stages.length, 13);
    assert.equal(scan.fileDetails.contentAnalysis.extractionStatus, 'extracted');
    assert.equal(scan.fileDetails.contentAnalysis.suspiciousContentDetected, false);
    // Engine availability depends on the host running the test. Validate the
    // reported state rather than assuming ClamAV/native YARA are absent.
    assert.equal(typeof scan.fileDetails.malwareInspection.clamav.available, 'boolean');
    assert.ok(
      ['executed', 'unavailable', 'execution_failed', 'rule_load_failed'].includes(
        scan.fileDetails.malwareInspection.yara.nativeEngineStatus
      )
    );
    assert.equal(scan.fileDetails.malwareInspection.yara.builtinMatcherStatus, 'completed');
    assert.ok(
      /built-in/i.test(scan.fileDetails.malwareInspection.yara.executionModeLabel || ''),
      'YARA execution mode must clearly distinguish built-in matching from native YARA'
    );
    assert.ok(scan.evidenceCounts, 'evidenceCounts must be present');
    assert.equal(scan.evidenceCounts.totalEvidenceFindings, scan.findings.length);
    const avStage = scan.stages.find((s: any) => s.name.startsWith('09 '));
    assert.equal(avStage.status, 'unavailable');
    assert.equal(scan.plainExplanation?.heading, 'What This File Means for You');
    const cleanPxText = JSON.stringify(scan.plainExplanation);
    assert.ok(/what completed cleanly/i.test(cleanPxText));
    assert.ok(/unavailable/i.test(cleanPxText));
    if (scan.fileDetails.malwareInspection.yara.nativeEngineStatus === 'executed') {
      assert.ok(/native yara/i.test(cleanPxText));
    } else {
      assert.ok(/not native yara|native yara unavailable/i.test(cleanPxText));
    }
  });

  dbIt('detects educational/simulated-phishing mitigating context while retaining suspicious evidence and source locations', async () => {
    const trainingDoc = Buffer.from(
      [
        'Cybersecurity Awareness Training — Simulated Phishing Sample',
        'NOTE: This is a fictional test document for educational demonstration only.',
        'Example phishing body:',
        'URGENT: Your account has been suspended immediately! Verify your identity within 24 hours.',
        'Enter your password and OTP code at https://example.com/auth?redirect=https%3A%2F%2Fexample.net%2Fdemo',
      ].join('\n'),
      'utf8'
    );

    const res = await uploadBuffer('phishing-training-sample.txt', trainingDoc, 'text/plain');
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    const ca = scan.fileDetails.contentAnalysis;
    assert.ok(
      Array.isArray(ca.mitigatingContext) && ca.mitigatingContext.length >= 1,
      'Educational / simulated phishing context must be detected'
    );
    assert.equal(ca.suspiciousContentDetected, true, 'Suspicious evidence must be retained, not suppressed');
    assert.ok(
      ca.indicators.some((ind: any) => typeof ind.sourceLocation === 'string' && ind.sourceLocation.startsWith('Line ')),
      'Content indicators must include Line N sourceLocation'
    );
    assert.ok(
      ca.extractedUrls.some((u: any) => u.domainClassification === 'reserved_documentation'),
      'Extracted example.com URL must carry LinkShield reserved_documentation classification'
    );
    assert.ok(
      ca.extractedUrls.some(
        (u: any) =>
          Array.isArray(u.redirectParameters) &&
          u.redirectParameters.some((r: any) => r.classification === 'external_redirect_parameter')
      ),
      'Extracted redirect query param must reuse LinkShield classification'
    );

    // Verify sourceLocation and mitigatingContext survive DB round-trip
    const getRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}`);
    assert.equal(getRes.status, 200);
    const reloaded = ((await getRes.json()) as { scan: any }).scan;
    assert.ok(reloaded.findings.some((f: any) => f.sourceLocation && f.mitigatingContext));
    assert.deepEqual(reloaded.evidenceCounts, scan.evidenceCounts);
  });

  dbIt('detects phishing social-engineering cues and inspects extracted URLs via LinkShield without visiting them', async () => {
    const phishText = Buffer.from(
      [
        'FINAL WARNING: Your account has been suspended immediately!',
        'Verify your identity within 24 hours to avoid permanent account closure.',
        'Enter your password and OTP code at the secure verification portal:',
        'https://login.microsoft.com.verify-billing.xyz/auth/reset?redirect=https%3A%2F%2Fevil.example.net',
      ].join('\n'),
      'utf8'
    );

    const res = await uploadBuffer('account-alert.txt', phishText, 'text/plain');
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    assert.equal(scan.finalAssessment, 'Suspicious');
    assert.ok(scan.riskScore < 90, 'Content-only phishing cues must not be scored as confirmed malware');
    assert.equal(scan.fileDetails.contentAnalysis.suspiciousContentDetected, true);
    assert.ok(scan.fileDetails.contentAnalysis.extractedUrls.length >= 1);
    assert.ok(
      scan.fileDetails.contentAnalysis.extractedUrls.some((u: any) =>
        u.url.includes('verify-billing.xyz')
      )
    );
    assert.ok(
      scan.findings.some((f: any) => f.category === 'Content Analysis' && f.detectionSource && f.matchedSnippet)
    );
  });

  dbIt('detects spam/prize scam language in text files as Suspicious', async () => {
    const spamText = Buffer.from(
      'Congratulations! You have won $500,000 in our international lottery. Claim your prize now by paying a small processing fee via wire transfer or gift card.',
      'utf8'
    );
    const res = await uploadBuffer('lottery-winner.txt', spamText, 'text/plain');
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    assert.equal(scan.finalAssessment, 'Suspicious');
    assert.ok(scan.fileDetails.contentAnalysis.indicators.some((i: any) => i.id.includes('spam_scam')));
  });

  dbIt('inspects a valid PDF, extracts metadata, SHA-256 hash, text content, and URI annotations', async () => {
    const pdfContent = Buffer.from(
      [
        '%PDF-1.7',
        '1 0 obj << /Title (Quarterly Report) /Author (Security Team) >> endobj',
        '2 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI (https://login.paypal.com.account-check.xyz/verify) >> >> endobj',
        '3 0 obj << /Length 120 >> stream',
        'BT /F1 12 Tf (Urgent account suspended. Please verify your password and confirm your banking details immediately.) Tj ET',
        'endstream endobj',
        '%%EOF',
      ].join('\n'),
      'latin1'
    );
    const expectedSha256 = crypto.createHash('sha256').update(pdfContent).digest('hex');

    const res = await uploadBuffer('report.pdf', pdfContent, 'application/pdf');
    assert.equal(res.status, 201);
    const body = (await res.json()) as { scans: any[] };
    const scan = body.scans[0];
    assert.equal(scan.module, 'file');
    assert.equal(scan.fileDetails.detectedType, 'PDF Document');
    assert.equal(scan.fileDetails.signatureMatch, 'matched');
    assert.equal(scan.fileDetails.sha256, expectedSha256);
    assert.equal(scan.fileDetails.metadata['Title'], 'Quarterly Report');
    assert.equal(scan.stages.length, 13);
    assert.ok(
      scan.fileDetails.contentAnalysis.extractedUrls.some((u: any) =>
        u.url.includes('account-check.xyz')
      )
    );
  });

  dbIt('extracts hyperlinks from DOCX word/_rels/document.xml.rels and flags suspicious Office documents', async () => {
    const zip = new AdmZip();
    zip.addFile(
      '[Content_Types].xml',
      Buffer.from(
        '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>'
      )
    );
    zip.addFile(
      'word/document.xml',
      Buffer.from(
        '<w:document><w:body><w:p><w:r><w:t>Your invoice is overdue. Verify your login credentials immediately.</w:t></w:r></w:p></w:body></w:document>'
      )
    );
    zip.addFile(
      'word/_rels/document.xml.rels',
      Buffer.from(
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://login.microsoft.com.billing-fix.xyz/auth" TargetMode="External"/></Relationships>'
      )
    );
    const docxBuffer = zip.toBuffer();

    const res = await uploadBuffer(
      'invoice.docx',
      docxBuffer,
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    );
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    assert.equal(scan.fileDetails.contentAnalysis.extractionStatus, 'extracted');
    assert.ok(
      scan.fileDetails.contentAnalysis.extractedUrls.some((u: any) =>
        u.url.includes('billing-fix.xyz')
      )
    );
    assert.equal(scan.finalAssessment, 'Suspicious');
  });

  dbIt('detects Office macro project artifacts (vbaProject.bin) in .docm files', async () => {
    const zip = new AdmZip();
    zip.addFile(
      '[Content_Types].xml',
      Buffer.from('<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>')
    );
    zip.addFile('word/document.xml', Buffer.from('<w:document><w:body><w:p><w:r><w:t>Enable content</w:t></w:r></w:p></w:body></w:document>'));
    zip.addFile('word/vbaProject.bin', Buffer.from('Sub AutoOpen() Shell "powershell -enc SQBFAFgA" End Sub'));

    const res = await uploadBuffer(
      'payroll.docm',
      zip.toBuffer(),
      'application/vnd.ms-word.document.macroEnabled.12'
    );
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    assert.ok(scan.fileDetails.characteristics.hasMacros);
    assert.ok(['Suspicious', 'Malicious'].includes(scan.finalAssessment));
  });

  dbIt('detects harmless EICAR test signature through built-in YARA matching without writing the signature to disk', async () => {
    const tmpFile = path.join(os.tmpdir(), `cybervault_yara_test_${Date.now()}.txt`);
    fs.writeFileSync(tmpFile, 'Harmless YARA scanner test fixture.');

    try {
      const yaraResult = await runYaraScan({
        filePath: tmpFile,
        fileCategory: 'text',
        extractedText: EICAR_TEST_SIGNATURE,
        isPlainTextFile: true,
      });

      assert.equal(yaraResult.status, 'matched');
      assert.ok(yaraResult.matches.some((m) => m.ruleId === 'CV_EICAR_TEST_FILE' && m.isTestSignature === true));
    } finally {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    }
  });

  dbIt('integrates cleanly with TCP clamd daemon for both clean and infected verdicts and emits malware notification', async () => {
    const tmpFile = path.join(os.tmpdir(), `cybervault_yara_test_${Date.now()}.txt`);
    fs.writeFileSync(tmpFile, Buffer.from('CyberVault harmless ClamAV protocol fixture', 'utf8'));

    const cleanMock = await createMockClamdServer('clean');
    const infectedMock = await createMockClamdServer('infected', 'Eicar-Signature');

    const prevHost = process.env.CLAMAV_HOST;
    const prevPort = process.env.CLAMAV_PORT;

    try {
      const cleanRes = await scanBufferWithClamd(
        { host: '127.0.0.1', port: cleanMock.port },
        tmpFile,
        5000,
        'clamav_daemon'
      );
      assert.equal(cleanRes.status, 'clean');
      assert.equal(cleanRes.available, true);
      assert.equal(cleanRes.signatureVersion, '27500');

      const infectedDirect = await scanBufferWithClamd(
        { host: '127.0.0.1', port: infectedMock.port },
        tmpFile,
        5000,
        'clamav_daemon'
      );
      assert.equal(infectedDirect.status, 'infected');
      assert.equal(infectedDirect.signatureMatch, 'Eicar-Signature');

      // Full end-to-end API upload against mock clamd returning FOUND
      process.env.CLAMAV_HOST = '127.0.0.1';
      process.env.CLAMAV_PORT = String(infectedMock.port);

      const uploadRes = await uploadBuffer('malware-sim.bin', Buffer.from('test payload'), 'application/octet-stream');
      assert.equal(uploadRes.status, 201);
      const { scans } = (await uploadRes.json()) as { scans: any[] };
      const scan = scans[0];
      assert.equal(scan.finalAssessment, 'Malicious');
      assert.equal(scan.riskLevel, 'Critical Risk');
      assert.ok(scan.riskScore >= 95);
      assert.equal(scan.fileDetails.malwareInspection.malwareConfirmed, true);
      assert.equal(scan.fileDetails.malwareInspection.clamav.status, 'infected');

      // Verify malware confirmation notification was generated
      const notifRes = await authedFetch(baseUrl, agent, '/api/notifications');
      assert.equal(notifRes.status, 200);
      const notifBody = (await notifRes.json()) as { notifications: any[] };
      assert.ok(notifBody.notifications.some((n) => /malware confirmed/i.test(n.title)));

      // Verify upgraded PDF report generates cleanly for the scan
      const pdfRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}/report.pdf`);
      assert.equal(pdfRes.status, 200);
      assert.equal(pdfRes.headers.get('content-type'), 'application/pdf');
      const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
      assert.equal(pdfBytes.subarray(0, 5).toString('ascii'), '%PDF-');
      assert.ok(pdfBytes.length > 1200);
    } finally {
      if (prevHost === undefined) delete process.env.CLAMAV_HOST;
      else process.env.CLAMAV_HOST = prevHost;
      if (prevPort === undefined) delete process.env.CLAMAV_PORT;
      else process.env.CLAMAV_PORT = prevPort;
      cleanMock.server.close();
      infectedMock.server.close();
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    }
  });

  dbIt('handles truncated/corrupt PNG and password-protected PDF without failing scan', async () => {
    const brokenPng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
    const pngRes = await uploadBuffer('corrupt.png', brokenPng, 'image/png');
    assert.equal(pngRes.status, 201);
    const pngBody = (await pngRes.json()) as { scans: any[] };
    assert.equal(pngBody.scans[0].scanStatus, 'completed_with_limitations');
    assert.ok(pngBody.scans[0].limitations.length > 0);

    const encPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /Encrypt 2 0 R /Title (Locked) >> endobj\n%%EOF\n',
      'latin1'
    );
    const encRes = await uploadBuffer('locked.pdf', encPdf, 'application/pdf');
    assert.equal(encRes.status, 201);
    const encBody = (await encRes.json()) as { scans: any[] };
    assert.equal(encBody.scans[0].fileDetails.isPasswordProtected, true);
    assert.equal(encBody.scans[0].fileDetails.contentAnalysis.extractionStatus, 'password_protected');
    assert.ok(encBody.scans[0].findings.some((f: any) => f.id === 'encrypted_protected_artifact'));
  });

  dbIt('inspects a PNG image and extracts dimensions while honestly reporting OCR unavailable', async () => {
    const png = Buffer.alloc(45);
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(png, 0);
    png.writeUInt32BE(13, 8);
    Buffer.from('IHDR').copy(png, 12);
    png.writeUInt32BE(120, 16);
    png.writeUInt32BE(80, 20);
    png[24] = 8;
    png.writeUInt32BE(0, 33);
    Buffer.from('IEND').copy(png, 37);

    const res = await uploadBuffer('sample.png', png, 'image/png');
    assert.equal(res.status, 201);
    const body = (await res.json()) as { scans: any[] };
    const scan = body.scans[0];
    assert.equal(scan.fileDetails.detectedType, 'PNG Image');
    assert.equal(scan.fileDetails.metadata['Width'], '120 px');
    assert.equal(scan.fileDetails.metadata['Height'], '80 px');
    assert.equal(scan.fileDetails.contentAnalysis.ocrAvailable, false);
  });

  dbIt('inspects a ZIP archive (including nested ZIP) and flags dangerous entries & path traversal', async () => {
    const innerZip = new AdmZip();
    innerZip.addFile('note.txt', Buffer.from('Nested note'));

    const zip = new AdmZip();
    zip.addFile('readme.txt', Buffer.from('Hello world'));
    zip.addFile('nested.zip', innerZip.toBuffer());
    zip.addFile('payload.exe', Buffer.from('MZ\x90\x00dummy'));
    zip.addFile('xx/escape.txt', Buffer.from('traversal'));
    const rawZip = zip.toBuffer();
    const replaced = Buffer.from(
      rawZip.toString('latin1').replace(/xx\/escape\.txt/g, '../escape.txt'),
      'latin1'
    );

    const res = await uploadBuffer('bundle.zip', replaced, 'application/zip');
    assert.equal(res.status, 201);
    const body = (await res.json()) as { scans: any[] };
    const scan = body.scans[0];
    assert.equal(scan.fileDetails.archiveSummary.isArchive, true);
    assert.equal(scan.fileDetails.archiveSummary.supported, true);
    assert.ok(scan.findings.some((f: any) => f.id === 'archive_path_traversal'));
    assert.ok(scan.findings.some((f: any) => f.id === 'archive_dangerous_entries'));
    assert.ok(['High Risk', 'Critical Risk'].includes(scan.riskLevel));
  });

  dbIt('detects Windows PE/MZ executable and extension spoofing', async () => {
    const mzHeader = Buffer.from('MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00', 'latin1');

    const exeRes = await uploadBuffer('installer.exe', mzHeader);
    assert.equal(exeRes.status, 201);
    const exeBody = (await exeRes.json()) as { scans: any[] };
    assert.equal(exeBody.scans[0].fileDetails.characteristics.isExecutable, true);

    const spoofRes = await uploadBuffer('invoice.pdf', mzHeader, 'application/pdf');
    assert.equal(spoofRes.status, 201);
    const spoofBody = (await spoofRes.json()) as { scans: any[] };
    const spoofScan = spoofBody.scans[0];
    assert.equal(spoofScan.fileDetails.signatureMatch, 'mismatch');
    assert.ok(spoofScan.findings.some((f: any) => f.id === 'extension_spoofing'));
    assert.ok(['High Risk', 'Critical Risk'].includes(spoofScan.riskLevel));
  });

  dbIt('handles unknown binary extensions gracefully and classifies empty files as Inconclusive', async () => {
    const customBytes = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33]);
    const res = await uploadBuffer('telemetry.custombin', customBytes);
    assert.equal(res.status, 201);
    const body = (await res.json()) as { scans: any[] };
    assert.equal(body.scans[0].fileDetails.detectedType, 'Unrecognized Binary Format');
    assert.equal(body.scans[0].riskLevel, 'Inconclusive');
    assert.equal(body.scans[0].finalAssessment, 'Unsupported');
    assert.equal(body.scans[0].scanStatus, 'completed_with_limitations');

    const emptyRes = await uploadBuffer('empty.txt', Buffer.alloc(0), 'text/plain');
    assert.equal(emptyRes.status, 201);
    const emptyBody = (await emptyRes.json()) as { scans: any[] };
    assert.equal(emptyBody.scans[0].riskLevel, 'Inconclusive');
    assert.equal(emptyBody.scans[0].finalAssessment, 'Inconclusive');
    assert.ok(emptyBody.scans[0].findings.some((f: any) => f.id === 'empty_file'));
  });

  dbIt('rejects oversized uploads with HTTP 413 and missing files with HTTP 400', async () => {
    await authedFetch(baseUrl, agent, '/api/settings', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ maxUploadMb: 1 }),
    });

    const overBuf = Buffer.alloc(1.5 * 1024 * 1024, 0x41);
    const overRes = await uploadBuffer('large.bin', overBuf);
    assert.equal(overRes.status, 413);

    await authedFetch(baseUrl, agent, '/api/settings', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ maxUploadMb: 25 }),
    });

    const emptyForm = new FormData();
    const invalidRes = await authedFetch(baseUrl, agent, '/api/filesentry/scan', {
      method: 'POST',
      body: emptyForm,
    });
    assert.equal(invalidRes.status, 400);
  });

  dbIt('handles Regression Case 2 (PDF 1.4 with /EmbeddedFile attachment) with metadata, hash, uninspected disclosure, entropy note, and real stage timings', async () => {
    const attachmentPayload = Buffer.from('Embedded sample attachment content for forensic testing.', 'utf8');
    const attachmentSha256 = crypto.createHash('sha256').update(attachmentPayload).digest('hex');
    const pdfContent = Buffer.from(
      [
        '%PDF-1.4',
        '1 0 obj << /Title (Knowledge Base) /Author (SAM) /Creator (DocGen) /Producer (PDFEngine 1.4) >> endobj',
        `2 0 obj << /Type /EmbeddedFile /Subtype /text#2Fplain /Params << /Size ${attachmentPayload.length} >> /Length ${attachmentPayload.length} >> stream`,
        attachmentPayload.toString('latin1'),
        'endstream endobj',
        '3 0 obj << /Type /Filespec /F (notes.txt) /UF (notes.txt) /EF << /F 2 0 R >> >> endobj',
        '4 0 obj << /Length 64 >> stream',
        'BT /F1 12 Tf (Clean benign technical documentation text.) Tj ET',
        'endstream endobj',
        '%%EOF',
      ].join('\n'),
      'latin1'
    );

    const res = await uploadBuffer('SAM-AI_knowledge.pdf', pdfContent, 'application/pdf');
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    assert.equal(scan.fileDetails.detectedType, 'PDF Document');
    assert.equal(scan.fileDetails.metadata['PDF Version'], '1.4');
    assert.equal(scan.fileDetails.metadata['Author'], 'SAM');
    assert.equal(scan.fileDetails.metadata['Creator'], 'DocGen');
    assert.equal(scan.fileDetails.metadata['Producer'], 'PDFEngine 1.4');
    assert.ok(Array.isArray(scan.fileDetails.embeddedAttachments));
    assert.equal(scan.fileDetails.embeddedAttachments.length, 1);
    assert.equal(scan.fileDetails.embeddedAttachments[0].name, 'notes.txt');
    assert.equal(scan.fileDetails.embeddedAttachments[0].subtypeMime, 'text/plain');
    assert.equal(scan.fileDetails.embeddedAttachments[0].sha256, attachmentSha256);
    assert.ok(scan.fileDetails.pdfSecurityFeatures?.hasEmbeddedFiles);
    assert.equal(scan.fileDetails.pdfSecurityFeatures?.embeddedFileCount, 1);

    const embFinding = scan.findings.find((f: any) => f.id === 'pdf_embedded_file_attachment');
    assert.ok(embFinding, 'Single structured PDF embedded attachment finding must exist');
    assert.equal(embFinding.severity, 'medium');
    assert.equal(embFinding.riskContribution, 15);
    assert.ok(/not inspected/i.test(embFinding.explanation));
    assert.equal(scan.riskScore, 15);
    assert.equal(scan.riskLevel, 'Low Risk');
    assert.ok(
      scan.scoringNotes?.some((n: string) => /Low Risk band/i.test(n)),
      'Must explain why Medium severity single finding yields Low Risk composite band'
    );
    assert.ok(scan.fileDetails.entropyNote && scan.fileDetails.entropyNote.length > 20);
    assert.equal(scan.stages.length, 13);
    assert.ok(
      scan.stages.every(
        (st: any) =>
          typeof st.startedAt === 'string' &&
          typeof st.completedAt === 'string' &&
          typeof st.durationMs === 'number' &&
          st.durationMs >= 0
      ),
      'All 13 FileSentry stages must carry real startedAt, completedAt, and durationMs'
    );
    const stage10 = scan.stages.find((s: any) => s.name.startsWith('10 '));
    assert.ok(
      ['10 Running Pattern-Based Malware Analysis', '10 Running YARA & Pattern Analysis'].includes(stage10.name),
      `Unexpected YARA stage label: ${stage10.name}`
    );

    assert.ok(scan.plainExplanation, 'plainExplanation must be attached to FileSentry scans');
    assert.equal(scan.plainExplanation.heading, 'What This File Means for You');
    assert.ok(scan.plainExplanation.overview.length > 20);
    assert.ok(scan.plainExplanation.certaintySummary.length > 20);
    assert.ok(scan.plainExplanation.items.length >= 2);
    assert.ok(
      scan.plainExplanation.items.every(
        (it: any) => Array.isArray(it.points) && it.points.length >= 2 && it.points.length <= 4
      ),
      'Each plainExplanation item must contain 2-4 readable bullet points'
    );
    const allFsText = JSON.stringify(scan.plainExplanation);
    assert.ok(/not confirmed malware|does not mean it is malware/i.test(allFsText));
    if (scan.fileDetails.malwareInspection.yara.nativeEngineStatus === 'executed') {
      assert.ok(/native yara/i.test(allFsText));
    } else {
      assert.ok(/not native yara|native yara unavailable/i.test(allFsText));
    }

    // Verify DB round-trip preserves contextualAssessment, scoringNotes, plainExplanation
    const persistedRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}`);
    assert.equal(persistedRes.status, 200);
    const persisted = ((await persistedRes.json()) as { scan: any }).scan;
    assert.deepEqual(persisted.scoringNotes, scan.scoringNotes);
    assert.equal(persisted.plainExplanation.heading, 'What This File Means for You');

    // Ensure full-width FileSentry PDF generates cleanly
    const pdfRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}/report.pdf`);
    assert.equal(pdfRes.status, 200);
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 5).toString('ascii'), '%PDF-');
    assert.ok(pdfBytes.length > 2500);
  });

  dbIt('handles Regression Case 3 (check.txt simulated phishing test sample) with reserved .invalid embedded URL and mitigating context', async () => {
    const paddingLines = Array.from(
      { length: 28 },
      (_, i) => `Section ${i + 1}: Benign training document notes for awareness review.`
    );
    const checkContent = Buffer.from(
      [
        'Simulated Phishing Test Sample - Security Awareness Exercise',
        'NOTE: This file is a harmless educational simulation.',
        ...paddingLines,
        'Example email excerpt below:',
        'URGENT: We detected unusual activity on your account. Please review the notice below:',
        'http://account-security-check.invalid/login?verify=true',
      ].join('\n'),
      'utf8'
    );

    const res = await uploadBuffer('check.txt', checkContent, 'text/plain');
    assert.equal(res.status, 201);
    const { scans } = (await res.json()) as { scans: any[] };
    const scan = scans[0];
    const ca = scan.fileDetails.contentAnalysis;
    assert.ok(
      Array.isArray(ca.mitigatingContext) && ca.mitigatingContext.length >= 1,
      'Simulated phishing sample context must be preserved'
    );
    assert.ok(
      ca.indicators.some(
        (ind: any) => ind.id === 'content_phishing_lure' || /phishing|urgency/i.test(ind.label)
      ),
      'Phishing lure indicator must remain visible for transparent review'
    );
    assert.ok(
      ca.indicators.some((ind: any) => ind.sourceLocation === 'Line 32'),
      'Expected suspicious line location to be recorded accurately'
    );
    const invUrl = ca.extractedUrls.find((u: any) =>
      u.normalizedUrl.includes('account-security-check.invalid')
    );
    assert.ok(invUrl, 'Embedded .invalid URL must be extracted');
    assert.equal(invUrl.domainClassification, 'reserved_invalid');
    assert.equal(invUrl.finalAssessment, 'Inconclusive');
    assert.equal(invUrl.riskScore, 8);
    assert.equal(invUrl.suspicious, false);

    const stage10 = scan.stages.find((s: any) => s.name.startsWith('10 '));
    assert.ok(
      ['10 Running Pattern-Based Malware Analysis', '10 Running YARA & Pattern Analysis'].includes(stage10.name),
      `Unexpected YARA stage label: ${stage10.name}`
    );

    assert.ok(scan.plainExplanation, 'plainExplanation must exist on check.txt scan');
    assert.equal(scan.plainExplanation.heading, 'What This File Means for You');
    const text = JSON.stringify(scan.plainExplanation);
    assert.ok(/simulat|test|educational|training/i.test(text));
    assert.ok(/\.invalid|reserved|inconclusive/i.test(text));

    const pdfRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}/report.pdf`);
    assert.equal(pdfRes.status, 200);
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 5).toString('ascii'), '%PDF-');
    assert.ok(pdfBytes.length > 2500);
  });

  dbIt('detects PDF with /JavaScript and double-extension executable masquerading', async () => {
    const jsPdf = Buffer.from(
      '%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF\n',
      'latin1'
    );
    const jsRes = await uploadBuffer('interactive.pdf', jsPdf, 'application/pdf');
    assert.equal(jsRes.status, 201);
    const jsScan = ((await jsRes.json()) as { scans: any[] }).scans[0];
    assert.equal(jsScan.fileDetails.characteristics.hasEmbeddedScripts, true);
    assert.equal(jsScan.fileDetails.pdfSecurityFeatures?.hasJavaScript, true);
    assert.equal(jsScan.fileDetails.pdfSecurityFeatures?.hasOpenAction, true);

    const dblRes = await uploadBuffer('invoice.pdf.exe', Buffer.from('MZ\x90\x00dummy', 'latin1'));
    assert.equal(dblRes.status, 201);
    const dblScan = ((await dblRes.json()) as { scans: any[] }).scans[0];
    assert.equal(dblScan.fileDetails.characteristics.hasDoubleExtension, true);
    assert.ok(dblScan.findings.some((f: any) => f.id === 'double_extension'));
  });

  dbIt('cleans up temporary uploaded files after scanning', () => {
    const remaining = fs.existsSync(config.tempUploadDir)
      ? fs.readdirSync(config.tempUploadDir).filter((f) => f.endsWith('.bin'))
      : [];
    assert.equal(remaining.length, 0);
  });
});
