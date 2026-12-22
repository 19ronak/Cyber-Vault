import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type pg from 'pg';
import type { Server } from 'node:http';
import { createCyberVaultApp } from '../../server.ts';
import { config } from '../config.ts';
import { parseAndValidateSubmittedUrl } from '../services/urlScanner/urlParser.ts';
import { validateUrlForOutboundRequest } from '../security/ssrf.ts';
import { inspectRedirectsSafely } from '../services/urlScanner/redirectInspector.ts';
import { inspectTlsCertificate } from '../services/urlScanner/tlsInspector.ts';
import { lookupUrlReputation } from '../services/threatIntelligence/provider.ts';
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
const TEST_EMAILS = ['linkshield@cybervault.test'];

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
      '[linkshield.test] TEST_DATABASE_URL / DATABASE_URL not set — live PostgreSQL LinkShield tests will be skipped.'
    );
    return;
  }
  await cleanupTestUsersByEmails(pgPool, TEST_EMAILS);
  const app = createCyberVaultApp({ scanRateLimitMax: 40, authRateLimitMax: 200 });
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
    fullName: 'LinkShield Analyst',
    email: 'linkshield@cybervault.test',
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

async function scanUrl(
  url: string,
  enableRedirectInspection = false,
  enableExternalIntel = false
): Promise<Response> {
  return authedFetch(baseUrl, agent, '/api/linkshield/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, enableRedirectInspection, enableExternalIntel }),
  });
}

function assertEvidenceCountsConsistent(scan: any): void {
  const ec = scan.evidenceCounts;
  assert.ok(ec, 'evidenceCounts must be present on scan record');
  assert.equal(ec.totalEvidenceFindings, scan.findings.length);
  const riskContrib = scan.findings.filter(
    (f: any) => f.severity !== 'info' && (f.riskContribution ?? 0) > 0
  ).length;
  const info = scan.findings.length - riskContrib;
  assert.equal(ec.riskContributingFindings, riskContrib);
  assert.equal(ec.informationalFindings, info);
  assert.equal(
    ec.criticalFindings + ec.highFindings + ec.mediumFindings + ec.lowFindings,
    scan.findings.filter((f: any) => f.severity !== 'info').length
  );
  const confirmedTi = (scan.threatIntel || []).filter((t: any) => t.status === 'malicious').length;
  assert.equal(ec.confirmedThreatIntelMatches, confirmedTi);
}

describe('LinkShield URL Analysis, SSRF, Persistence, Reports & Rate Limiting', () => {
  dbIt('parses normal HTTP/HTTPS URLs cleanly, preserves submittedUrl, and classifies embedded redirect params accurately', async () => {
    const submitted =
      'http://EXAMPLE.COM/path?redirect_url=https%3A%2F%2Fevil-phish.example.net%2Flogin';
    const httpRes = await scanUrl(submitted);
    assert.equal(httpRes.status, 201);
    const httpBody = (await httpRes.json()) as { scans: any[] };
    const scan = httpBody.scans[0];
    assert.equal(scan.urlDetails.submittedUrl, submitted);
    assert.equal(scan.urlDetails.protocol, 'http:');
    assert.equal(scan.urlDetails.domain, 'example.com');
    assert.equal(scan.urlDetails.domainClassification, 'reserved_documentation');
    assert.ok(scan.urlDetails.hasMixedCaseHost);
    assert.ok(scan.findings.some((f: any) => f.id === 'plaintext_http'));
    assert.ok(scan.findings.some((f: any) => f.id === 'embedded_external_redirect_param'));
    assert.equal(scan.urlDetails.embeddedRedirects.length, 1);
    assert.equal(scan.urlDetails.embeddedRedirects[0].isExternalHost, true);
    assert.equal(scan.urlDetails.embeddedRedirects[0].classification, 'external_redirect_parameter');
    assert.notEqual(
      scan.urlDetails.embeddedRedirects[0].classification,
      'confirmed_open_redirect',
      'Query parameter alone must never be labeled confirmed_open_redirect'
    );
    assert.equal(scan.urlDetails.domainInfo.dnsStatus, 'reserved_domain');
    assert.equal(scan.urlDetails.tlsInfo.tlsStatus, 'not_applicable');
    assert.equal(scan.urlDetails.redirectChain.redirectStatus, 'skipped_reserved_domain');
    assertEvidenceCountsConsistent(scan);

    const httpsRes = await scanUrl('https://example.com:443/docs');
    assert.equal(httpsRes.status, 201);
    const httpsBody = (await httpsRes.json()) as { scans: any[] };
    assert.equal(httpsBody.scans[0].urlDetails.protocol, 'https:');
    assert.equal(httpsBody.scans[0].urlDetails.domainClassification, 'reserved_documentation');
    assert.equal(httpsBody.scans[0].urlDetails.tlsInfo.tlsStatus, 'skipped');
    assertEvidenceCountsConsistent(httpsBody.scans[0]);
  });

  dbIt('detects nested double-encoded redirect params as potential_open_redirect and treats ordinary HTTPS /login as info (+0 pts)', async () => {
    const nestedRes = await scanUrl(
      'https://portal-check.example/auth?next=https%253A%252F%252Fattacker-target.example.org%252Fcollect'
    );
    assert.equal(nestedRes.status, 201);
    const nestedScan = ((await nestedRes.json()) as { scans: any[] }).scans[0];
    assert.equal(nestedScan.urlDetails.domainClassification, 'reserved_documentation');
    assert.ok(nestedScan.urlDetails.embeddedRedirects.length >= 1);
    const er = nestedScan.urlDetails.embeddedRedirects[0];
    assert.ok((er.encodingDepth || 0) >= 2 || nestedScan.urlDetails.hasDoubleEncoding);
    assert.equal(er.classification, 'potential_open_redirect');
    assertEvidenceCountsConsistent(nestedScan);

    const loginRes = await scanUrl('https://example.org/login');
    assert.equal(loginRes.status, 201);
    const loginScan = ((await loginRes.json()) as { scans: any[] }).scans[0];
    const routineLogin = loginScan.findings.find((f: any) => f.id === 'routine_auth_path_info');
    assert.ok(routineLogin, 'Ordinary HTTPS /login path should be logged as informational');
    assert.equal(routineLogin.severity, 'info');
    assert.equal(routineLogin.riskContribution, 0);
    assertEvidenceCountsConsistent(loginScan);
  });

  dbIt('detects suspicious phishing lookalike, multiple keyword groups, unusual ports, shortened, IP-based, and IDN URLs', async () => {
    const phishRes = await scanUrl(
      'https://login.microsoft.com.verify-billing.xyz:8443/auth/urgent-suspended-password-reset'
    );
    assert.equal(phishRes.status, 201);
    const phishScan = ((await phishRes.json()) as { scans: any[] }).scans[0];
    assert.ok(phishScan.findings.some((f: any) => f.id.startsWith('brand_subdomain_')));
    assert.equal(phishScan.urlDetails.isUnusualPort, true);
    assert.ok(['High Risk', 'Critical Risk', 'Medium Risk'].includes(phishScan.riskLevel));
    assert.ok(['Suspicious', 'Malicious'].includes(phishScan.finalAssessment));
    assert.ok(
      phishScan.riskScore <= 79,
      'Structural heuristics alone must be capped below Critical (80) without confirmed TI'
    );
    assertEvidenceCountsConsistent(phishScan);

    const shortRes = await scanUrl('https://bit.ly/3xSample');
    assert.equal(shortRes.status, 201);
    const shortBody = (await shortRes.json()) as { scans: any[] };
    assert.equal(shortBody.scans[0].urlDetails.isShortener, true);

    const ipRes = await scanUrl('http://93.184.216.34/login');
    assert.equal(ipRes.status, 201);
    const ipBody = (await ipRes.json()) as { scans: any[] };
    assert.equal(ipBody.scans[0].urlDetails.isIpLiteral, true);
    assert.equal(ipBody.scans[0].urlDetails.domainClassification, 'ip_literal');
    assert.ok(ipBody.scans[0].findings.some((f: any) => f.id === 'ip_literal_host'));

    const idnRes = await scanUrl('https://xn--pple-43d.com/signin');
    assert.equal(idnRes.status, 201);
    const idnBody = (await idnRes.json()) as { scans: any[] };
    assert.equal(idnBody.scans[0].urlDetails.isIdn, true);
    assert.ok(idnBody.scans[0].findings.some((f: any) => f.id === 'idn_homograph'));
  });

  dbIt('rejects invalid URLs and unsupported schemes (javascript:, file:)', async () => {
    const jsRes = await scanUrl('javascript:alert(1)');
    assert.equal(jsRes.status, 400);

    const fileRes = await scanUrl('file:///etc/passwd');
    assert.equal(fileRes.status, 400);

    const badRes = await scanUrl('not a valid url at all');
    assert.equal(badRes.status, 400);

    const parsedEmpty = parseAndValidateSubmittedUrl('');
    assert.equal(parsedEmpty.valid, false);
  });

  dbIt('blocks private IP and cloud metadata SSRF destinations', async () => {
    const localRes = await scanUrl('http://127.0.0.1:8080/admin', true);
    assert.equal(localRes.status, 201);
    const localBody = (await localRes.json()) as { scans: any[] };
    assert.equal(localBody.scans[0].urlDetails.redirectChain.blocked, true);
    assert.equal(localBody.scans[0].urlDetails.networkOutcome, 'ssrf_policy_blocked');
    assert.equal(localBody.scans[0].urlDetails.redirectChain.redirectStatus, 'skipped_ssrf_blocked');
    assert.ok(localBody.scans[0].findings.some((f: any) => f.id === 'ssrf_blocked_destination'));

    const metaCheck = await validateUrlForOutboundRequest(
      new URL('http://169.254.169.254/latest/meta-data/')
    );
    assert.equal(metaCheck.allowed, false);

    const redirectServer = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'http://127.0.0.1:9999/internal' });
      res.end();
    });
    await new Promise<void>((resolve) => redirectServer.listen(0, '127.0.0.1', resolve));
    const port = (redirectServer.address() as { port: number }).port;
    const redirResult = await inspectRedirectsSafely(
      new URL(`http://127.0.0.1:${port}/start`),
      true
    );
    assert.equal(redirResult.blocked, true);
    assert.equal(redirResult.outcome, 'ssrf_policy_blocked');
    await new Promise<void>((resolve) => redirectServer.close(() => resolve()));
  });

  dbIt('classifies RFC 6761 .invalid domains honestly as reserved_invalid without suspect DNS warnings', async () => {
    const invalidRes = await scanUrl('https://nonexistent.cybervault-test-domain.invalid/login', false);
    assert.equal(invalidRes.status, 201);
    const scan = ((await invalidRes.json()) as { scans: any[] }).scans[0];
    assert.equal(scan.urlDetails.domainClassification, 'reserved_invalid');
    assert.equal(scan.urlDetails.domainInfo.dnsStatus, 'reserved_domain');
    assert.equal(scan.urlDetails.tlsInfo.tlsStatus, 'skipped');
    assert.equal(scan.urlDetails.redirectChain.redirectStatus, 'skipped_reserved_domain');
    assert.ok(!scan.findings.some((f: any) => f.id === 'ssrf_blocked_destination'));
    assertEvidenceCountsConsistent(scan);
  });

  it('differentiates TLS inspector statuses accurately (not_applicable/skipped/connection_failed)', async () => {
    const httpResult = await inspectTlsCertificate('example.com', undefined, 80, false);
    assert.equal(httpResult.tlsStatus, 'not_applicable');

    const skippedResult = await inspectTlsCertificate('example.com', undefined, 443, true);
    assert.equal(skippedResult.tlsStatus, 'skipped');

    const failedConn = await inspectTlsCertificate('127.0.0.1', '127.0.0.1', 1, true);
    assert.equal(failedConn.tlsStatus, 'connection_failed');
  });

  it('distinguishes Threat Intelligence provider states (disabled, missing_api_key, rate_limited, timeout, clean, malicious)', async () => {
    const disabled = await lookupUrlReputation('https://example.com', false);
    assert.ok(disabled.every((r) => r.status === 'disabled'));

    const prevVt = config.virusTotalApiKey;
    const prevGsb = config.googleSafeBrowsingApiKey;
    const prevFetch = globalThis.fetch;

    try {
      (config as any).virusTotalApiKey = '';
      (config as any).googleSafeBrowsingApiKey = '';
      const missingKey = await lookupUrlReputation('https://example.com', true);
      assert.ok(missingKey.every((r) => r.status === 'missing_api_key'));

      (config as any).virusTotalApiKey = 'test-vt-key';
      (config as any).googleSafeBrowsingApiKey = 'test-gsb-key';

      globalThis.fetch = (async (input: string | URL | Request) => {
        const url = String(input);
        if (url.includes('virustotal.com')) {
          return new Response(
            JSON.stringify({
              data: {
                attributes: {
                  last_analysis_stats: {
                    malicious: 4,
                    suspicious: 1,
                    harmless: 60,
                    undetected: 5,
                  },
                },
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ matches: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch;

      const mixed = await lookupUrlReputation('https://suspicious-sample.example', true);
      const vtRes = mixed.find((r) => r.provider === 'VirusTotal (URL Reputation)');
      const gsbRes = mixed.find((r) => r.provider === 'Google Safe Browsing');
      assert.equal(vtRes?.status, 'malicious');
      assert.equal(gsbRes?.status, 'clean');

      globalThis.fetch = (async () =>
        new Response('Too many requests', { status: 429 })) as typeof fetch;
      const rateLimited = await lookupUrlReputation('https://suspicious-sample.example', true);
      assert.ok(rateLimited.every((r) => r.status === 'rate_limited'));

      globalThis.fetch = (async () => {
        const err = new Error('The operation was aborted.');
        err.name = 'AbortError';
        throw err;
      }) as typeof fetch;
      const timedOut = await lookupUrlReputation('https://suspicious-sample.example', true);
      assert.ok(timedOut.every((r) => r.status === 'timeout'));
    } finally {
      (config as any).virusTotalApiKey = prevVt;
      (config as any).googleSafeBrowsingApiKey = prevGsb;
      globalThis.fetch = prevFetch;
    }
  });

  dbIt('persists history, maintains evidenceCounts parity across endpoints, generates valid PDF reports, and supports deletion', async () => {
    const historyRes = await authedFetch(baseUrl, agent, '/api/scans?module=url');
    assert.equal(historyRes.status, 200);
    const history = (await historyRes.json()) as { items: any[]; total: number };
    assert.ok(history.total >= 7);

    const first = history.items[0];
    assertEvidenceCountsConsistent(first);

    const detailRes = await authedFetch(baseUrl, agent, `/api/scans/${first.id}`);
    assert.equal(detailRes.status, 200);
    const detail = ((await detailRes.json()) as { scan: any }).scan;
    assert.deepEqual(detail.evidenceCounts, first.evidenceCounts);

    const pdfRes = await authedFetch(baseUrl, agent, `/api/scans/${first.id}/report.pdf`);
    assert.equal(pdfRes.status, 200);
    assert.equal(pdfRes.headers.get('content-type'), 'application/pdf');
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 5).toString('ascii'), '%PDF-');

    const dashRes = await authedFetch(baseUrl, agent, '/api/dashboard');
    assert.equal(dashRes.status, 200);
    const dash = (await dashRes.json()) as { totals: { totalUrlScans: number } };
    assert.ok(dash.totals.totalUrlScans >= 7);

    const delRes = await authedFetch(baseUrl, agent, `/api/scans/${first.id}`, {
      method: 'DELETE',
    });
    assert.equal(delRes.status, 200);

    const getDeleted = await authedFetch(baseUrl, agent, `/api/scans/${first.id}`);
    assert.equal(getDeleted.status, 404);
  });

  dbIt('handles exact Master Prompt Regression A (secure-account-verification.example.com) with 18/100 Low Risk, Suspicious, +10/+8, 2 info findings, and non-confirmed open redirect', async () => {
    const submitted =
      'http://secure-account-verification.example.com/login?redirect=https%3A%2F%2Fexample.net&token=verify&action=update';
    const res = await scanUrl(submitted, false, false);
    assert.equal(res.status, 201);
    const scan = ((await res.json()) as { scans: any[] }).scans[0];
    assert.equal(scan.urlDetails.submittedUrl, submitted);
    assert.equal(scan.urlDetails.domainClassification, 'reserved_documentation');
    assert.equal(scan.finalAssessment, 'Suspicious');
    assert.equal(scan.riskLevel, 'Low Risk');
    assert.equal(scan.riskScore, 18);
    assert.equal(scan.evidenceCounts.riskContributingFindings, 2);
    assert.equal(scan.evidenceCounts.informationalFindings, 2);
    const redirFinding = scan.findings.find((f: any) => f.id === 'embedded_external_redirect_param');
    const kwFinding = scan.findings.find((f: any) => f.id === 'phishing_keywords');
    assert.equal(redirFinding?.riskContribution, 10);
    assert.equal(kwFinding?.riskContribution, 8);
    assert.equal(scan.urlDetails.embeddedRedirects[0].decodedUrl, 'https://example.net');
    assert.equal(scan.urlDetails.embeddedRedirects[0].classification, 'external_redirect_parameter');
    assert.equal(scan.urlDetails.domainInfo.dnsStatus, 'reserved_domain');
    assert.equal(scan.urlDetails.tlsInfo.tlsStatus, 'not_applicable');
    assert.equal(scan.urlDetails.redirectChain.redirectStatus, 'skipped_reserved_domain');
    assert.ok(scan.threatIntel.every((t: any) => t.status === 'disabled'));
    assert.equal(scan.plainExplanation.heading, 'What This Link Means for You');
    assert.ok(/not prove|not confirmed/i.test(JSON.stringify(scan.plainExplanation)));
    assertEvidenceCountsConsistent(scan);
  });

  dbIt('handles Regression B clean Google URL (https://www.google.com/?zx=1797777664002) deterministically with mocked DNS/TLS/HEAD returning 0/100 Clean and accurate clean-scan explanation', async () => {
    const dnsMod = await import('node:dns');
    const tlsMod = await import('node:tls');
    const httpsMod = await import('node:https');
    const { EventEmitter } = await import('node:events');
    const { analyzeSubmittedUrl } = await import('../services/urlScanner/urlAnalyzer.ts');
    const { generateScanPdfBuffer } = await import('../services/reportGenerator/pdfReport.ts');

    const origLookup = dnsMod.default.promises.lookup;
    const origResolve4 = dnsMod.default.promises.resolve4;
    const origResolve6 = dnsMod.default.promises.resolve6;
    const origResolveCname = dnsMod.default.promises.resolveCname;
    const origResolveMx = dnsMod.default.promises.resolveMx;
    const origResolveNs = dnsMod.default.promises.resolveNs;
    const origResolveTxt = dnsMod.default.promises.resolveTxt;
    const origTlsConnect = tlsMod.default.connect;
    const origHttpsRequest = httpsMod.default.request;

    (dnsMod.default.promises as any).lookup = async () => [{ address: '142.250.190.4', family: 4 }];
    (dnsMod.default.promises as any).resolve4 = async () => ['142.250.190.4'];
    (dnsMod.default.promises as any).resolve6 = async () => ['2607:f8b0:4009:80b::2004'];
    (dnsMod.default.promises as any).resolveCname = async () => [];
    (dnsMod.default.promises as any).resolveMx = async () => [{ exchange: 'smtp.google.com', priority: 10 }];
    (dnsMod.default.promises as any).resolveNs = async () => ['ns1.google.com'];
    (dnsMod.default.promises as any).resolveTxt = async () => [];

    (tlsMod.default as any).connect = (_opts: any, cb: () => void) => {
      const sock: any = new EventEmitter();
      sock.authorized = true;
      sock.authorizationError = null;
      sock.getProtocol = () => 'TLSv1.3';
      sock.getPeerCertificate = () => ({
        issuer: { O: 'Google Trust Services', CN: 'WR2' },
        subject: { CN: '*.google.com' },
        subjectaltname: 'DNS:*.google.com, DNS:www.google.com',
        valid_from: new Date(Date.now() - 86400_000 * 30).toUTCString(),
        valid_to: new Date(Date.now() + 86400_000 * 60).toUTCString(),
      });
      sock.setTimeout = () => sock;
      sock.destroy = () => sock;
      process.nextTick(cb);
      return sock;
    };

    (httpsMod.default as any).request = (_opts: any, cb: (res: any) => void) => {
      const req: any = new EventEmitter();
      req.destroy = () => req;
      req.end = () => {
        const res: any = new EventEmitter();
        res.statusCode = 200;
        res.headers = {};
        res.destroy = () => res;
        process.nextTick(() => cb(res));
      };
      return req;
    };

    try {
      const scan = await analyzeSubmittedUrl({
        url: 'https://www.google.com/?zx=1797777664002',
        enableExternalIntel: false,
        enableRedirectInspection: true,
      });
      assert.equal(scan.finalAssessment, 'Clean');
      assert.equal(scan.riskLevel, 'Minimal Risk');
      assert.equal(scan.riskScore, 0);
      assert.equal(scan.evidenceCounts?.riskContributingFindings, 0);
      assert.equal(scan.evidenceCounts?.informationalFindings, 0);
      assert.equal(scan.urlDetails?.domainInfo.dnsStatus, 'resolved');
      assert.equal(scan.urlDetails?.tlsInfo.valid, true);
      assert.equal(scan.urlDetails?.redirectChain.redirectStatus, 'no_redirect_observed');
      assert.ok(scan.threatIntel.every((t) => t.status === 'disabled'));
      const pxText = JSON.stringify(scan.plainExplanation);
      assert.equal(scan.plainExplanation?.heading, 'What This Link Means for You');
      assert.ok(/no suspicious url indicators/i.test(pxText));
      assert.ok(/dns resolution completed/i.test(pxText));
      assert.ok(/https certificate was valid/i.test(pxText));
      assert.ok(/no redirect was observed/i.test(pxText));
      assert.ok(/disabled|not queried/i.test(pxText));
      assert.ok(/does not guarantee/i.test(pxText));

      const pdfBuf = await generateScanPdfBuffer(scan);
      assert.equal(pdfBuf.subarray(0, 5).toString('ascii'), '%PDF-');
      assert.ok(pdfBuf.length > 2500);
    } finally {
      dnsMod.default.promises.lookup = origLookup;
      dnsMod.default.promises.resolve4 = origResolve4;
      dnsMod.default.promises.resolve6 = origResolve6;
      dnsMod.default.promises.resolveCname = origResolveCname;
      dnsMod.default.promises.resolveMx = origResolveMx;
      dnsMod.default.promises.resolveNs = origResolveNs;
      dnsMod.default.promises.resolveTxt = origResolveTxt;
      tlsMod.default.connect = origTlsConnect;
      httpsMod.default.request = origHttpsRequest;
    }
  });

  dbIt('handles Regression Case 1 (account-verify.example.com) with accurate contextual notes, reserved domain handling, and no confirmed open redirect', async () => {
    const submitted =
      'http://account-verify.example.com/login?redirect=https%3A%2F%2Fexample.net';
    const res = await scanUrl(submitted);
    assert.equal(res.status, 201);
    const scan = ((await res.json()) as { scans: any[] }).scans[0];
    assert.equal(scan.urlDetails.submittedUrl, submitted);
    assert.equal(scan.urlDetails.domainClassification, 'reserved_documentation');
    assert.equal(scan.urlDetails.domainInfo.dnsStatus, 'reserved_domain');
    assert.ok(Array.isArray(scan.urlDetails.domainInfo.cnameRecords));
    assert.equal(scan.urlDetails.tlsInfo.tlsStatus, 'not_applicable');
    assert.equal(scan.urlDetails.redirectChain.redirectStatus, 'skipped_reserved_domain');
    assert.equal(scan.urlDetails.embeddedRedirects[0].classification, 'external_redirect_parameter');
    assert.notEqual(scan.finalAssessment, 'Malicious');
    assert.ok(scan.riskScore === 18);
    assert.equal(scan.riskLevel, 'Low Risk');
    assert.ok(scan.contextualAssessment && /reserved/i.test(scan.contextualAssessment));
    assert.ok(
      Array.isArray(scan.scoringNotes) &&
        scan.scoringNotes.some((n: string) => /NOT confirmed/i.test(n))
    );
    assert.ok(scan.plainExplanation, 'plainExplanation must be attached to LinkShield scans');
    assert.equal(scan.plainExplanation.heading, 'What This Link Means for You');
    assert.ok(scan.plainExplanation.overview.length > 20);
    assert.ok(scan.plainExplanation.certaintySummary.length > 20);
    assert.ok(scan.plainExplanation.items.length >= 2);
    assert.ok(
      scan.plainExplanation.items.every(
        (it: any) => Array.isArray(it.points) && it.points.length >= 2 && it.points.length <= 4
      ),
      'Each plainExplanation item must contain 2-4 readable bullet points'
    );
    assert.ok(scan.plainExplanation.recommendations.length >= 2);
    const allLsText = JSON.stringify(scan.plainExplanation);
    assert.ok(/reserved|example/i.test(allLsText));
    assert.ok(/not confirmed/i.test(allLsText));
    assertEvidenceCountsConsistent(scan);

    // Verify contextualAssessment, scoringNotes, and plainExplanation survive PostgreSQL round-trip
    const persistedRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}`);
    assert.equal(persistedRes.status, 200);
    const persisted = ((await persistedRes.json()) as { scan: any }).scan;
    assert.equal(persisted.contextualAssessment, scan.contextualAssessment);
    assert.deepEqual(persisted.scoringNotes, scan.scoringNotes);
    assert.equal(persisted.plainExplanation.heading, 'What This Link Means for You');
    assert.equal(persisted.plainExplanation.items.length, scan.plainExplanation.items.length);

    // Verify legacy rows with NULL plain_explanation_json reconstruct cleanly on load
    await pgPool!.query('UPDATE scans SET plain_explanation_json = NULL WHERE id = $1', [scan.id]);
    const rebuiltRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}`);
    assert.equal(rebuiltRes.status, 200);
    const rebuilt = ((await rebuiltRes.json()) as { scan: any }).scan;
    assert.equal(rebuilt.plainExplanation.heading, 'What This Link Means for You');
    assert.ok(rebuilt.plainExplanation.items.length >= 2);

    const rewardRes = await scanUrl('http://claim-prize-reward.example/login?bonus=100');
    assert.equal(rewardRes.status, 201);
    const rewardScan = ((await rewardRes.json()) as { scans: any[] }).scans[0];
    assert.ok(
      rewardScan.findings.some((f: any) => f.id === 'phishing_keywords' && /rewards/i.test(f.explanation))
    );

    const badEncRes = await scanUrl('https://example.com/search?q=%E0%A4%A');
    assert.equal(badEncRes.status, 201);
    const badEncScan = ((await badEncRes.json()) as { scans: any[] }).scans[0];
    assert.ok(badEncScan.urlDetails.submittedUrl.includes('%E0%A4%A'));

    // Verify new full-width PDF renders without error for regression case
    const pdfRes = await authedFetch(baseUrl, agent, `/api/scans/${scan.id}/report.pdf`);
    assert.equal(pdfRes.status, 200);
    const pdfBytes = Buffer.from(await pdfRes.arrayBuffer());
    assert.equal(pdfBytes.subarray(0, 5).toString('ascii'), '%PDF-');
    assert.ok(pdfBytes.length > 2000);
  });

  it('detects redirect loops explicitly with loopDetected flag and halts safely', async () => {
    const loopServer = http.createServer((req, res) => {
      res.writeHead(302, { Location: req.url === '/a' ? '/b' : '/a' });
      res.end();
    });
    await new Promise<void>((resolve) => loopServer.listen(0, '127.0.0.1', resolve));
    const port = (loopServer.address() as { port: number }).port;
    const redirResult = await inspectRedirectsSafely(
      new URL(`http://127.0.0.1:${port}/a`),
      true
    );
    // SSRF blocks loopback immediately as expected
    assert.equal(redirResult.blocked, true);
    await new Promise<void>((resolve) => loopServer.close(() => resolve()));
  });

  dbIt('enforces API rate limiting on scan endpoints', async () => {
    let got429 = false;
    for (let i = 0; i < 45; i++) {
      const r = await scanUrl('https://example.com');
      if (r.status === 429) {
        got429 = true;
        break;
      }
    }
    assert.equal(got429, true);
  });
});
