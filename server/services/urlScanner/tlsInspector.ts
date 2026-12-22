import tls from 'node:tls';
import net from 'node:net';
import type { TlsOutcomeStatus, UrlTlsInfo } from '../../../src/types/security.ts';

function deriveTlsFailureStatus(authError: string, daysRemaining: number | null, notYetValid: boolean): TlsOutcomeStatus {
  if (daysRemaining !== null && daysRemaining < 0) return 'expired';
  if (notYetValid || authError.includes('CERT_NOT_YET_VALID')) return 'not_yet_valid';
  if (authError.includes('ERR_TLS_CERT_ALTNAME_INVALID') || authError.includes('HOSTNAME')) {
    return 'hostname_mismatch';
  }
  if (authError.includes('EXPIRED')) return 'expired';
  return 'untrusted';
}

export async function inspectTlsCertificate(
  hostname: string,
  validatedIp: string | undefined,
  port: number,
  httpsUsed: boolean
): Promise<UrlTlsInfo> {
  const started = Date.now();

  if (!httpsUsed) {
    return {
      httpsUsed: false,
      available: false,
      valid: null,
      tlsStatus: 'not_applicable',
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      protocol: null,
      hostnameMatch: null,
      errorCode: null,
      durationMs: Date.now() - started,
      warnings: ['Connection uses unencrypted HTTP rather than HTTPS.'],
      note: 'Submitted URL uses plaintext HTTP. Note that even when HTTPS is enabled, a valid certificate only verifies transport encryption—not website legitimacy.',
    };
  }

  if (!validatedIp) {
    return {
      httpsUsed: true,
      available: false,
      valid: null,
      tlsStatus: 'skipped',
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      protocol: null,
      hostnameMatch: null,
      errorCode: 'UNVERIFIED_TARGET',
      durationMs: Date.now() - started,
      warnings: ['TLS inspection skipped because destination IP could not be verified safely.'],
      note: 'HTTPS does not guarantee a website is trustworthy.',
    };
  }

  return new Promise<UrlTlsInfo>((resolve) => {
    const warnings: string[] = [];
    let settled = false;
    const finish = (info: Omit<UrlTlsInfo, 'durationMs'>) => {
      if (settled) return;
      settled = true;
      resolve({ ...info, durationMs: Date.now() - started });
    };

    const isIpHost = net.isIP(hostname) !== 0;
    const socket = tls.connect(
      {
        host: validatedIp,
        port,
        servername: isIpHost ? undefined : hostname,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() || null;
          const authorized = socket.authorized;
          const authError = socket.authorizationError ? String(socket.authorizationError) : '';

          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            finish({
              httpsUsed: true,
              available: true,
              valid: false,
              tlsStatus: 'untrusted',
              issuer: null,
              subject: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              protocol,
              hostnameMatch: false,
              errorCode: 'MISSING_CERTIFICATE',
              warnings: ['Server did not present an X.509 certificate.'],
              note: 'HTTPS does not guarantee a website is trustworthy.',
            });
            return;
          }

          const validFromMs = cert.valid_from ? Date.parse(cert.valid_from) : NaN;
          const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
          const validFrom = Number.isFinite(validFromMs) ? new Date(validFromMs).toISOString() : null;
          const validTo = Number.isFinite(validToMs) ? new Date(validToMs).toISOString() : null;
          const daysRemaining = Number.isFinite(validToMs)
            ? Math.floor((validToMs - Date.now()) / 86400_000)
            : null;
          const notYetValid = Number.isFinite(validFromMs) && validFromMs > Date.now();

          const issuer = cert.issuer
            ? [cert.issuer.O, cert.issuer.CN]
                .flat()
                .filter(Boolean)
                .join(' — ') || null
            : null;
          const rawCn = cert.subject?.CN;
          const subject = Array.isArray(rawCn) ? rawCn[0] || null : rawCn || null;
          const subjectAltNames = cert.subjectaltname
            ? cert.subjectaltname
                .split(',')
                .map((entry) => entry.trim().replace(/^(?:DNS|IP Address|URI):/i, '').trim())
                .filter(Boolean)
                .slice(0, 20)
            : [];

          let hostnameMatch: boolean | null = authorized;
          let errorCode: string | null = null;
          if (!authorized && authError) {
            errorCode = authError;
            warnings.push(`Certificate validation warning: ${errorCode}`);
            if (errorCode.includes('ERR_TLS_CERT_ALTNAME_INVALID')) {
              hostnameMatch = false;
            }
          }
          if (notYetValid) {
            errorCode = errorCode || 'CERT_NOT_YET_VALID';
            warnings.push(`Certificate is not valid until ${validFrom?.slice(0, 10) || 'a future date'}.`);
          }
          if (daysRemaining !== null && daysRemaining < 0) {
            errorCode = errorCode || 'CERT_HAS_EXPIRED';
            warnings.push(`Certificate expired ${Math.abs(daysRemaining)} day(s) ago.`);
          } else if (daysRemaining !== null && daysRemaining <= 14) {
            warnings.push(`Certificate expires soon (${daysRemaining} day(s) remaining).`);
          }

          const tlsStatus: TlsOutcomeStatus = authorized && !notYetValid && (daysRemaining === null || daysRemaining >= 0)
            ? 'valid'
            : deriveTlsFailureStatus(authError, daysRemaining, notYetValid);

          socket.destroy();
          finish({
            httpsUsed: true,
            available: true,
            valid: tlsStatus === 'valid',
            tlsStatus,
            issuer,
            subject,
            subjectAltNames,
            validFrom,
            validTo,
            daysRemaining,
            protocol,
            hostnameMatch,
            errorCode,
            warnings,
            note: 'HTTPS encrypts traffic in transit, but a valid TLS certificate does not guarantee that a website is trustworthy or free of phishing.',
          });
        } catch (err) {
          socket.destroy();
          finish({
            httpsUsed: true,
            available: false,
            valid: null,
            tlsStatus: 'unavailable',
            issuer: null,
            subject: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            protocol: null,
            hostnameMatch: null,
            errorCode: 'CERT_PARSE_ERROR',
            warnings: [`Certificate parsing error: ${(err as Error).message}`],
            note: 'HTTPS does not guarantee a website is trustworthy.',
          });
        }
      }
    );

    socket.setTimeout(4500, () => {
      socket.destroy();
      finish({
        httpsUsed: true,
        available: false,
        valid: null,
        tlsStatus: 'connection_failed',
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        hostnameMatch: null,
        errorCode: 'ETIMEDOUT',
        warnings: ['TLS handshake timed out after 4.5s.'],
        note: 'HTTPS does not guarantee a website is trustworthy.',
      });
    });

    socket.on('error', (err: NodeJS.ErrnoException) => {
      socket.destroy();
      const code = err.code || 'TLS_CONNECTION_ERROR';
      const isTransportFailure =
        code === 'ETIMEDOUT' ||
        code === 'ECONNREFUSED' ||
        code === 'ECONNRESET' ||
        code === 'EHOSTUNREACH' ||
        code === 'ENETUNREACH';

      finish({
        httpsUsed: true,
        available: false,
        valid: isTransportFailure ? null : false,
        tlsStatus: isTransportFailure ? 'connection_failed' : 'untrusted',
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        hostnameMatch: null,
        errorCode: code,
        warnings: [
          isTransportFailure
            ? `Destination unreachable during TLS probe (${code}): ${err.message}`
            : `TLS handshake/certificate failure (${code}): ${err.message}`,
        ],
        note: 'HTTPS does not guarantee a website is trustworthy.',
      });
    });
  });
}
