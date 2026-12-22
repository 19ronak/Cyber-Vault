import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { config } from '../../config.ts';
import type { ClamAvScanResult } from '../../../src/types/security.ts';

const execFileAsync = promisify(execFile);

const CHUNK_SIZE = 64 * 1024;
const CLI_CANDIDATES = ['clamdscan', 'clamscan'];

let cachedBinaryPath: string | null | undefined;
let cachedBinaryName: string | null = null;

async function findExecutable(name: string): Promise<string | null> {
  const dirs = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      const st = fs.statSync(candidate);
      if (st.isFile()) return candidate;
    } catch {
      // keep looking
    }
  }
  return null;
}

async function resolveClamBinary(): Promise<{ name: string; path: string } | null> {
  if (cachedBinaryPath !== undefined) {
    return cachedBinaryPath && cachedBinaryName
      ? { name: cachedBinaryName, path: cachedBinaryPath }
      : null;
  }
  for (const name of CLI_CANDIDATES) {
    const found = await findExecutable(name);
    if (found) {
      cachedBinaryName = name;
      cachedBinaryPath = found;
      return { name, path: found };
    }
  }
  cachedBinaryName = null;
  cachedBinaryPath = null;
  return null;
}

function parseClamVersion(raw: string): {
  engineVersion: string | null;
  signatureVersion: string | null;
  signatureDate: string | null;
} {
  // Standard format: "ClamAV 1.3.1/27298/Mon Jun 10 08:12:00 2024"
  const clean = raw.trim().replace(/\0/g, '');
  const parts = clean.split('/');
  if (parts.length >= 3) {
    return {
      engineVersion: parts[0].trim() || null,
      signatureVersion: parts[1].trim() || null,
      signatureDate: parts.slice(2).join('/').trim() || null,
    };
  }
  return {
    engineVersion: clean || null,
    signatureVersion: null,
    signatureDate: null,
  };
}

function connectClamd(
  target: { host: string; port: number } | { path: string },
  timeoutMs: number
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket =
      'path' in target
        ? net.createConnection({ path: target.path })
        : net.createConnection({ host: target.host, port: target.port });

    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      const err = new Error('ClamAV daemon connection timed out.') as NodeJS.ErrnoException;
      err.code = 'ETIMEDOUT';
      reject(err);
    }, timeoutMs);

    socket.once('connect', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(socket);
    });

    socket.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    });
  });
}

function readSocketResponse(socket: net.Socket, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      const err = new Error('ClamAV daemon response timed out.') as NodeJS.ErrnoException;
      err.code = 'ETIMEDOUT';
      reject(err);
    }, timeoutMs);

    socket.on('data', (chunk) => {
      chunks.push(chunk);
      if (chunk.includes(0)) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          socket.end();
          resolve(Buffer.concat(chunks).toString('utf8').replace(/\0/g, '').trim());
        }
      }
    });

    socket.once('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString('utf8').replace(/\0/g, '').trim());
    });

    socket.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function queryClamdVersion(
  target: { host: string; port: number } | { path: string },
  timeoutMs: number
): Promise<{
  engineVersion: string | null;
  signatureVersion: string | null;
  signatureDate: string | null;
}> {
  const socket = await connectClamd(target, Math.min(timeoutMs, 4000));
  socket.write('zVERSION\0');
  const raw = await readSocketResponse(socket, Math.min(timeoutMs, 4000));
  return parseClamVersion(raw);
}

export async function scanBufferWithClamd(
  target: { host: string; port: number } | { path: string },
  filePath: string,
  timeoutMs: number,
  engine: 'clamav_daemon' | 'clamav_socket'
): Promise<ClamAvScanResult> {
  const started = Date.now();
  let versionInfo = {
    engineVersion: null as string | null,
    signatureVersion: null as string | null,
    signatureDate: null as string | null,
  };

  try {
    try {
      versionInfo = await queryClamdVersion(target, timeoutMs);
    } catch {
      // VERSION check is best-effort before scanning; connection errors surface during INSTREAM
    }

    const socket = await connectClamd(target, timeoutMs);
    const responsePromise = readSocketResponse(socket, timeoutMs);

    socket.write('zINSTREAM\0');
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.alloc(CHUNK_SIZE);
      while (true) {
        const bytesRead = fs.readSync(fd, buf, 0, CHUNK_SIZE, null);
        if (bytesRead <= 0) break;
        const sizeHeader = Buffer.alloc(4);
        sizeHeader.writeUInt32BE(bytesRead, 0);
        const ok = socket.write(sizeHeader);
        socket.write(buf.subarray(0, bytesRead));
        if (!ok) {
          await new Promise<void>((resolve) => socket.once('drain', resolve));
        }
      }
      const zero = Buffer.alloc(4);
      zero.writeUInt32BE(0, 0);
      socket.write(zero);
    } finally {
      fs.closeSync(fd);
    }

    const reply = await responsePromise;
    const durationMs = Date.now() - started;

    // Expected replies:
    // "stream: OK"
    // "stream: Win.Test.EICAR_HDB-1 FOUND"
    // "stream: <error> ERROR"
    if (/:\s*OK$/i.test(reply) || /^OK$/i.test(reply)) {
      return {
        engine,
        status: 'clean',
        available: true,
        ...versionInfo,
        signatureMatch: null,
        durationMs,
        message: `ClamAV daemon reported no malware signatures matched${versionInfo.signatureVersion ? ` (DB ${versionInfo.signatureVersion})` : ''}.`,
      };
    }

    const foundMatch = reply.match(/stream:\s*(.+?)\s+FOUND$/i);
    if (foundMatch) {
      const signatureMatch = foundMatch[1].trim();
      return {
        engine,
        status: 'infected',
        available: true,
        ...versionInfo,
        signatureMatch,
        durationMs,
        message: `ClamAV detected malware signature: ${signatureMatch}.`,
      };
    }

    return {
      engine,
      status: 'error',
      available: true,
      ...versionInfo,
      signatureMatch: null,
      durationMs,
      message: `ClamAV daemon returned an unexpected response: ${reply.slice(0, 180) || 'empty response'}.`,
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    const durationMs = Date.now() - started;
    if (code === 'ETIMEDOUT') {
      return {
        engine,
        status: 'timeout',
        available: false,
        ...versionInfo,
        durationMs,
        message: `ClamAV scan timed out after ${timeoutMs} ms.`,
      };
    }
    return {
      engine,
      status: 'unavailable',
      available: false,
      ...versionInfo,
      durationMs,
      message: `ClamAV daemon could not be reached (${code || (err as Error).message}). Antivirus signature scanning was not performed.`,
    };
  }
}

async function scanWithClamCli(
  binary: { name: string; path: string },
  filePath: string,
  timeoutMs: number
): Promise<ClamAvScanResult> {
  const started = Date.now();
  let versionInfo = {
    engineVersion: null as string | null,
    signatureVersion: null as string | null,
    signatureDate: null as string | null,
  };

  try {
    const ver = await execFileAsync(binary.path, ['--version'], {
      timeout: 4000,
      maxBuffer: 64 * 1024,
    });
    versionInfo = parseClamVersion(ver.stdout || ver.stderr || '');
  } catch {
    // non-fatal
  }

  const args =
    binary.name === 'clamdscan'
      ? ['--no-summary', '--stream', '--', filePath]
      : ['--no-summary', '--infected', '--', filePath];

  try {
    await execFileAsync(binary.path, args, {
      timeout: timeoutMs,
      maxBuffer: 256 * 1024,
    });
    return {
      engine: 'clamav_cli',
      status: 'clean',
      available: true,
      ...versionInfo,
      signatureMatch: null,
      durationMs: Date.now() - started,
      message: `ClamAV (${binary.name}) reported no known malware signatures matched.`,
    };
  } catch (err) {
    const e = err as Omit<NodeJS.ErrnoException, 'code'> & {
      code?: number | string;
      killed?: boolean;
      stdout?: string;
      stderr?: string;
    };
    const durationMs = Date.now() - started;
    if (e.killed || e.code === 'ETIMEDOUT') {
      return {
        engine: 'clamav_cli',
        status: 'timeout',
        available: true,
        ...versionInfo,
        durationMs,
        message: `ClamAV (${binary.name}) scan timed out after ${timeoutMs} ms.`,
      };
    }
    const output = `${e.stdout || ''}\n${e.stderr || ''}`.trim();
    if (e.code === 1) {
      const foundMatch = output.match(/:\s*(.+?)\s+FOUND/i);
      const signatureMatch = foundMatch ? foundMatch[1].trim() : 'ClamAV Signature Match';
      return {
        engine: 'clamav_cli',
        status: 'infected',
        available: true,
        ...versionInfo,
        signatureMatch,
        durationMs,
        message: `ClamAV detected malware signature: ${signatureMatch}.`,
      };
    }
    return {
      engine: 'clamav_cli',
      status: 'error',
      available: false,
      ...versionInfo,
      durationMs,
      message: `ClamAV (${binary.name}) execution failed: ${output.slice(0, 180) || e.message}.`,
    };
  }
}

export async function runClamAvScan(filePath: string): Promise<ClamAvScanResult> {
  const cfg = config.clamav;

  if (cfg.host) {
    return scanBufferWithClamd(
      { host: cfg.host, port: cfg.port },
      filePath,
      cfg.timeoutMs,
      'clamav_daemon'
    );
  }

  if (cfg.socketPath && fs.existsSync(cfg.socketPath)) {
    return scanBufferWithClamd(
      { path: cfg.socketPath },
      filePath,
      cfg.timeoutMs,
      'clamav_socket'
    );
  }

  const binary = await resolveClamBinary();
  if (binary) {
    return scanWithClamCli(binary, filePath, cfg.timeoutMs);
  }

  return {
    engine: 'unavailable',
    status: 'unavailable',
    available: false,
    engineVersion: null,
    signatureVersion: null,
    signatureDate: null,
    signatureMatch: null,
    durationMs: 0,
    message:
      'ClamAV antivirus daemon or binary is not installed or configured on this host (set CLAMAV_HOST/CLAMAV_PORT, CLAMAV_SOCKET, or install clamav). Virus signature scanning was not performed.',
  };
}

export async function probeClamAvStatus(): Promise<{
  available: boolean;
  mode: ClamAvScanResult['engine'];
  engineVersion?: string | null;
  signatureVersion?: string | null;
  signatureDate?: string | null;
  note: string;
}> {
  const cfg = config.clamav;
  if (cfg.host) {
    try {
      const ver = await queryClamdVersion({ host: cfg.host, port: cfg.port }, 3000);
      return {
        available: true,
        mode: 'clamav_daemon',
        ...ver,
        note: `Connected to ClamAV daemon (${cfg.host}:${cfg.port}).`,
      };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      return {
        available: false,
        mode: 'clamav_daemon',
        note: `Configured ClamAV daemon (${cfg.host}:${cfg.port}) is unreachable (${code || 'connection failed'}).`,
      };
    }
  }

  if (cfg.socketPath && fs.existsSync(cfg.socketPath)) {
    try {
      const ver = await queryClamdVersion({ path: cfg.socketPath }, 3000);
      return {
        available: true,
        mode: 'clamav_socket',
        ...ver,
        note: 'Connected to local ClamAV Unix socket.',
      };
    } catch {
      return {
        available: false,
        mode: 'clamav_socket',
        note: 'Configured ClamAV Unix socket could not be queried.',
      };
    }
  }

  const binary = await resolveClamBinary();
  if (binary) {
    try {
      const ver = await execFileAsync(binary.path, ['--version'], {
        timeout: 3000,
        maxBuffer: 64 * 1024,
      });
      const parsed = parseClamVersion(ver.stdout || ver.stderr || '');
      return {
        available: true,
        mode: 'clamav_cli',
        ...parsed,
        note: `Local ClamAV binary (${binary.name}) available.`,
      };
    } catch {
      return {
        available: true,
        mode: 'clamav_cli',
        note: `Local ClamAV binary (${binary.name}) detected.`,
      };
    }
  }

  return {
    available: false,
    mode: 'unavailable',
    note: 'ClamAV is not installed or configured on this server. Set CLAMAV_HOST/CLAMAV_PORT or CLAMAV_SOCKET to enable real antivirus signature scanning.',
  };
}
