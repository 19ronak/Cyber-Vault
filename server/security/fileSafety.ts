import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { config, ensureStorageDirs } from '../config.ts';

export function sanitizeDisplayFilename(rawName: string): string {
  const base = path.basename(rawName || 'unnamed_file');
  const cleaned = base.replace(/[\x00-\x1f\x7f<>:"/\\|?*]/g, '_').trim();
  return cleaned.slice(0, 240) || 'unnamed_file';
}

export function createConfinedTempPath(): string {
  ensureStorageDirs();
  const filename = `${crypto.randomUUID()}.bin`;
  const resolved = path.resolve(config.tempUploadDir, filename);
  if (!resolved.startsWith(config.tempUploadDir + path.sep)) {
    throw new Error('Path confinement check failed for temporary storage');
  }
  return resolved;
}

export function assertConfinedPath(targetPath: string, baseDir: string): string {
  const normalizedBase = path.resolve(baseDir);
  const resolved = path.resolve(targetPath);
  if (!resolved.startsWith(normalizedBase + path.sep)) {
    throw new Error('Access denied: path escapes permitted storage directory');
  }
  return resolved;
}

export function safeCleanupFile(filePath: string | undefined): void {
  if (!filePath) return;
  try {
    const confined = assertConfinedPath(filePath, config.tempUploadDir);
    if (fs.existsSync(confined)) {
      fs.unlinkSync(confined);
    }
  } catch {
    // Ignore cleanup errors on already-removed or invalid temp files
  }
}

export function isArchivePathTraversal(entryName: string): boolean {
  if (!entryName) return false;
  if (entryName.startsWith('/') || entryName.startsWith('\\')) return true;
  if (/^[a-zA-Z]:/.test(entryName)) return true;
  const segments = entryName.split(/[\\/]+/);
  return segments.some((seg) => seg === '..');
}
