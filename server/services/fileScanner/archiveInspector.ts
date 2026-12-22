import AdmZip from 'adm-zip';
import { isArchivePathTraversal } from '../../security/fileSafety.ts';
import type { ArchiveEntrySummary } from '../../../src/types/security.ts';

const MAX_ARCHIVE_ENTRIES = 500;
const MAX_TOTAL_UNCOMPRESSED_BYTES = 100 * 1024 * 1024; // 100 MB
const MAX_COMPRESSION_RATIO = 100;

const DANGEROUS_INNER_EXTENSIONS = new Set([
  'exe', 'dll', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse',
  'wsf', 'wsh', 'hta', 'msi', 'com', 'pif', 'lnk', 'reg', 'jar', 'apk',
]);

const NESTED_ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'iso']);

export interface ArchiveInspectionOutput {
  isArchive: boolean;
  supported: boolean;
  format: string;
  totalEntries: number;
  totalUncompressedBytes: number;
  maxCompressionRatio: number;
  entries: ArchiveEntrySummary[];
  hasPathTraversal: boolean;
  hasZipBombRisk: boolean;
  hasDangerousEntries: boolean;
  hasNestedArchives: boolean;
  hasEncryptedEntries: boolean;
  limitation?: string;
}

export function inspectArchiveFile(
  filePath: string,
  detectedType: string,
  extension: string
): ArchiveInspectionOutput {
  const isZipContainer =
    detectedType === 'ZIP Archive Container' ||
    detectedType.includes('OOXML') ||
    detectedType.includes('Macro-Enabled') ||
    detectedType.includes('Android Package') ||
    detectedType.includes('Java Archive');

  const ext = extension.toLowerCase();
  if (!isZipContainer) {
    if (
      ['RAR Archive', '7-Zip Archive', 'GZIP Compressed Archive', 'ISO 9660 Disc Image'].includes(
        detectedType
      ) ||
      ['rar', '7z', 'tar', 'iso'].includes(ext)
    ) {
      return {
        isArchive: true,
        supported: false,
        format: detectedType,
        totalEntries: 0,
        totalUncompressedBytes: 0,
        maxCompressionRatio: 0,
        entries: [],
        hasPathTraversal: false,
        hasZipBombRisk: false,
        hasDangerousEntries: false,
        hasNestedArchives: false,
        hasEncryptedEntries: false,
        limitation: `Deep entry listing for ${detectedType} is unavailable in the built-in sandboxed inspector; signature, hashes, and entropy checks were still completed.`,
      };
    }
    return {
      isArchive: false,
      supported: false,
      format: 'N/A',
      totalEntries: 0,
      totalUncompressedBytes: 0,
      maxCompressionRatio: 0,
      entries: [],
      hasPathTraversal: false,
      hasZipBombRisk: false,
      hasDangerousEntries: false,
      hasNestedArchives: false,
      hasEncryptedEntries: false,
    };
  }

  try {
    // AdmZip reads the ZIP central directory headers without extracting files to disk
    const zip = new AdmZip(filePath);
    const rawEntries = zip.getEntries();

    let totalUncompressedBytes = 0;
    let maxCompressionRatio = 0;
    let hasPathTraversal = false;
    let hasZipBombRisk = false;
    let hasDangerousEntries = false;
    let hasNestedArchives = false;
    let hasEncryptedEntries = false;

    const entries: ArchiveEntrySummary[] = [];

    for (let i = 0; i < rawEntries.length; i++) {
      const entry = rawEntries[i];
      const name = entry.entryName;
      const size = entry.header.size || 0;
      const compressedSize = entry.header.compressedSize || 0;
      const isEncrypted = (entry.header.flags & 0x1) !== 0;

      totalUncompressedBytes += size;
      const ratio = compressedSize > 0 ? size / compressedSize : size > 0 ? size : 1;
      if (ratio > maxCompressionRatio) {
        maxCompressionRatio = Math.round(ratio * 10) / 10;
      }

      const reasons: string[] = [];
      if (isEncrypted) {
        hasEncryptedEntries = true;
        reasons.push('Password-protected / encrypted entry');
      }
      if (isArchivePathTraversal(name)) {
        hasPathTraversal = true;
        reasons.push('Path traversal sequence in entry path');
      }

      const innerExt = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
      if (!entry.isDirectory && DANGEROUS_INNER_EXTENSIONS.has(innerExt)) {
        hasDangerousEntries = true;
        reasons.push(`Executable or script extension (.${innerExt})`);
      }
      if (!entry.isDirectory && NESTED_ARCHIVE_EXTENSIONS.has(innerExt)) {
        hasNestedArchives = true;
        reasons.push(`Nested archive (.${innerExt})`);
      }
      if (ratio > MAX_COMPRESSION_RATIO && size > 1024 * 1024) {
        hasZipBombRisk = true;
        reasons.push(`Extreme compression ratio (${ratio.toFixed(1)}:1)`);
      }

      const base = name.split('/').pop() || '';
      if (/\.([a-z0-9]{2,4})\.(exe|scr|bat|cmd|ps1|vbs|js|hta|msi)$/i.test(base)) {
        hasDangerousEntries = true;
        reasons.push('Double extension masquerading pattern');
      }

      if (entries.length < 150) {
        entries.push({
          name,
          size,
          compressedSize,
          isDirectory: entry.isDirectory,
          isEncrypted,
          suspiciousReasons: reasons,
        });
      }
    }

    if (
      rawEntries.length > MAX_ARCHIVE_ENTRIES ||
      totalUncompressedBytes > MAX_TOTAL_UNCOMPRESSED_BYTES ||
      maxCompressionRatio > MAX_COMPRESSION_RATIO
    ) {
      hasZipBombRisk = true;
    }

    const limitations: string[] = [];
    if (hasEncryptedEntries) {
      limitations.push(
        'Archive contains encrypted entries; inner file contents cannot be statically inspected without decryption.'
      );
    }
    if (rawEntries.length > 150) {
      limitations.push(
        `Showing first 150 of ${rawEntries.length} entries. Archive was inspected from central directory headers without extracting to disk.`
      );
    }

    return {
      isArchive: true,
      supported: true,
      format: detectedType,
      totalEntries: rawEntries.length,
      totalUncompressedBytes,
      maxCompressionRatio,
      entries,
      hasPathTraversal,
      hasZipBombRisk,
      hasDangerousEntries,
      hasNestedArchives,
      hasEncryptedEntries,
      limitation: limitations.length > 0 ? limitations.join(' ') : undefined,
    };
  } catch (err) {
    return {
      isArchive: true,
      supported: false,
      format: detectedType,
      totalEntries: 0,
      totalUncompressedBytes: 0,
      maxCompressionRatio: 0,
      entries: [],
      hasPathTraversal: false,
      hasZipBombRisk: false,
      hasDangerousEntries: false,
      hasNestedArchives: false,
      hasEncryptedEntries: false,
      limitation: `Archive central directory could not be parsed cleanly (${(err as Error).message}). File may be encrypted, corrupted, or malformed.`,
    };
  }
}
