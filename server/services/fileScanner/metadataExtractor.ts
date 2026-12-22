import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import AdmZip from 'adm-zip';
import type {
  PdfEmbeddedAttachment,
  PdfSecurityFeatures,
} from '../../../src/types/security.ts';

export interface MetadataExtractionResult {
  supported: boolean;
  metadata: Record<string, string | number | boolean | string[]>;
  limitation?: string;
  hasMacros: boolean;
  hasEmbeddedScripts: boolean;
  isPasswordProtected: boolean;
  embeddedUrls: string[];
  anomalies: string[];
  embeddedAttachments?: PdfEmbeddedAttachment[];
  pdfSecurityFeatures?: PdfSecurityFeatures;
}

function extractUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s"'<>()[\]{}]+/gi) || [];
  const unique = Array.from(new Set(matches.map((u) => u.slice(0, 200))));
  return unique.slice(0, 25);
}

function extractXmlTag(xml: string, tag: string): string | undefined {
  const regex = new RegExp(
    `<(?:[a-z0-9]+:)?${tag}[^>]*>([^<]+)</(?:[a-z0-9]+:)?${tag}>`,
    'i'
  );
  const m = xml.match(regex);
  return m ? m[1].trim() : undefined;
}

function decodePdfNameEscapes(name: string): string {
  return name.replace(/#([0-9a-fA-F]{2})/g, (_m, hex) =>
    String.fromCharCode(parseInt(hex, 16))
  );
}

function unescapePdfLiteral(raw: string): string {
  return raw
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\([()\\])/g, '$1')
    .replace(/[^\x20-\x7e]/g, '')
    .trim();
}

function decodePdfHexString(hex: string): string {
  const cleaned = hex.replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 2 !== 0) return '';
  try {
    const b = Buffer.from(cleaned, 'hex');
    if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) {
      const swapped = Buffer.allocUnsafe(b.length - 2);
      for (let i = 0; i < swapped.length; i += 2) {
        swapped[i] = b[i + 3];
        swapped[i + 1] = b[i + 2];
      }
      return swapped.toString('utf16le').replace(/[^\x20-\x7e]/g, '').trim();
    }
    return b.toString('latin1').replace(/[^\x20-\x7e]/g, '').trim();
  } catch {
    return '';
  }
}

function extractPdfStringValue(dict: string, key: string): string | null {
  const lit = dict.match(new RegExp(`/${key}\\s*\\(([^()\\\\]*(?:\\\\.[^()\\\\]*)*)\\)`));
  if (lit) {
    const v = unescapePdfLiteral(lit[1]);
    if (v) return v.slice(0, 180);
  }
  const hex = dict.match(new RegExp(`/${key}\\s*<([0-9a-fA-F\\s]{2,360})>`));
  if (hex) {
    const v = decodePdfHexString(hex[1]);
    if (v) return v.slice(0, 180);
  }
  return null;
}

function inspectPdfEmbeddedObjects(
  buf: Buffer,
  isPasswordProtected: boolean
): PdfEmbeddedAttachment[] {
  const raw = buf.toString('latin1');
  const objectBodies = new Map<string, string>();
  const objectRe = /(\d+)\s+(\d+)\s+obj\b([\s\S]*?)endobj/g;
  let objCount = 0;
  for (const m of raw.matchAll(objectRe)) {
    if (objCount++ > 2500) break;
    objectBodies.set(`${m[1]} ${m[2]}`, m[3]);
  }

  const embeddedFilesByObj = new Map<
    string,
    {
      subtypeMime: string | null;
      declaredSizeBytes: number | null;
      extractedSizeBytes: number | null;
      sha256: string | null;
      inspectionStatus: PdfEmbeddedAttachment['inspectionStatus'];
      note: string;
    }
  >();

  const parseEmbeddedStream = (objId: string, body: string) => {
    const subtypeMatch = body.match(/\/Subtype\s*\/([^\s/<>\[\]()]+)/);
    const subtypeMime = subtypeMatch
      ? decodePdfNameEscapes(subtypeMatch[1])
      : null;
    const sizeMatch = body.match(/\/Size\s+(\d+)/);
    const declaredSizeBytes = sizeMatch ? Number(sizeMatch[1]) : null;

    if (isPasswordProtected) {
      embeddedFilesByObj.set(objId, {
        subtypeMime,
        declaredSizeBytes,
        extractedSizeBytes: null,
        sha256: null,
        inspectionStatus: 'uninspected',
        note: 'Embedded attachment detected; attachment content was not inspected (PDF is encrypted).',
      });
      return;
    }

    const filterMatch = body.match(/\/Filter\s*(\[[^\]]+\]|\/[^\s/<>\[\]()]+)/);
    const filterStr = filterMatch ? filterMatch[1] : '';
    const streamHeaderIdx = body.indexOf('stream');
    const streamEndIdx = body.lastIndexOf('endstream');

    if (streamHeaderIdx !== -1 && streamEndIdx > streamHeaderIdx) {
      let dataStart = streamHeaderIdx + 6;
      if (body[dataStart] === '\r' && body[dataStart + 1] === '\n') dataStart += 2;
      else if (body[dataStart] === '\n' || body[dataStart] === '\r') dataStart += 1;

      let dataEnd = streamEndIdx;
      if (dataEnd > dataStart && body[dataEnd - 1] === '\n') dataEnd -= 1;
      if (dataEnd > dataStart && body[dataEnd - 1] === '\r') dataEnd -= 1;

      const streamBytes = Buffer.from(body.slice(dataStart, dataEnd), 'latin1');
      if (streamBytes.length <= 2 * 1024 * 1024) {
        try {
          let decoded: Buffer | null = null;
          if (!filterStr) {
            decoded = streamBytes;
          } else if (/^\/FlateDecode$/i.test(filterStr.trim())) {
            decoded = zlib.inflateSync(streamBytes, {
              maxOutputLength: 2 * 1024 * 1024,
            });
          }
          if (decoded) {
            const sha256 = crypto.createHash('sha256').update(decoded).digest('hex');
            embeddedFilesByObj.set(objId, {
              subtypeMime,
              declaredSizeBytes: declaredSizeBytes ?? decoded.length,
              extractedSizeBytes: decoded.length,
              sha256,
              inspectionStatus: 'hash_only',
              note: 'Embedded attachment detected; SHA-256 fingerprint extracted statically, but attachment content was not deeply inspected.',
            });
            return;
          }
        } catch {
          // Safe fallback below
        }
      }
    }

    embeddedFilesByObj.set(objId, {
      subtypeMime,
      declaredSizeBytes,
      extractedSizeBytes: null,
      sha256: null,
      inspectionStatus: 'uninspected',
      note: 'Embedded attachment detected; attachment content was not inspected.',
    });
  };

  for (const [objId, body] of objectBodies.entries()) {
    if (/\/Type\s*\/EmbeddedFile\b/.test(body)) {
      parseEmbeddedStream(objId, body);
    }
  }

  const attachments: PdfEmbeddedAttachment[] = [];
  const usedEmbeddedObjIds = new Set<string>();

  for (const body of objectBodies.values()) {
    if (!/\/EF\s*<</.test(body) && !/\/Type\s*\/Filespec\b/.test(body)) continue;
    const name =
      extractPdfStringValue(body, 'UF') ||
      extractPdfStringValue(body, 'F') ||
      'Unnamed embedded file';
    const efMatch = body.match(/\/EF\s*<<([\s\S]*?)>>/);
    let efRef: string | null = null;
    if (efMatch) {
      const refM = efMatch[1].match(/\/(?:UF|F)\s+(\d+)\s+(\d+)\s+R/);
      if (refM) {
        efRef = `${refM[1]} ${refM[2]}`;
      }
    }

    if (efRef && embeddedFilesByObj.has(efRef)) {
      usedEmbeddedObjIds.add(efRef);
      const info = embeddedFilesByObj.get(efRef)!;
      attachments.push({
        name,
        subtypeMime: info.subtypeMime,
        declaredSizeBytes: info.declaredSizeBytes,
        extractedSizeBytes: info.extractedSizeBytes,
        sha256: info.sha256,
        inspectionStatus: info.inspectionStatus,
        note: info.note,
      });
    } else if (/\/EF\s*<</.test(body)) {
      attachments.push({
        name,
        subtypeMime: null,
        declaredSizeBytes: null,
        extractedSizeBytes: null,
        sha256: null,
        inspectionStatus: 'uninspected',
        note: 'Embedded attachment detected; attachment content was not inspected.',
      });
    }
  }

  for (const [objId, info] of embeddedFilesByObj.entries()) {
    if (usedEmbeddedObjIds.has(objId)) continue;
    attachments.push({
      name: `Embedded Stream (obj ${objId})`,
      subtypeMime: info.subtypeMime,
      declaredSizeBytes: info.declaredSizeBytes,
      extractedSizeBytes: info.extractedSizeBytes,
      sha256: info.sha256,
      inspectionStatus: info.inspectionStatus,
      note: info.note,
    });
  }

  // Fallback when /EmbeddedFile marker appears inside compressed object stream (ObjStm) or non-standard layout
  if (attachments.length === 0 && /\/EmbeddedFile\b/i.test(raw)) {
    attachments.push({
      name: 'Embedded attachment (metadata inside object stream)',
      subtypeMime: null,
      declaredSizeBytes: null,
      extractedSizeBytes: null,
      sha256: null,
      inspectionStatus: 'uninspected',
      note: 'Embedded attachment detected; attachment content was not inspected.',
    });
  }

  return attachments.slice(0, 30);
}

function inspectPdfMetadata(buf: Buffer): Partial<MetadataExtractionResult> {
  // Scan full bounded buffer (up to 8 MB) so late-file dictionaries like /EmbeddedFile are not missed
  const slice = buf.toString('latin1');
  const metadata: Record<string, string | number | boolean | string[]> = {};
  const anomalies: string[] = [];

  const verMatch = slice.match(/%PDF-(\d\.\d)/);
  const pdfVersion = verMatch ? verMatch[1] : null;
  if (pdfVersion) metadata['PDF Version'] = pdfVersion;

  const isPasswordProtected = /\/Encrypt\b/.test(slice);
  if (isPasswordProtected) {
    metadata['Encrypted / Password Protected'] = true;
  }

  const fields = ['Title', 'Author', 'Creator', 'Producer', 'CreationDate', 'ModDate'];
  for (const field of fields) {
    const val = extractPdfStringValue(slice, field);
    if (val) metadata[field] = val;
  }

  const hasJavaScript = /\/JavaScript\b|\/JS\b/i.test(slice);
  const hasOpenAction = /\/OpenAction\b/i.test(slice);
  const hasAdditionalActions = /\/AA\b/i.test(slice);
  const hasLaunchAction = /\/Launch\b/i.test(slice);
  const hasEmbeddedFiles = /\/EmbeddedFile\b/i.test(slice);

  let hasEmbeddedScripts = false;
  if (hasJavaScript) {
    hasEmbeddedScripts = true;
    anomalies.push('PDF contains /JavaScript or /JS action dictionary');
  }
  if (hasOpenAction || hasAdditionalActions) {
    anomalies.push('PDF defines automatic execution trigger (/OpenAction or /AA)');
  }
  if (hasLaunchAction) {
    anomalies.push('PDF contains /Launch action capable of invoking external programs');
  }

  const embeddedAttachments = hasEmbeddedFiles
    ? inspectPdfEmbeddedObjects(buf, isPasswordProtected)
    : [];

  if (hasEmbeddedFiles) {
    metadata['Embedded Attachment Count'] = embeddedAttachments.length || 1;
    anomalies.push('PDF contains embedded file attachment (/EmbeddedFile)');
  }

  const uriMatches = slice.match(/\/URI\s*\(/gi);
  const uriAnnotationCount = uriMatches ? uriMatches.length : 0;

  const embeddedUrls = extractUrls(slice);
  if (embeddedUrls.length > 0) {
    metadata['Embedded URL Count'] = embeddedUrls.length;
  }

  const pdfSecurityFeatures: PdfSecurityFeatures = {
    pdfVersion,
    pageCount: null,
    encrypted: isPasswordProtected,
    hasEmbeddedFiles,
    embeddedFileCount: embeddedAttachments.length,
    hasJavaScript,
    hasOpenAction,
    hasAdditionalActions,
    hasLaunchAction,
    uriAnnotationCount,
    attachments: embeddedAttachments,
  };

  return {
    supported: true,
    metadata,
    isPasswordProtected,
    limitation: isPasswordProtected
      ? 'PDF contains an /Encrypt dictionary; encrypted streams cannot be decrypted during static inspection.'
      : undefined,
    hasEmbeddedScripts,
    embeddedUrls,
    anomalies,
    embeddedAttachments: embeddedAttachments.length > 0 ? embeddedAttachments : undefined,
    pdfSecurityFeatures,
  };
}

function inspectPngMetadata(buf: Buffer): Partial<MetadataExtractionResult> {
  const metadata: Record<string, string | number | boolean | string[]> = {};
  const anomalies: string[] = [];

  if (buf.length < 29) {
    return {
      supported: false,
      metadata,
      limitation: 'PNG header is truncated; image dimensions could not be parsed.',
      anomalies: ['Truncated PNG header'],
    };
  }

  if (buf.subarray(12, 16).toString('ascii') === 'IHDR') {
    metadata['Width'] = `${buf.readUInt32BE(16)} px`;
    metadata['Height'] = `${buf.readUInt32BE(20)} px`;
    metadata['Bit Depth'] = buf[24];
  }

  let offset = 8;
  let textCount = 0;
  let truncatedChunk = false;
  while (offset + 12 <= buf.length && textCount < 20) {
    const length = buf.readUInt32BE(offset);
    if (length > buf.length) {
      truncatedChunk = true;
      break;
    }
    const chunkType = buf.subarray(offset + 4, offset + 8).toString('ascii');
    if (offset + 12 + length > buf.length) {
      truncatedChunk = true;
      break;
    }

    if (chunkType === 'tEXt') {
      const chunkData = buf
        .subarray(offset + 8, offset + 8 + length)
        .toString('latin1');
      const sep = chunkData.indexOf('\0');
      if (sep > 0) {
        const key = chunkData.slice(0, sep).trim();
        const val = chunkData
          .slice(sep + 1)
          .replace(/[^\x20-\x7e]/g, '')
          .slice(0, 120);
        if (key && val) {
          metadata[`PNG:${key}`] = val;
          textCount++;
        }
      }
    }
    if (chunkType === 'IEND') break;
    offset += 12 + length;
  }

  return {
    supported: true,
    metadata,
    anomalies,
    limitation: truncatedChunk
      ? 'PNG chunk stream ended prematurely; image file may be truncated or corrupted.'
      : undefined,
  };
}

function inspectJpegExif(buf: Buffer): Partial<MetadataExtractionResult> {
  const metadata: Record<string, string | number | boolean | string[]> = {};
  const anomalies: string[] = [];

  let offset = 2;
  let malformed = false;
  while (offset + 4 < buf.length) {
    if (buf[offset] !== 0xff) {
      malformed = true;
      break;
    }
    const marker = buf[offset + 1];
    if (marker === 0xd9 || marker === 0xda) break;
    const segmentLength = buf.readUInt16BE(offset + 2);
    if (segmentLength < 2 || offset + 2 + segmentLength > buf.length) {
      malformed = true;
      break;
    }

    if ((marker === 0xc0 || marker === 0xc2) && segmentLength >= 9) {
      metadata['Height'] = `${buf.readUInt16BE(offset + 5)} px`;
      metadata['Width'] = `${buf.readUInt16BE(offset + 7)} px`;
    }

    if (
      marker === 0xe1 &&
      offset + 10 <= buf.length &&
      buf.subarray(offset + 4, offset + 10).toString('ascii') === 'Exif\0\0'
    ) {
      metadata['EXIF Present'] = true;
      const tiffStart = offset + 10;
      if (tiffStart + 8 <= buf.length) {
        const endian = buf.subarray(tiffStart, tiffStart + 2).toString('ascii');
        const le = endian === 'II';
        if (endian === 'II' || endian === 'MM') {
          const readU16 = (pos: number) =>
            pos + 2 <= buf.length
              ? le
                ? buf.readUInt16LE(pos)
                : buf.readUInt16BE(pos)
              : 0;
          const readU32 = (pos: number) =>
            pos + 4 <= buf.length
              ? le
                ? buf.readUInt32LE(pos)
                : buf.readUInt32BE(pos)
              : 0;

          const ifdOffset = readU32(tiffStart + 4);
          const ifdPos = tiffStart + ifdOffset;
          if (ifdPos >= tiffStart && ifdPos + 2 <= buf.length) {
            const entries = Math.min(40, readU16(ifdPos));
            const tagNames: Record<number, string> = {
              0x010f: 'Camera Make',
              0x0110: 'Camera Model',
              0x0131: 'Software',
              0x0132: 'DateTime',
              0x013b: 'Artist',
              0x8825: 'GPS IFD Pointer',
            };
            for (let i = 0; i < entries; i++) {
              const entryPos = ifdPos + 2 + i * 12;
              if (entryPos + 12 > buf.length) break;
              const tag = readU16(entryPos);
              const type = readU16(entryPos + 2);
              const count = readU32(entryPos + 4);
              if (tag === 0x8825) {
                metadata['EXIF GPS Coordinates'] = 'Present (Privacy sensitive)';
                anomalies.push('JPEG image retains embedded EXIF GPS location metadata pointer');
              } else if (tagNames[tag] && type === 2 && count > 1 && count < 128) {
                const rawOffset =
                  count <= 4 ? entryPos + 8 : tiffStart + readU32(entryPos + 8);
                if (rawOffset >= 0 && rawOffset + count <= buf.length) {
                  const str = buf
                    .subarray(rawOffset, rawOffset + count - 1)
                    .toString('ascii')
                    .replace(/[^\x20-\x7e]/g, '')
                    .trim();
                  if (str) metadata[tagNames[tag]] = str;
                }
              }
            }
          }
        }
      }
    }

    offset += 2 + segmentLength;
  }

  return {
    supported: true,
    metadata,
    anomalies,
    limitation: malformed
      ? 'JPEG marker structure ended unexpectedly; image may be truncated or partially corrupted.'
      : undefined,
  };
}

function inspectPeExecutable(buf: Buffer): Partial<MetadataExtractionResult> {
  const metadata: Record<string, string | number | boolean | string[]> = {};
  const anomalies: string[] = [];

  if (buf.length < 64) {
    return {
      supported: false,
      metadata,
      limitation: 'Truncated PE/MZ header (< 64 bytes); full section table unavailable.',
      anomalies: ['Truncated PE/MZ executable header'],
    };
  }

  const peOffset = buf.readUInt32LE(60);
  if (
    peOffset > buf.length ||
    peOffset + 24 > buf.length ||
    buf.subarray(peOffset, peOffset + 4).toString('ascii') !== 'PE\0\0'
  ) {
    return {
      supported: true,
      metadata: { Format: 'DOS MZ Stub' },
      anomalies,
    };
  }

  const machine = buf.readUInt16LE(peOffset + 4);
  const numSections = buf.readUInt16LE(peOffset + 6);
  const timestamp = buf.readUInt32LE(peOffset + 8);
  const optHeaderSize = buf.readUInt16LE(peOffset + 20);

  const archMap: Record<number, string> = {
    0x014c: 'x86 (32-bit)',
    0x8664: 'x64 (64-bit)',
    0xaa64: 'ARM64',
  };
  metadata['Architecture'] = archMap[machine] || `0x${machine.toString(16)}`;
  metadata['Section Count'] = numSections;
  if (timestamp > 0) {
    const dt = new Date(timestamp * 1000);
    if (!Number.isNaN(dt.getTime())) {
      metadata['PE Compile Timestamp'] = dt.toISOString();
    }
  }

  const secStart = peOffset + 24 + optHeaderSize;
  const sections: string[] = [];
  for (let i = 0; i < Math.min(numSections, 24); i++) {
    const pos = secStart + i * 40;
    if (pos + 8 > buf.length) break;
    const name = buf
      .subarray(pos, pos + 8)
      .toString('ascii')
      .replace(/\0+$/, '');
    if (name) sections.push(name);
  }
  metadata['PE Sections'] = sections;

  if (sections.some((s) => /upx|aspack|vmp|themida|enigma/i.test(s))) {
    anomalies.push(
      `Executable contains packer/protector section names (${sections.join(', ')})`
    );
  }

  const asciiStrings = buf
    .subarray(0, Math.min(buf.length, 2 * 1024 * 1024))
    .toString('latin1');
  const embeddedUrls = extractUrls(asciiStrings);

  return {
    supported: true,
    metadata,
    anomalies,
    embeddedUrls,
  };
}

function inspectOoxmlOrOle(
  filePath: string,
  buf: Buffer,
  detectedType: string
): Partial<MetadataExtractionResult> {
  const metadata: Record<string, string | number | boolean | string[]> = {};
  const anomalies: string[] = [];
  let hasMacros = false;
  let isPasswordProtected = false;
  let embeddedUrls: string[] = [];

  if (detectedType.includes('OOXML') || detectedType.includes('Macro-Enabled')) {
    try {
      const zip = new AdmZip(filePath);
      const entries = zip.getEntries();
      for (const entry of entries) {
        const lower = entry.entryName.toLowerCase();
        if ((entry.header.flags & 0x1) !== 0) {
          isPasswordProtected = true;
        }
        if (lower.includes('vbaproject.bin') || (lower.endsWith('.bin') && lower.includes('vba'))) {
          hasMacros = true;
          anomalies.push(`Office archive contains VBA macro binary (${entry.entryName})`);
        }
        if (lower === 'docprops/core.xml' && entry.header.size < 256 * 1024) {
          try {
            const xml = entry.getData().toString('utf8');
            const creator = extractXmlTag(xml, 'creator');
            const lastModifiedBy = extractXmlTag(xml, 'lastModifiedBy');
            const created = extractXmlTag(xml, 'created');
            const modified = extractXmlTag(xml, 'modified');
            if (creator) metadata['Author'] = creator;
            if (lastModifiedBy) metadata['Last Modified By'] = lastModifiedBy;
            if (created) metadata['Created'] = created;
            if (modified) metadata['Modified'] = modified;
          } catch {
            // Encrypted or corrupt entry
          }
        }
        if (lower === 'docprops/app.xml' && entry.header.size < 256 * 1024) {
          try {
            const xml = entry.getData().toString('utf8');
            const app = extractXmlTag(xml, 'Application');
            const company = extractXmlTag(xml, 'Company');
            if (app) metadata['Software'] = app;
            if (company) metadata['Company'] = company;
          } catch {
            // Encrypted or corrupt entry
          }
        }
        if (lower.endsWith('.rels') && entry.header.size < 256 * 1024) {
          try {
            const rels = entry.getData().toString('utf8');
            const urls = extractUrls(rels).filter(
              (u) =>
                !u.includes('schemas.openxmlformats.org') &&
                !u.includes('schemas.microsoft.com') &&
                !u.includes('purl.org') &&
                !u.includes('w3.org')
            );
            if (urls.length > 0) {
              embeddedUrls = Array.from(new Set([...embeddedUrls, ...urls])).slice(0, 20);
            }
            if (/TargetMode="External"/i.test(rels) && urls.length > 0) {
              anomalies.push('Document relationships reference external remote targets');
            }
          } catch {
            // Encrypted or corrupt entry
          }
        }
      }
      return {
        supported: true,
        metadata,
        hasMacros,
        isPasswordProtected,
        limitation: isPasswordProtected
          ? 'Office container contains encrypted entries; protected content could not be inspected.'
          : undefined,
        anomalies,
        embeddedUrls,
      };
    } catch (err) {
      return {
        supported: false,
        metadata,
        hasMacros: false,
        anomalies,
        limitation: `OOXML metadata inspection failed (file may be corrupted or encrypted): ${(err as Error).message}`,
      };
    }
  }

  // Legacy OLE2 (DOC/XLS/PPT/MSI)
  const raw = buf.subarray(0, Math.min(buf.length, 2 * 1024 * 1024)).toString('latin1');
  if (raw.includes('EncryptedPackage') || raw.includes('EncryptionInfo')) {
    isPasswordProtected = true;
  }
  if (raw.includes('_VBA_PROJECT') || raw.includes('Macros') || raw.includes('VBA')) {
    hasMacros = true;
    anomalies.push('Legacy OLE2 compound file contains VBA macro storage markers');
  }
  return {
    supported: true,
    metadata: {
      Format: detectedType,
      ...(isPasswordProtected ? { 'Encrypted / Password Protected': true } : {}),
    },
    hasMacros,
    isPasswordProtected,
    limitation: isPasswordProtected
      ? 'OLE2 document appears password-protected (EncryptedPackage marker detected); encrypted inner streams cannot be inspected.'
      : undefined,
    anomalies,
    embeddedUrls: extractUrls(raw),
  };
}

function inspectTextOrScript(
  buf: Buffer,
  detectedType: string
): Partial<MetadataExtractionResult> {
  const content = buf.subarray(0, Math.min(buf.length, 1024 * 1024)).toString('utf8');
  const lines = content.split(/\r?\n/).length;
  const metadata: Record<string, string | number | boolean | string[]> = {
    'Line Count': lines,
    Encoding: 'UTF-8 / ASCII compatible',
  };
  const anomalies: string[] = [];
  let hasEmbeddedScripts = false;

  if (
    detectedType === 'SVG Vector Image' &&
    /<script[\s>]|onload=|onerror=/i.test(content)
  ) {
    hasEmbeddedScripts = true;
    anomalies.push(
      'SVG file contains executable <script> or inline event handler attributes'
    );
  }
  if (
    /eval\s*\(|Function\s*\(|fromCharCode|atob\s*\(|powershell\s+-e(?:nc|ncodedcommand)|Invoke-Expression|\bIEX\b|WScript\.Shell|ActiveXObject/i.test(
      content
    )
  ) {
    hasEmbeddedScripts = true;
    anomalies.push(
      'Script content contains dynamic code evaluation or obfuscation primitives'
    );
  }

  if (/[A-Za-z0-9+/]{240,}={0,2}/.test(content)) {
    anomalies.push('Contains large encoded Base64 payload block');
  }

  const embeddedUrls = extractUrls(content);
  if (embeddedUrls.length > 0) {
    metadata['Referenced URLs'] = embeddedUrls.length;
  }

  return {
    supported: true,
    metadata,
    hasEmbeddedScripts,
    embeddedUrls,
    anomalies,
  };
}

export function extractFileMetadata(
  filePath: string,
  detectedType: string,
  isTextLike: boolean
): MetadataExtractionResult {
  let fileSize = 0;
  let buf: Buffer;
  try {
    const stat = fs.statSync(filePath);
    fileSize = stat.size;
    const readLen = Math.min(stat.size, 8 * 1024 * 1024);
    const fd = fs.openSync(filePath, 'r');
    buf = Buffer.alloc(readLen);
    try {
      fs.readSync(fd, buf, 0, readLen, 0);
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    return {
      supported: false,
      metadata: {},
      limitation: `Unable to read artifact bytes for metadata extraction: ${(err as Error).message}`,
      hasMacros: false,
      hasEmbeddedScripts: false,
      isPasswordProtected: false,
      embeddedUrls: [],
      anomalies: [],
    };
  }

  let partial: Partial<MetadataExtractionResult> | null = null;
  try {
    if (detectedType === 'PDF Document') {
      partial = inspectPdfMetadata(buf);
    } else if (detectedType === 'PNG Image') {
      partial = inspectPngMetadata(buf);
    } else if (detectedType === 'JPEG Image') {
      partial = inspectJpegExif(buf);
    } else if (detectedType === 'Windows PE/MZ Executable') {
      partial = inspectPeExecutable(buf);
    } else if (
      detectedType.includes('OOXML') ||
      detectedType.includes('Macro-Enabled') ||
      detectedType.includes('OLE2')
    ) {
      partial = inspectOoxmlOrOle(filePath, buf, detectedType);
    } else if (isTextLike) {
      partial = inspectTextOrScript(buf, detectedType);
    }
  } catch (err) {
    return {
      supported: false,
      metadata: {
        'File Size': `${fileSize} bytes`,
      },
      limitation: `Metadata extractor for ${detectedType} encountered corrupted or malformed structure: ${(err as Error).message}`,
      hasMacros: false,
      hasEmbeddedScripts: false,
      isPasswordProtected: false,
      embeddedUrls: [],
      anomalies: ['Malformed structural header encountered during metadata extraction'],
    };
  }

  if (!partial) {
    return {
      supported: false,
      metadata: {
        'File Size': `${fileSize} bytes`,
      },
      limitation: `Deep metadata parser is not available for ${detectedType}; cryptographic hashing, magic-byte validation, and entropy analysis were still performed.`,
      hasMacros: false,
      hasEmbeddedScripts: false,
      isPasswordProtected: false,
      embeddedUrls: [],
      anomalies: [],
    };
  }

  return {
    supported: partial.supported ?? true,
    metadata: partial.metadata || {},
    limitation: partial.limitation,
    hasMacros: partial.hasMacros ?? false,
    hasEmbeddedScripts: partial.hasEmbeddedScripts ?? false,
    isPasswordProtected: partial.isPasswordProtected ?? false,
    embeddedUrls: partial.embeddedUrls || [],
    anomalies: partial.anomalies || [],
    embeddedAttachments: partial.embeddedAttachments,
    pdfSecurityFeatures: partial.pdfSecurityFeatures,
  };
}
