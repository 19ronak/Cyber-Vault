import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import AdmZip from 'adm-zip';
import type { ContentExtractionStatus } from '../../../src/types/security.ts';

export interface ExtractedUrlCandidate {
  url: string;
  source: string;
}

export interface FileContentExtraction {
  extractionStatus: ContentExtractionStatus;
  extractorUsed: string;
  contentTypeDetected: string;
  text: string;
  pageCount: number | null;
  lineCount: number;
  wordCount: number;
  charCount: number;
  truncated: boolean;
  ocrAvailable: boolean;
  ocrNote?: string;
  limitation?: string;
  discoveredUrls: ExtractedUrlCandidate[];
}

const MAX_TEXT_CHARS = 250_000;
const MAX_READ_FILE_BYTES = 20 * 1024 * 1024;
const MAX_ZIP_ENTRIES_READ = 40;
const MAX_ZIP_ENTRY_BYTES = 2 * 1024 * 1024;
const MAX_ZIP_TOTAL_UNCOMPRESSED = 25 * 1024 * 1024;

const TEXT_EXTENSIONS = new Set([
  'txt', 'log', 'md', 'markdown', 'csv', 'tsv', 'json', 'yaml', 'yml', 'ini',
  'cfg', 'conf', 'env', 'sql', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx',
  'py', 'sh', 'bash', 'ps1', 'bat', 'cmd', 'vbs', 'php', 'rb', 'go', 'java',
  'c', 'h', 'cpp', 'rs', 'css',
]);

const HTML_EXTENSIONS = new Set(['html', 'htm', 'xhtml', 'svg']);
const XML_EXTENSIONS = new Set(['xml', 'rss', 'atom', 'xsd', 'xslt']);

const URL_EXTRACT_RE = /((?:https?|hxxps?):\/\/[^\s"'<>()[\]{}|\\`]+)/gi;
const WWW_EXTRACT_RE = /\b(www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[^\s"'<>()[\]{}|\\`]*)?)/gi;

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/&#(\d+);/g, (_m, n) => {
      const code = Number(n);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : ' ';
    })
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
      const code = parseInt(hex, 16);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : ' ';
    });
}

function stripTagsSafely(xmlOrHtml: string): string {
  return decodeHtmlEntities(
    xmlOrHtml
      .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, ' $1 ')
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<(?:br|p|div|tr|li|h[1-6]|w:p|w:br|row)\b[^>]*>/gi, '\n')
      .replace(/<[^>]+>/g, ' ')
  )
    .replace(/[ \t\f\v]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function cleanDiscoveredUrl(raw: string): string {
  let u = decodeHtmlEntities(raw.trim());
  // Normalize defanged URLs gently only when inspecting extracted text links
  if (/^hxxps?:\/\//i.test(u)) {
    u = u.replace(/^hxxp/i, 'http');
  }
  // Strip trailing sentence punctuation
  u = u.replace(/[.,;:!?)'"]+$/g, '');
  if (/^www\./i.test(u)) {
    u = `http://${u}`;
  }
  return u;
}

function collectUrlsFromText(
  text: string,
  source: string,
  target: ExtractedUrlCandidate[],
  seen: Set<string>
): void {
  const pushUrl = (raw: string) => {
    const cleaned = cleanDiscoveredUrl(raw);
    if (!cleaned || cleaned.length < 8 || cleaned.length > 2048) return;
    if (!/^https?:\/\//i.test(cleaned)) return;
    const key = `${source}|${cleaned}`;
    if (seen.has(key) || target.length >= 60) return;
    seen.add(key);
    target.push({ url: cleaned, source });
  };

  for (const m of text.matchAll(URL_EXTRACT_RE)) {
    pushUrl(m[1]);
  }
  for (const m of text.matchAll(WWW_EXTRACT_RE)) {
    pushUrl(m[1]);
  }
}

function extractHtmlUrlsAndMeta(
  html: string,
  sourcePrefix: string,
  urls: ExtractedUrlCandidate[],
  seen: Set<string>
): void {
  const pushAttr = (raw: string, source: string) => {
    const cleaned = cleanDiscoveredUrl(raw);
    if (!/^https?:\/\//i.test(cleaned) || cleaned.length > 2048) return;
    const key = `${source}|${cleaned}`;
    if (seen.has(key) || urls.length >= 60) return;
    seen.add(key);
    urls.push({ url: cleaned, source });
  };

  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) {
    pushAttr(m[1], `${sourcePrefix}:href`);
  }
  for (const m of html.matchAll(/<form\b[^>]*\baction\s*=\s*["']([^"']+)["']/gi)) {
    pushAttr(m[1], `${sourcePrefix}:form_action`);
  }
  for (const m of html.matchAll(/<meta\b[^>]*http-equiv\s*=\s*["']refresh["'][^>]*content\s*=\s*["'][^"']*url=([^"'\s;]+)/gi)) {
    pushAttr(m[1], `${sourcePrefix}:meta_refresh`);
  }
  for (const m of html.matchAll(/<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
    pushAttr(m[1], `${sourcePrefix}:iframe_src`);
  }
}

function decodeTextBuffer(buf: Buffer): string {
  // Handle UTF-16 BOM cleanly
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le');
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.allocUnsafe(Math.floor((buf.length - 2) / 2) * 2);
    for (let i = 0; i < swapped.length; i += 2) {
      swapped[i] = buf[i + 3];
      swapped[i + 1] = buf[i + 2];
    }
    return swapped.toString('utf16le');
  }
  return buf.toString('utf8');
}

function finalizeTextStats(
  rawText: string,
  base: Omit<FileContentExtraction, 'text' | 'lineCount' | 'wordCount' | 'charCount' | 'truncated'>
): FileContentExtraction {
  const normalized = rawText.replace(/\0/g, '').replace(/\r\n/g, '\n');
  const truncated = normalized.length > MAX_TEXT_CHARS;
  const text = truncated ? normalized.slice(0, MAX_TEXT_CHARS) : normalized;
  const charCount = text.length;
  const lineCount = charCount === 0 ? 0 : text.split('\n').length;
  const wordCount = charCount === 0 ? 0 : text.trim().split(/\s+/).filter(Boolean).length;
  return {
    ...base,
    text,
    lineCount,
    wordCount,
    charCount,
    truncated,
  };
}

function extractPrintableStrings(buf: Buffer, maxChars = 60000): string {
  const parts: string[] = [];
  let total = 0;

  // ASCII runs >= 5 chars
  let current = '';
  for (let i = 0; i < buf.length && total < maxChars; i++) {
    const b = buf[i];
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) {
      current += String.fromCharCode(b);
    } else {
      if (current.trim().length >= 5) {
        parts.push(current.trim());
        total += current.length + 1;
      }
      current = '';
    }
  }
  if (current.trim().length >= 5 && total < maxChars) {
    parts.push(current.trim());
  }

  // UTF-16LE runs >= 5 chars (common in OLE2 .doc/.xls)
  let uRun = '';
  for (let i = 0; i + 1 < buf.length && total < maxChars; i += 2) {
    const lo = buf[i];
    const hi = buf[i + 1];
    if (hi === 0 && lo >= 32 && lo <= 126) {
      uRun += String.fromCharCode(lo);
    } else {
      if (uRun.trim().length >= 6) {
        parts.push(uRun.trim());
        total += uRun.length + 1;
      }
      uRun = '';
    }
  }
  if (uRun.trim().length >= 6 && total < maxChars) {
    parts.push(uRun.trim());
  }

  return parts.join('\n');
}

function extractPdfFallbackText(rawBuf: Buffer): string {
  const raw = rawBuf.toString('latin1');
  const pieces: string[] = [];

  // Inflate FlateDecode streams safely (bounded)
  const streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let count = 0;
  for (const m of raw.matchAll(streamRe)) {
    if (count++ >= 40) break;
    const chunk = Buffer.from(m[1], 'latin1');
    if (chunk.length === 0 || chunk.length > 512 * 1024) continue;
    let decoded = '';
    try {
      decoded = zlib.inflateSync(chunk).toString('latin1');
    } catch {
      decoded = m[1];
    }
    // Extract literal strings inside (...) near text operators
    for (const s of decoded.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g)) {
      pieces.push(s[1].replace(/\\([()\\])/g, '$1'));
    }
    for (const arr of decoded.matchAll(/\[([\s\S]*?)\]\s*TJ/g)) {
      const inner = Array.from(arr[1].matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)/g))
        .map((x) => x[1].replace(/\\([()\\])/g, '$1'))
        .join('');
      if (inner.trim()) pieces.push(inner);
    }
  }

  // Also grab plain literal strings if no TJ/Tj streams inflated
  if (pieces.length === 0) {
    for (const s of raw.matchAll(/\(([^()\\]{4,}(?:\\.[^()\\]*)*)\)/g)) {
      const val = s[1].replace(/\\([()\\])/g, '$1');
      if (/[a-zA-Z]{3}/.test(val)) {
        pieces.push(val);
      }
    }
  }

  return pieces.join('\n');
}

function extractPdfUriAnnotations(rawBuf: Buffer, urls: ExtractedUrlCandidate[], seen: Set<string>): void {
  const raw = rawBuf.toString('latin1');
  for (const m of raw.matchAll(/\/URI\s*\(([^()\\]*(?:\\.[^()\\]*)*)\)/gi)) {
    const cleaned = cleanDiscoveredUrl(m[1].replace(/\\([()\\])/g, '$1'));
    if (/^https?:\/\//i.test(cleaned)) {
      const key = `pdf_annotation|${cleaned}`;
      if (!seen.has(key) && urls.length < 60) {
        seen.add(key);
        urls.push({ url: cleaned, source: 'pdf_annotation' });
      }
    }
  }
}

async function extractPdfContent(
  buf: Buffer,
  isPasswordProtected: boolean
): Promise<FileContentExtraction> {
  const discoveredUrls: ExtractedUrlCandidate[] = [];
  const seenUrls = new Set<string>();

  if (isPasswordProtected) {
    return finalizeTextStats('', {
      extractionStatus: 'password_protected',
      extractorUsed: 'unpdf',
      contentTypeDetected: 'PDF Document (Encrypted)',
      pageCount: null,
      ocrAvailable: false,
      ocrNote: 'OCR (tesseract) is not installed on this server.',
      limitation: 'PDF is encrypted/password-protected; inner text and embedded links could not be extracted.',
      discoveredUrls,
    });
  }

  extractPdfUriAnnotations(buf, discoveredUrls, seenUrls);

  let text = '';
  let pageCount: number | null = null;
  let extractorUsed = 'unpdf';
  let limitation: string | undefined;

  try {
    const { extractText, getDocumentProxy } = await import('unpdf');
    const uint8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    const pdf = await getDocumentProxy(uint8.slice());
    pageCount = pdf.numPages ?? null;
    const result = await extractText(pdf, { mergePages: true });
    if (typeof result.text === 'string') {
      text = result.text;
    } else if (Array.isArray(result.text)) {
      text = (result.text as string[]).join('\n\n');
    }
    try {
      await (pdf as unknown as { destroy?: () => Promise<void> }).destroy?.();
    } catch {
      // ignore destroy error
    }
  } catch {
    // Try bounded PDF stream fallback for simpler/malformed PDFs
    const fallback = extractPdfFallbackText(buf);
    if (fallback.trim().length > 0) {
      text = fallback;
      extractorUsed = 'pdf_stream_fallback';
      limitation =
        'Standard PDF parser encountered syntax issues; extracted readable text via fallback stream parser.';
    } else {
      const hasEof = buf.toString('latin1').includes('%%EOF');
      return finalizeTextStats('', {
        extractionStatus: 'corrupted',
        extractorUsed: 'unpdf',
        contentTypeDetected: 'PDF Document',
        pageCount: null,
        ocrAvailable: false,
        ocrNote: 'OCR (tesseract) is not installed on this server.',
        limitation: hasEof
          ? 'PDF content could not be parsed (corrupted structure, unsupported encoding, or image-only scan without OCR).'
          : 'PDF is truncated or corrupted (missing %%EOF trailer); deep content extraction failed.',
        discoveredUrls,
      });
    }
  }

  collectUrlsFromText(text, 'pdf_text', discoveredUrls, seenUrls);

  if (!text.trim() && discoveredUrls.length === 0) {
    return finalizeTextStats('', {
      extractionStatus: 'partial',
      extractorUsed,
      contentTypeDetected: 'PDF Document',
      pageCount,
      ocrAvailable: false,
      ocrNote: 'OCR (tesseract) is not installed on this server; scanned image-only PDFs cannot be OCR-inspected.',
      limitation:
        'No selectable text layer was found in this PDF. It may be blank or scanned as images (OCR unavailable).',
      discoveredUrls,
    });
  }

  return finalizeTextStats(text, {
    extractionStatus: limitation ? 'partial' : 'extracted',
    extractorUsed,
    contentTypeDetected: 'PDF Document',
    pageCount,
    ocrAvailable: false,
    ocrNote: 'Text layer extracted; OCR (tesseract) is unavailable for embedded images.',
    limitation,
    discoveredUrls,
  });
}

function extractRtfText(rawBuf: Buffer): FileContentExtraction {
  const discoveredUrls: ExtractedUrlCandidate[] = [];
  const seenUrls = new Set<string>();
  const raw = rawBuf.toString('latin1');

  // Extract HYPERLINK fields explicitly
  for (const m of raw.matchAll(/HYPERLINK\s+"([^"]+)"/gi)) {
    const cleaned = cleanDiscoveredUrl(m[1]);
    if (/^https?:\/\//i.test(cleaned)) {
      const key = `rtf_hyperlink|${cleaned}`;
      if (!seenUrls.has(key) && discoveredUrls.length < 60) {
        seenUrls.add(key);
        discoveredUrls.push({ url: cleaned, source: 'rtf_hyperlink' });
      }
    }
  }

  // Strip destination groups that do not contain body text
  const text = raw
    .replace(/\{\\(?:fonttbl|colortbl|stylesheet|info|pict|object|header|footer)\b[^{}]*\}/gi, ' ')
    .replace(/\\'([0-9a-fA-F]{2})/g, (_m, hex) => {
      const code = parseInt(hex, 16);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : ' ';
    })
    .replace(/\\u(-?\d+)\??/g, (_m, num) => {
      const code = Number(num);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : ' ';
    })
    .replace(/\\(?:par|line|tab)\b/g, '\n')
    .replace(/\\[a-zA-Z]+-?\d* ?/g, '')
    .replace(/[{}]/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  collectUrlsFromText(text, 'rtf_text', discoveredUrls, seenUrls);

  return finalizeTextStats(text, {
    extractionStatus: text ? 'extracted' : 'empty',
    extractorUsed: 'rtf_parser',
    contentTypeDetected: 'Rich Text Format (RTF)',
    pageCount: null,
    ocrAvailable: false,
    discoveredUrls,
  });
}

function extractOoxmlOrZipContent(
  filePath: string,
  ext: string,
  detectedType: string,
  isArchive: boolean
): FileContentExtraction {
  const discoveredUrls: ExtractedUrlCandidate[] = [];
  const seenUrls = new Set<string>();
  const isOoxml =
    ['docx', 'docm', 'xlsx', 'xlsm', 'pptx', 'pptm'].includes(ext) ||
    detectedType.includes('OOXML');

  try {
    const zip = new AdmZip(filePath);
    const entries = zip.getEntries();
    let totalRead = 0;
    let countRead = 0;
    let encryptedCount = 0;
    let truncated = false;
    const textChunks: string[] = [];

    for (const entry of entries) {
      if (entry.isDirectory) continue;
      if ((entry.header.flags & 0x0001) !== 0) {
        encryptedCount++;
        continue;
      }
      if (countRead >= MAX_ZIP_ENTRIES_READ || totalRead >= MAX_ZIP_TOTAL_UNCOMPRESSED) {
        truncated = true;
        break;
      }

      const nameLower = entry.entryName.toLowerCase();
      const declaredSize = entry.header.size || 0;
      if (declaredSize > MAX_ZIP_ENTRY_BYTES) {
        truncated = true;
        continue;
      }

      const shouldReadOoxml =
        isOoxml &&
        (nameLower === 'word/document.xml' ||
          /^word\/(header|footer|comments|footnotes)\d*\.xml$/.test(nameLower) ||
          nameLower === 'xl/sharedstrings.xml' ||
          /^xl\/worksheets\/sheet\d+\.xml$/.test(nameLower) ||
          /^ppt\/slides\/slide\d+\.xml$/.test(nameLower) ||
          nameLower.endsWith('.rels') ||
          nameLower.endsWith('.xml'));

      const entryExt = path.extname(nameLower).replace(/^\./, '');
      const shouldReadZip =
        !isOoxml &&
        (TEXT_EXTENSIONS.has(entryExt) ||
          HTML_EXTENSIONS.has(entryExt) ||
          XML_EXTENSIONS.has(entryExt));

      if (!shouldReadOoxml && !shouldReadZip) continue;

      let data: Buffer;
      try {
        data = entry.getData();
      } catch {
        continue;
      }
      if (data.length > MAX_ZIP_ENTRY_BYTES || totalRead + data.length > MAX_ZIP_TOTAL_UNCOMPRESSED) {
        truncated = true;
        continue;
      }
      totalRead += data.length;
      countRead++;

      const rawStr = decodeTextBuffer(data);
      if (nameLower.endsWith('.rels')) {
        // Extract hyperlink targets cleanly without XXE
        for (const m of rawStr.matchAll(/<Relationship\b[^>]*\bTarget\s*=\s*["']([^"']+)["'][^>]*>/gi)) {
          const target = cleanDiscoveredUrl(m[1]);
          if (/^https?:\/\//i.test(target)) {
            const key = `${entry.entryName}|${target}`;
            if (!seenUrls.has(key) && discoveredUrls.length < 60) {
              seenUrls.add(key);
              discoveredUrls.push({ url: target, source: `${entry.entryName}` });
            }
          }
        }
        continue;
      }

      if (HTML_EXTENSIONS.has(entryExt)) {
        extractHtmlUrlsAndMeta(rawStr, entry.entryName, discoveredUrls, seenUrls);
      }

      const stripped = XML_EXTENSIONS.has(entryExt) || HTML_EXTENSIONS.has(entryExt) || isOoxml
        ? stripTagsSafely(rawStr)
        : rawStr;

      if (stripped.trim()) {
        textChunks.push(stripped.trim());
        collectUrlsFromText(stripped, entry.entryName, discoveredUrls, seenUrls);
      }
    }

    const joined = textChunks.join('\n\n');
    let status: ContentExtractionStatus = 'extracted';
    let limitation: string | undefined;

    if (encryptedCount > 0 && !joined) {
      status = 'password_protected';
      limitation = `${encryptedCount} encrypted archive entry(ies) could not be read without a password.`;
    } else if (encryptedCount > 0 || truncated) {
      status = 'partial';
      limitation =
        encryptedCount > 0
          ? `Extracted readable entries, but ${encryptedCount} encrypted entry(ies) could not be decrypted.`
          : 'Archive content extraction was capped by safety size/entry limits.';
    } else if (!joined && discoveredUrls.length === 0) {
      status = isArchive ? 'partial' : 'empty';
      limitation = isArchive
        ? 'No readable text documents were found inside this ZIP archive (entries may be binary or nested archives).'
        : 'No readable text content was found inside this document container.';
    }

    return finalizeTextStats(joined, {
      extractionStatus: status,
      extractorUsed: isOoxml ? 'ooxml_zip_xml_parser' : 'zip_safe_entry_reader',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      limitation,
      discoveredUrls,
    });
  } catch {
    return finalizeTextStats('', {
      extractionStatus: 'corrupted',
      extractorUsed: isOoxml ? 'ooxml_zip_xml_parser' : 'zip_safe_entry_reader',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      limitation: 'Archive/container structure is corrupted or truncated and could not be extracted.',
      discoveredUrls,
    });
  }
}

function extractImageMetadataText(buf: Buffer, detectedType: string): FileContentExtraction {
  const discoveredUrls: ExtractedUrlCandidate[] = [];
  const seenUrls = new Set<string>();
  const textParts: string[] = [];

  // Extract PNG text chunks (tEXt / iTXt / zTXt)
  if (detectedType.includes('PNG') && buf.length >= 8) {
    let offset = 8;
    while (offset + 12 <= buf.length) {
      const length = buf.readUInt32BE(offset);
      const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
      if (length > 512 * 1024 || offset + 12 + length > buf.length) break;
      const payload = buf.subarray(offset + 8, offset + 8 + length);
      if (type === 'tEXt' || type === 'iTXt') {
        const s = payload.toString('utf8').replace(/\0+/g, ': ').trim();
        if (s) textParts.push(s);
      } else if (type === 'zTXt') {
        const nullIdx = payload.indexOf(0);
        if (nullIdx > 0 && nullIdx + 2 < payload.length) {
          try {
            const key = payload.subarray(0, nullIdx).toString('latin1');
            const inflated = zlib.inflateSync(payload.subarray(nullIdx + 2)).toString('utf8');
            textParts.push(`${key}: ${inflated}`);
          } catch {
            // ignore corrupted zTXt
          }
        }
      }
      offset += 12 + length;
      if (type === 'IEND') break;
    }
  } else {
    // JPEG / WEBP: scan bounded header slice for XMP/EXIF/COM ASCII strings
    const headerSlice = buf.subarray(0, Math.min(buf.length, 131072));
    const ascii = extractPrintableStrings(headerSlice, 8000);
    if (ascii) {
      // Capture XMP or embedded URLs / long comments
      for (const line of ascii.split('\n')) {
        if (/https?:\/\/|www\.|xmp|dc:title|dc:description|comment/i.test(line)) {
          textParts.push(line);
        }
      }
    }
  }

  const combined = textParts.join('\n').trim();
  collectUrlsFromText(combined, 'image_metadata', discoveredUrls, seenUrls);

  return finalizeTextStats(combined, {
    extractionStatus: combined ? 'partial' : 'unsupported',
    extractorUsed: 'image_metadata_chunk_reader',
    contentTypeDetected: detectedType,
    pageCount: null,
    ocrAvailable: false,
    ocrNote:
      'OCR (tesseract) is not installed on this server; text rendered inside image pixels could not be read.',
    limitation:
      'Only embedded image metadata/text chunks were inspected. Pixel-level OCR analysis is unavailable on this host.',
    discoveredUrls,
  });
}

export async function extractFileContent(params: {
  filePath: string;
  extension: string;
  detectedType: string;
  fileCategory: string;
  sizeBytes: number;
  isTextLike: boolean;
  isPasswordProtected: boolean;
}): Promise<FileContentExtraction> {
  const { filePath, extension, detectedType, fileCategory, sizeBytes, isTextLike, isPasswordProtected } = params;

  if (sizeBytes === 0) {
    return finalizeTextStats('', {
      extractionStatus: 'empty',
      extractorUsed: 'none',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      limitation: 'File contains 0 bytes; no readable content exists.',
      discoveredUrls: [],
    });
  }

  if (fileCategory === 'Archive' && !detectedType.includes('OOXML') && !['docx', 'docm', 'xlsx', 'xlsm', 'pptx', 'pptm'].includes(extension)) {
    if (detectedType.includes('ZIP') || extension === 'zip') {
      return extractOoxmlOrZipContent(filePath, extension, detectedType, true);
    }
    return finalizeTextStats('', {
      extractionStatus: 'unsupported',
      extractorUsed: 'none',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      limitation: `Deep content extraction is not supported for ${detectedType} archives.`,
      discoveredUrls: [],
    });
  }

  if (
    detectedType.includes('OOXML') ||
    ['docx', 'docm', 'xlsx', 'xlsm', 'pptx', 'pptm'].includes(extension)
  ) {
    return extractOoxmlOrZipContent(filePath, extension, detectedType, false);
  }

  if (fileCategory === 'Image' || ['png', 'jpg', 'jpeg', 'webp', 'gif'].includes(extension)) {
    const readLen = Math.min(sizeBytes, 4 * 1024 * 1024);
    const buf = Buffer.alloc(readLen);
    const fd = fs.openSync(filePath, 'r');
    try {
      fs.readSync(fd, buf, 0, readLen, 0);
    } finally {
      fs.closeSync(fd);
    }
    return extractImageMetadataText(buf, detectedType);
  }

  const readLen = Math.min(sizeBytes, MAX_READ_FILE_BYTES);
  const buf = Buffer.alloc(readLen);
  const fd = fs.openSync(filePath, 'r');
  try {
    fs.readSync(fd, buf, 0, readLen, 0);
  } finally {
    fs.closeSync(fd);
  }

  if (detectedType === 'PDF Document' || extension === 'pdf') {
    return extractPdfContent(buf, isPasswordProtected);
  }

  if (detectedType.includes('RTF') || extension === 'rtf') {
    return extractRtfText(buf);
  }

  if (
    detectedType.includes('OLE2') ||
    ['doc', 'xls', 'ppt'].includes(extension)
  ) {
    if (isPasswordProtected) {
      return finalizeTextStats('', {
        extractionStatus: 'password_protected',
        extractorUsed: 'ole2_string_extractor',
        contentTypeDetected: detectedType,
        pageCount: null,
        ocrAvailable: false,
        limitation: 'Legacy Office document appears encrypted/password-protected; inner text cannot be extracted.',
        discoveredUrls: [],
      });
    }
    const text = extractPrintableStrings(buf, 120_000);
    const discoveredUrls: ExtractedUrlCandidate[] = [];
    collectUrlsFromText(text, 'ole2_strings', discoveredUrls, new Set());
    return finalizeTextStats(text, {
      extractionStatus: text ? 'partial' : 'unsupported',
      extractorUsed: 'ole2_string_extractor',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      limitation:
        'Legacy binary Office format (.doc/.xls/.ppt) inspected via bounded printable string extraction (ASCII + UTF-16LE).',
      discoveredUrls,
    });
  }

  if (HTML_EXTENSIONS.has(extension) || detectedType.includes('HTML') || detectedType.includes('SVG')) {
    const raw = decodeTextBuffer(buf);
    const discoveredUrls: ExtractedUrlCandidate[] = [];
    const seenUrls = new Set<string>();
    extractHtmlUrlsAndMeta(raw, 'html', discoveredUrls, seenUrls);
    const text = stripTagsSafely(raw);
    collectUrlsFromText(text, 'html_text', discoveredUrls, seenUrls);
    return finalizeTextStats(text, {
      extractionStatus: 'extracted',
      extractorUsed: 'html_dom_stripper',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      discoveredUrls,
    });
  }

  if (XML_EXTENSIONS.has(extension) || detectedType.includes('XML')) {
    const raw = decodeTextBuffer(buf);
    const discoveredUrls: ExtractedUrlCandidate[] = [];
    const seenUrls = new Set<string>();
    const text = stripTagsSafely(raw);
    collectUrlsFromText(raw, 'xml_source', discoveredUrls, seenUrls);
    return finalizeTextStats(text, {
      extractionStatus: 'extracted',
      extractorUsed: 'xml_safe_text_extractor',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      discoveredUrls,
    });
  }

  if (isTextLike || TEXT_EXTENSIONS.has(extension)) {
    const raw = decodeTextBuffer(buf);
    const discoveredUrls: ExtractedUrlCandidate[] = [];
    const seenUrls = new Set<string>();
    collectUrlsFromText(raw, extension === 'json' ? 'json_text' : 'plain_text', discoveredUrls, seenUrls);
    return finalizeTextStats(raw, {
      extractionStatus: raw.trim() ? 'extracted' : 'empty',
      extractorUsed: extension === 'json' ? 'json_text_reader' : extension === 'csv' ? 'csv_text_reader' : 'utf_text_reader',
      contentTypeDetected: detectedType,
      pageCount: null,
      ocrAvailable: false,
      limitation:
        sizeBytes > MAX_READ_FILE_BYTES
          ? `Only the first ${Math.round(MAX_READ_FILE_BYTES / (1024 * 1024))} MB were inspected for content.`
          : undefined,
      discoveredUrls,
    });
  }

  return finalizeTextStats('', {
    extractionStatus: 'unsupported',
    extractorUsed: 'none',
    contentTypeDetected: detectedType,
    pageCount: null,
    ocrAvailable: false,
    limitation: `Deep text content extraction is unavailable for ${detectedType}. File identity, hashing, structure, ClamAV, and YARA checks still ran.`,
    discoveredUrls: [],
  });
}
