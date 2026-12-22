export interface SignatureMatchResult {
  detectedType: string;
  detectedMime: string;
  fileCategory: string;
  expectedExtensions: string[];
  magicBytesHex: string;
  isBinary: boolean;
  isTextLike: boolean;
}

function startsWithBytes(buf: Buffer, bytes: number[], offset = 0): boolean {
  if (buf.length < offset + bytes.length) return false;
  for (let i = 0; i < bytes.length; i++) {
    if (buf[offset + i] !== bytes[i]) return false;
  }
  return true;
}

function startsWithAscii(buf: Buffer, text: string, offset = 0): boolean {
  if (buf.length < offset + text.length) return false;
  return buf.subarray(offset, offset + text.length).toString('ascii') === text;
}

function looksLikeText(buf: Buffer): boolean {
  if (buf.length === 0) return false;
  const sample = buf.subarray(0, Math.min(buf.length, 4096));
  let nonPrintable = 0;
  for (let i = 0; i < sample.length; i++) {
    const b = sample[i];
    if (b === 0) return false;
    if (b < 0x09 || (b > 0x0d && b < 0x20)) {
      nonPrintable++;
    }
  }
  return nonPrintable / sample.length < 0.03;
}

export function detectFileSignature(
  header: Buffer,
  declaredExtension: string
): SignatureMatchResult {
  const ext = declaredExtension.toLowerCase().replace(/^\./, '');
  const magicBytesHex = header.subarray(0, Math.min(16, header.length)).toString('hex').toUpperCase();

  if (header.length === 0) {
    return {
      detectedType: 'Empty File (0 bytes)',
      detectedMime: 'application/x-empty',
      fileCategory: 'Empty',
      expectedExtensions: [],
      magicBytesHex: '',
      isBinary: false,
      isTextLike: false,
    };
  }

  // PE / MZ Executable (EXE, DLL, SYS, SCR, OCX)
  if (startsWithBytes(header, [0x4d, 0x5a])) {
    return {
      detectedType: 'Windows PE/MZ Executable',
      detectedMime: 'application/vnd.microsoft.portable-executable',
      fileCategory: 'Executable',
      expectedExtensions: ['exe', 'dll', 'sys', 'scr', 'ocx', 'cpl', 'drv'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // ELF Executable
  if (startsWithBytes(header, [0x7f, 0x45, 0x4c, 0x46])) {
    return {
      detectedType: 'ELF Executable / Shared Object',
      detectedMime: 'application/x-elf',
      fileCategory: 'Executable',
      expectedExtensions: ['elf', 'so', 'bin', 'out', ''],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // Mach-O Executable
  if (
    startsWithBytes(header, [0xfe, 0xed, 0xfa, 0xce]) ||
    startsWithBytes(header, [0xfe, 0xed, 0xfa, 0xcf]) ||
    startsWithBytes(header, [0xcf, 0xfa, 0xed, 0xfe]) ||
    startsWithBytes(header, [0xca, 0xfe, 0xba, 0xbe])
  ) {
    return {
      detectedType: 'Mach-O Binary / Java Class',
      detectedMime: 'application/x-mach-binary',
      fileCategory: 'Executable',
      expectedExtensions: ['macho', 'dylib', 'bundle', 'class', 'bin'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // PDF
  if (startsWithAscii(header, '%PDF-')) {
    return {
      detectedType: 'PDF Document',
      detectedMime: 'application/pdf',
      fileCategory: 'Document',
      expectedExtensions: ['pdf'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // OLE2 Compound Document (DOC, XLS, PPT, MSI)
  if (startsWithBytes(header, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) {
    const isMsi = ext === 'msi';
    return {
      detectedType: isMsi ? 'Windows Installer (MSI / OLE2)' : 'Microsoft OLE2 Compound Document',
      detectedMime: isMsi ? 'application/x-msi' : 'application/x-ole-storage',
      fileCategory: isMsi ? 'Executable' : 'Document',
      expectedExtensions: ['doc', 'xls', 'ppt', 'msi', 'msg', 'pub'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // ZIP-based container (ZIP, DOCX, XLSX, PPTX, APK, JAR, ODT)
  if (
    startsWithBytes(header, [0x50, 0x4b, 0x03, 0x04]) ||
    startsWithBytes(header, [0x50, 0x4b, 0x05, 0x06]) ||
    startsWithBytes(header, [0x50, 0x4b, 0x07, 0x08])
  ) {
    const ooxmlMap: Record<string, { type: string; mime: string; cat: string }> = {
      docx: {
        type: 'Microsoft Word OOXML Document',
        mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        cat: 'Document',
      },
      docm: {
        type: 'Microsoft Word Macro-Enabled Document',
        mime: 'application/vnd.ms-word.document.macroEnabled.12',
        cat: 'Document',
      },
      xlsx: {
        type: 'Microsoft Excel OOXML Workbook',
        mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        cat: 'Document',
      },
      xlsm: {
        type: 'Microsoft Excel Macro-Enabled Workbook',
        mime: 'application/vnd.ms-excel.sheet.macroEnabled.12',
        cat: 'Document',
      },
      pptx: {
        type: 'Microsoft PowerPoint OOXML Presentation',
        mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        cat: 'Document',
      },
      pptm: {
        type: 'Microsoft PowerPoint Macro-Enabled Presentation',
        mime: 'application/vnd.ms-powerpoint.presentation.macroEnabled.12',
        cat: 'Document',
      },
      apk: {
        type: 'Android Package (APK)',
        mime: 'application/vnd.android.package-archive',
        cat: 'Executable',
      },
      jar: {
        type: 'Java Archive (JAR)',
        mime: 'application/java-archive',
        cat: 'Executable',
      },
    };
    const matched = ooxmlMap[ext];
    return {
      detectedType: matched ? matched.type : 'ZIP Archive Container',
      detectedMime: matched ? matched.mime : 'application/zip',
      fileCategory: matched ? matched.cat : 'Archive',
      expectedExtensions: [
        'zip',
        'docx',
        'docm',
        'xlsx',
        'xlsm',
        'pptx',
        'pptm',
        'apk',
        'jar',
        'odt',
        'ods',
        'odp',
        'epub',
      ],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // RAR
  if (
    startsWithBytes(header, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00]) ||
    startsWithBytes(header, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00])
  ) {
    return {
      detectedType: 'RAR Archive',
      detectedMime: 'application/vnd.rar',
      fileCategory: 'Archive',
      expectedExtensions: ['rar'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // 7Z
  if (startsWithBytes(header, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) {
    return {
      detectedType: '7-Zip Archive',
      detectedMime: 'application/x-7z-compressed',
      fileCategory: 'Archive',
      expectedExtensions: ['7z'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // GZIP
  if (startsWithBytes(header, [0x1f, 0x8b, 0x08])) {
    return {
      detectedType: 'GZIP Compressed Archive',
      detectedMime: 'application/gzip',
      fileCategory: 'Archive',
      expectedExtensions: ['gz', 'tgz'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // ISO9660
  if (header.length >= 32774 && startsWithAscii(header, 'CD001', 32769)) {
    return {
      detectedType: 'ISO 9660 Disc Image',
      detectedMime: 'application/x-iso9660-image',
      fileCategory: 'Disk Image',
      expectedExtensions: ['iso'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // Images
  if (startsWithBytes(header, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return {
      detectedType: 'PNG Image',
      detectedMime: 'image/png',
      fileCategory: 'Image',
      expectedExtensions: ['png'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  if (startsWithBytes(header, [0xff, 0xd8, 0xff])) {
    return {
      detectedType: 'JPEG Image',
      detectedMime: 'image/jpeg',
      fileCategory: 'Image',
      expectedExtensions: ['jpg', 'jpeg', 'jpe'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  if (startsWithAscii(header, 'GIF87a') || startsWithAscii(header, 'GIF89a')) {
    return {
      detectedType: 'GIF Image',
      detectedMime: 'image/gif',
      fileCategory: 'Image',
      expectedExtensions: ['gif'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  if (startsWithAscii(header, 'RIFF') && startsWithAscii(header, 'WEBP', 8)) {
    return {
      detectedType: 'WebP Image',
      detectedMime: 'image/webp',
      fileCategory: 'Image',
      expectedExtensions: ['webp'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // Audio / Video
  if (startsWithAscii(header, 'RIFF') && startsWithAscii(header, 'WAVE', 8)) {
    return {
      detectedType: 'WAV Audio',
      detectedMime: 'audio/wav',
      fileCategory: 'Media',
      expectedExtensions: ['wav'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  if (startsWithAscii(header, 'ID3') || startsWithBytes(header, [0xff, 0xfb])) {
    return {
      detectedType: 'MP3 Audio',
      detectedMime: 'audio/mpeg',
      fileCategory: 'Media',
      expectedExtensions: ['mp3'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  if (startsWithAscii(header, 'ftyp', 4)) {
    const brand = header.subarray(8, 12).toString('ascii');
    const isMov = brand === 'qt  ';
    return {
      detectedType: isMov ? 'QuickTime Video (MOV)' : 'MP4 / ISO Base Media',
      detectedMime: isMov ? 'video/quicktime' : 'video/mp4',
      fileCategory: 'Media',
      expectedExtensions: ['mp4', 'mov', 'm4v', 'm4a'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  if (startsWithBytes(header, [0x1a, 0x45, 0xdf, 0xa3])) {
    return {
      detectedType: 'Matroska / WebM Video',
      detectedMime: 'video/x-matroska',
      fileCategory: 'Media',
      expectedExtensions: ['mkv', 'webm'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // SQLite
  if (startsWithAscii(header, 'SQLite format 3\0')) {
    return {
      detectedType: 'SQLite Database',
      detectedMime: 'application/vnd.sqlite3',
      fileCategory: 'Data',
      expectedExtensions: ['db', 'sqlite', 'sqlite3'],
      magicBytesHex,
      isBinary: true,
      isTextLike: false,
    };
  }

  // Text-based formats
  if (looksLikeText(header)) {
    const textHead = header.subarray(0, 2048).toString('utf8').trimStart();
    if (textHead.startsWith('<svg') || (textHead.startsWith('<?xml') && textHead.includes('<svg'))) {
      return {
        detectedType: 'SVG Vector Image',
        detectedMime: 'image/svg+xml',
        fileCategory: 'Image',
        expectedExtensions: ['svg'],
        magicBytesHex,
        isBinary: false,
        isTextLike: true,
      };
    }
    if (/^<!doctype html/i.test(textHead) || /^<html[\s>]/i.test(textHead)) {
      return {
        detectedType: 'HTML Document',
        detectedMime: 'text/html',
        fileCategory: 'Script / Code',
        expectedExtensions: ['html', 'htm'],
        magicBytesHex,
        isBinary: false,
        isTextLike: true,
      };
    }
    if (textHead.startsWith('<?xml')) {
      return {
        detectedType: 'XML Document',
        detectedMime: 'application/xml',
        fileCategory: 'Data',
        expectedExtensions: ['xml', 'svg', 'plist', 'config'],
        magicBytesHex,
        isBinary: false,
        isTextLike: true,
      };
    }
    if (textHead.startsWith('{') || textHead.startsWith('[')) {
      return {
        detectedType: 'JSON / Text Structured Data',
        detectedMime: 'application/json',
        fileCategory: 'Data',
        expectedExtensions: ['json', 'geojson', 'txt', 'js', 'ts'],
        magicBytesHex,
        isBinary: false,
        isTextLike: true,
      };
    }
    if (textHead.startsWith('#!')) {
      return {
        detectedType: 'Unix Shebang Script',
        detectedMime: 'text/x-shellscript',
        fileCategory: 'Script / Code',
        expectedExtensions: ['sh', 'py', 'rb', 'pl', 'js', ''],
        magicBytesHex,
        isBinary: false,
        isTextLike: true,
      };
    }

    const codeExts = new Set(['py', 'js', 'ts', 'jsx', 'tsx', 'css', 'html', 'htm', 'ps1', 'bat', 'cmd', 'vbs', 'sh', 'php']);
    const dataExts = new Set(['csv', 'tsv', 'json', 'xml', 'yaml', 'yml', 'ini', 'toml', 'sql']);
    const cat = codeExts.has(ext)
      ? 'Script / Code'
      : dataExts.has(ext)
        ? 'Data'
        : 'Text';

    return {
      detectedType: 'Plain Text / UTF-8 Source',
      detectedMime: 'text/plain',
      fileCategory: cat,
      expectedExtensions: [
        'txt', 'csv', 'tsv', 'log', 'md', 'json', 'xml', 'yaml', 'yml',
        'py', 'js', 'ts', 'jsx', 'tsx', 'html', 'htm', 'css', 'sh', 'ps1', 'bat', 'cmd', 'vbs', 'sql', 'ini', 'cfg',
      ],
      magicBytesHex,
      isBinary: false,
      isTextLike: true,
    };
  }

  return {
    detectedType: 'Unrecognized Binary Format',
    detectedMime: 'application/octet-stream',
    fileCategory: 'Unknown',
    expectedExtensions: [],
    magicBytesHex,
    isBinary: true,
    isTextLike: false,
  };
}
