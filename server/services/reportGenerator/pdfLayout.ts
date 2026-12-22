import PDFDocument from 'pdfkit';

export const PAGE_W = 595.28; // A4 width in pt
export const PAGE_H = 841.89; // A4 height in pt
export const MARGIN = 36;
export const CONTENT_W = PAGE_W - MARGIN * 2; // 523.28 pt
export const CONT_TOP_Y = 48;
export const BOTTOM_LIMIT = PAGE_H - 42; // 799.89 pt

export const PALETTE = {
  charcoal: '#111113',
  charcoalSoft: '#1C1C20',
  ink: '#09090B',
  body: '#27272A',
  muted: '#52525B',
  subtle: '#71717A',
  border: '#D4D4D8',
  borderSoft: '#E4E4E7',
  surface: '#F4F4F5',
  surfaceAlt: '#FAFAFA',
  white: '#FFFFFF',
  lime: '#4D7C0F',
  limeBright: '#84CC16',
  limeBg: '#F7FEE7',
  amber: '#B45309',
  amberBright: '#F59E0B',
  amberBg: '#FFFBEB',
  red: '#B91C1C',
  redBg: '#FEF2F2',
  blue: '#1D4ED8',
  blueBg: '#EFF6FF',
  slateBg: '#F1F5F9',
  slateText: '#334155',
} as const;

export function sanitizePdfText(value: unknown): string {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/\u2014/g, '-')
    .replace(/\u2013/g, '-')
    .replace(/\u2192/g, '->')
    .replace(/\u00b7/g, '|')
    .replace(/\u2022/g, '*')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[^\x09\x0A\x0D\x20-\x7E\xA0-\xFF]/g, ' ');
}

export function severityColors(sev: string): { fg: string; bg: string; border: string } {
  switch (sev.toLowerCase()) {
    case 'critical':
      return { fg: PALETTE.red, bg: PALETTE.redBg, border: '#FECACA' };
    case 'high':
      return { fg: '#C2410C', bg: '#FFF7ED', border: '#FED7AA' };
    case 'medium':
      return { fg: PALETTE.amber, bg: PALETTE.amberBg, border: '#FDE68A' };
    case 'low':
      return { fg: PALETTE.blue, bg: PALETTE.blueBg, border: '#BFDBFE' };
    default:
      return { fg: PALETTE.slateText, bg: PALETTE.slateBg, border: '#CBD5E1' };
  }
}

export function statusColors(status: string): { fg: string; bg: string } {
  const s = status.toLowerCase();
  if (['completed', 'clean', 'valid', 'resolved', 'extracted', 'matched', 'executed'].includes(s)) {
    return { fg: PALETTE.lime, bg: PALETTE.limeBg };
  }
  if (['warning', 'partial', 'suspicious', 'missing_aaaa_record', 'missing_a_record', 'redirects_observed'].includes(s)) {
    return { fg: PALETTE.amber, bg: PALETTE.amberBg };
  }
  if (['failed', 'error', 'malicious', 'infected', 'expired', 'untrusted', 'hostname_mismatch', 'timeout', 'nxdomain', 'corrupted', 'mismatch'].includes(s)) {
    return { fg: PALETTE.red, bg: PALETTE.redBg };
  }
  return { fg: PALETTE.slateText, bg: PALETTE.slateBg };
}

export class PdfLayout {
  readonly doc: PDFKit.PDFDocument;
  readonly accent: string;
  y: number;
  pageNumber: number;

  constructor(doc: PDFKit.PDFDocument, accent: string) {
    this.doc = doc;
    this.accent = accent;
    this.y = 0;
    this.pageNumber = 1;
    this.doc.x = MARGIN;
  }

  resetCursor(): void {
    this.doc.x = MARGIN;
    this.doc.y = this.y;
  }

  addPage(): void {
    this.doc.addPage({ size: 'A4', margin: 0 });
    this.pageNumber += 1;
    this.y = CONT_TOP_Y;
    this.resetCursor();
  }

  ensureSpace(requiredHeight: number): void {
    if (this.y + requiredHeight > BOTTOM_LIMIT && this.y > CONT_TOP_Y + 4) {
      this.addPage();
    }
  }

  measure(
    text: string,
    width: number,
    fontSize: number,
    font: 'Helvetica' | 'Helvetica-Bold' | 'Courier' = 'Helvetica',
    lineGap = 1.5
  ): number {
    const clean = sanitizePdfText(text);
    this.doc.font(font).fontSize(fontSize);
    return Math.max(
      fontSize + 2,
      this.doc.heightOfString(clean || ' ', { width, lineGap })
    );
  }

  drawTextAt(
    text: string,
    x: number,
    y: number,
    width: number,
    opts: {
      font?: 'Helvetica' | 'Helvetica-Bold' | 'Courier';
      size?: number;
      color?: string;
      align?: 'left' | 'right' | 'center';
      lineGap?: number;
      lineBreak?: boolean;
    } = {}
  ): number {
    const font = opts.font || 'Helvetica';
    const size = opts.size ?? 8.5;
    const color = opts.color || PALETTE.body;
    const lineGap = opts.lineGap ?? 1.5;
    const clean = sanitizePdfText(text);
    this.doc.font(font).fontSize(size).fillColor(color);
    const h =
      opts.lineBreak === false
        ? size + 2
        : Math.max(size + 2, this.doc.heightOfString(clean || ' ', { width, lineGap }));
    this.doc.text(clean, x, y, {
      width,
      align: opts.align || 'left',
      lineGap,
      lineBreak: opts.lineBreak !== false,
    });
    this.doc.x = MARGIN;
    return h;
  }

  drawReportBanner(params: {
    moduleLabel: string;
    title: string;
    scanId: string;
    statusLabel: string;
    timestamp: string;
    engineLine: string;
  }): void {
    const bannerH = 84;
    this.doc.rect(0, 0, PAGE_W, bannerH).fill(PALETTE.charcoal);
    this.doc.rect(0, bannerH - 3, PAGE_W, 3).fill(this.accent);

    this.drawTextAt('CYBERVAULT', MARGIN, 19, 260, {
      font: 'Helvetica-Bold',
      size: 18,
      color: '#F4F4F5',
      lineBreak: false,
    });
    this.drawTextAt(params.moduleLabel, MARGIN, 42, 290, {
      font: 'Helvetica-Bold',
      size: 8,
      color: this.accent,
      lineBreak: false,
    });
    this.drawTextAt(params.title, MARGIN, 56, 300, {
      font: 'Helvetica',
      size: 8,
      color: '#A1A1AA',
      lineBreak: false,
    });

    const rightX = PAGE_W - MARGIN - 210;
    this.drawTextAt(`SCAN ID: ${params.scanId}`, rightX, 20, 210, {
      font: 'Courier',
      size: 7.5,
      color: '#E4E4E7',
      align: 'right',
      lineBreak: false,
    });
    this.drawTextAt(`STATUS: ${params.statusLabel.toUpperCase()}`, rightX, 34, 210, {
      font: 'Helvetica-Bold',
      size: 7.3,
      color: this.accent,
      align: 'right',
      lineBreak: false,
    });
    this.drawTextAt(`UTC: ${params.timestamp}`, rightX, 47, 210, {
      font: 'Courier',
      size: 7,
      color: '#A1A1AA',
      align: 'right',
      lineBreak: false,
    });
    this.drawTextAt(params.engineLine, rightX, 60, 210, {
      font: 'Helvetica',
      size: 6.8,
      color: '#A1A1AA',
      align: 'right',
      lineBreak: false,
    });

    this.y = bannerH + 16;
    this.resetCursor();
  }

  drawSectionHeading(num: number, title: string, subtitle?: string): void {
    const needed = subtitle ? 42 : 28;
    this.ensureSpace(needed + 20);
    if (this.y > CONT_TOP_Y + 8) {
      this.y += 10;
    }

    const numLabel = String(num).padStart(2, '0');
    this.doc.rect(MARGIN, this.y, 20, 16).fill(PALETTE.charcoal);
    this.drawTextAt(numLabel, MARGIN, this.y + 4.2, 20, {
      font: 'Helvetica-Bold',
      size: 7.5,
      color: '#F4F4F5',
      align: 'center',
      lineBreak: false,
    });

    this.drawTextAt(title.toUpperCase(), MARGIN + 27, this.y + 3, CONTENT_W - 27, {
      font: 'Helvetica-Bold',
      size: 9.5,
      color: PALETTE.ink,
      lineBreak: false,
    });

    this.y += 19;
    this.doc
      .strokeColor(PALETTE.border)
      .lineWidth(0.75)
      .moveTo(MARGIN, this.y)
      .lineTo(MARGIN + CONTENT_W, this.y)
      .stroke();
    this.y += 6;

    if (subtitle) {
      const h = this.drawTextAt(subtitle, MARGIN, this.y, CONTENT_W, {
        font: 'Helvetica',
        size: 7.6,
        color: PALETTE.subtle,
      });
      this.y += h + 4;
    }
    this.resetCursor();
  }

  drawParagraph(
    text: string,
    opts: {
      size?: number;
      color?: string;
      font?: 'Helvetica' | 'Helvetica-Bold' | 'Courier';
      gapAfter?: number;
      lineGap?: number;
    } = {}
  ): void {
    const size = opts.size ?? 8.4;
    const font = opts.font || 'Helvetica';
    const lineGap = opts.lineGap ?? 1.8;
    const clean = sanitizePdfText(text);
    const h = this.measure(clean, CONTENT_W, size, font, lineGap);
    if (h < 180) this.ensureSpace(h);
    const used = this.drawTextAt(clean, MARGIN, this.y, CONTENT_W, {
      font,
      size,
      color: opts.color || PALETTE.body,
      lineGap,
    });
    this.y += used + (opts.gapAfter ?? 5);
    this.resetCursor();
  }

  drawCallout(
    text: string,
    opts: {
      title?: string;
      bg?: string;
      border?: string;
      accentBar?: string;
      titleColor?: string;
      bodyColor?: string;
      size?: number;
      gapAfter?: number;
    } = {}
  ): void {
    const bg = opts.bg || PALETTE.surface;
    const border = opts.border || PALETTE.borderSoft;
    const accentBar = opts.accentBar || this.accent;
    const size = opts.size ?? 8;
    const innerX = MARGIN + 11;
    const innerW = CONTENT_W - 20;

    const titleH = opts.title ? 12 : 0;
    const bodyH = this.measure(text, innerW, size, 'Helvetica', 1.5);
    const totalH = titleH + bodyH + 12;

    this.ensureSpace(totalH);
    const top = this.y;
    this.doc.rect(MARGIN, top, CONTENT_W, totalH).fillAndStroke(bg, border);
    this.doc.rect(MARGIN, top, 3, totalH).fill(accentBar);

    let cy = top + 6;
    if (opts.title) {
      this.drawTextAt(opts.title, innerX, cy, innerW, {
        font: 'Helvetica-Bold',
        size: 7.4,
        color: opts.titleColor || PALETTE.ink,
        lineBreak: false,
      });
      cy += titleH;
    }
    this.drawTextAt(text, innerX, cy, innerW, {
      font: 'Helvetica',
      size,
      color: opts.bodyColor || PALETTE.body,
      lineGap: 1.5,
    });
    this.y = top + totalH + (opts.gapAfter ?? 6);
    this.resetCursor();
  }

  drawBulletList(items: string[], opts: { color?: string; size?: number; bulletColor?: string } = {}): void {
    const size = opts.size ?? 8;
    const color = opts.color || PALETTE.body;
    const bulletColor = opts.bulletColor || this.accent;
    for (const item of items) {
      const h = this.measure(item, CONTENT_W - 14, size, 'Helvetica', 1.5);
      this.ensureSpace(h + 3);
      this.drawTextAt('*', MARGIN + 3, this.y, 10, {
        font: 'Helvetica-Bold',
        size: size + 0.5,
        color: bulletColor,
        lineBreak: false,
      });
      const used = this.drawTextAt(item, MARGIN + 13, this.y, CONTENT_W - 13, {
        font: 'Helvetica',
        size,
        color,
        lineGap: 1.5,
      });
      this.y += used + 3;
    }
    this.y += 3;
    this.resetCursor();
  }

  drawFullWidthValueBlock(
    label: string,
    value: string,
    opts: { mono?: boolean; size?: number; bg?: string; gapAfter?: number } = {}
  ): void {
    const mono = opts.mono !== false;
    const size = opts.size ?? (mono ? 7.6 : 8);
    const font = mono ? 'Courier' : 'Helvetica';
    const innerW = CONTENT_W - 16;
    const valText = sanitizePdfText(value || 'Unavailable');
    const valH = this.measure(valText, innerW, size, font, 1.4);
    const boxH = 11 + valH + 10;

    this.ensureSpace(boxH);
    const top = this.y;
    this.doc.rect(MARGIN, top, CONTENT_W, boxH).fillAndStroke(opts.bg || PALETTE.surfaceAlt, PALETTE.borderSoft);
    this.drawTextAt(label.toUpperCase(), MARGIN + 8, top + 5, innerW, {
      font: 'Helvetica-Bold',
      size: 6.4,
      color: PALETTE.subtle,
      lineBreak: false,
    });
    this.drawTextAt(valText, MARGIN + 8, top + 14, innerW, {
      font,
      size,
      color: PALETTE.ink,
      lineGap: 1.4,
    });
    this.y = top + boxH + (opts.gapAfter ?? 5);
    this.resetCursor();
  }

  drawKeyValueTable(
    rows: Array<[string, string, boolean?]>,
    keyWidth = 148
  ): void {
    const valWidth = CONTENT_W - keyWidth - 18;
    for (let i = 0; i < rows.length; i++) {
      const [key, rawVal, mono] = rows[i];
      const val = sanitizePdfText(rawVal || 'Unavailable');
      const valFont = mono ? 'Courier' : 'Helvetica';
      const valSize = mono ? 7.5 : 8;
      const kH = this.measure(key, keyWidth - 10, 7.6, 'Helvetica-Bold', 1.2);
      const vH = this.measure(val, valWidth, valSize, valFont, 1.4);
      const rowH = Math.max(kH, vH) + 8;

      this.ensureSpace(rowH);
      const top = this.y;
      const bg = i % 2 === 0 ? PALETTE.white : PALETTE.surfaceAlt;
      this.doc.rect(MARGIN, top, CONTENT_W, rowH).fill(bg);
      this.doc
        .strokeColor(PALETTE.borderSoft)
        .lineWidth(0.5)
        .moveTo(MARGIN, top + rowH)
        .lineTo(MARGIN + CONTENT_W, top + rowH)
        .stroke();

      this.drawTextAt(key, MARGIN + 7, top + 4.5, keyWidth - 10, {
        font: 'Helvetica-Bold',
        size: 7.4,
        color: PALETTE.muted,
        lineGap: 1.2,
      });
      this.drawTextAt(val, MARGIN + keyWidth + 6, top + 4.5, valWidth, {
        font: valFont,
        size: valSize,
        color: PALETTE.ink,
        lineGap: 1.4,
      });
      this.y = top + rowH;
    }
    this.y += 6;
    this.resetCursor();
  }

  drawStatsStrip(items: Array<{ label: string; value: string | number; color?: string }>): void {
    const stripH = 38;
    this.ensureSpace(stripH + 4);
    const top = this.y;
    this.doc.rect(MARGIN, top, CONTENT_W, stripH).fillAndStroke(PALETTE.surfaceAlt, PALETTE.border);
    const colW = CONTENT_W / items.length;
    items.forEach((item, i) => {
      const cx = MARGIN + i * colW;
      if (i > 0) {
        this.doc
          .strokeColor(PALETTE.borderSoft)
          .lineWidth(0.5)
          .moveTo(cx, top + 6)
          .lineTo(cx, top + stripH - 6)
          .stroke();
      }
      this.drawTextAt(item.label.toUpperCase(), cx + 4, top + 7, colW - 8, {
        font: 'Helvetica-Bold',
        size: 5.9,
        color: PALETTE.subtle,
        align: 'center',
        lineBreak: false,
      });
      this.drawTextAt(String(item.value), cx + 4, top + 17, colW - 8, {
        font: 'Helvetica-Bold',
        size: 11,
        color: item.color || PALETTE.ink,
        align: 'center',
        lineBreak: false,
      });
    });
    this.y = top + stripH + 8;
    this.resetCursor();
  }

  drawSimpleTable(
    headers: Array<{ label: string; width: number; align?: 'left' | 'right' | 'center' }>,
    rows: Array<Array<{ text: string; color?: string; font?: 'Helvetica' | 'Helvetica-Bold' | 'Courier'; size?: number }>>
  ): void {
    let maxHdrH = 9;
    for (const h of headers) {
      const hh = this.measure(h.label.toUpperCase(), h.width - 10, 6.4, 'Helvetica-Bold', 1.1);
      if (hh > maxHdrH) maxHdrH = hh;
    }
    const hdrH = Math.max(18, maxHdrH + 9);
    this.ensureSpace(hdrH + 22);

    const drawHeader = () => {
      const top = this.y;
      this.doc.rect(MARGIN, top, CONTENT_W, hdrH).fill(PALETTE.charcoal);
      let x = MARGIN;
      for (const h of headers) {
        const hh = this.measure(h.label.toUpperCase(), h.width - 10, 6.4, 'Helvetica-Bold', 1.1);
        const ty = top + Math.max(4.5, (hdrH - hh) / 2);
        this.drawTextAt(h.label.toUpperCase(), x + 5, ty, h.width - 10, {
          font: 'Helvetica-Bold',
          size: 6.4,
          color: '#E4E4E7',
          align: h.align || 'left',
          lineGap: 1.1,
        });
        x += h.width;
      }
      this.y = top + hdrH;
    };

    drawHeader();

    for (let rIdx = 0; rIdx < rows.length; rIdx++) {
      const cells = rows[rIdx];
      let maxH = 12;
      cells.forEach((cell, cIdx) => {
        const w = headers[cIdx].width - 10;
        const h = this.measure(cell.text, w, cell.size ?? 7.2, cell.font || 'Helvetica', 1.3);
        if (h > maxH) maxH = h;
      });
      const rowH = maxH + 8;
      if (this.y + rowH > BOTTOM_LIMIT) {
        this.addPage();
        drawHeader();
      }
      const top = this.y;
      this.doc.rect(MARGIN, top, CONTENT_W, rowH).fill(rIdx % 2 === 0 ? PALETTE.white : PALETTE.surfaceAlt);
      this.doc
        .strokeColor(PALETTE.borderSoft)
        .lineWidth(0.5)
        .moveTo(MARGIN, top + rowH)
        .lineTo(MARGIN + CONTENT_W, top + rowH)
        .stroke();
      let x = MARGIN;
      cells.forEach((cell, cIdx) => {
        this.drawTextAt(cell.text, x + 5, top + 4.5, headers[cIdx].width - 10, {
          font: cell.font || 'Helvetica',
          size: cell.size ?? 7.2,
          color: cell.color || PALETTE.body,
          align: headers[cIdx].align || 'left',
          lineGap: 1.3,
        });
        x += headers[cIdx].width;
      });
      this.y = top + rowH;
    }
    this.y += 7;
    this.resetCursor();
  }

  applyRunningHeadersAndFooters(scanId: string, moduleName: string): void {
    const range = this.doc.bufferedPageRange();
    const total = range.count;
    for (let i = 0; i < total; i++) {
      this.doc.switchToPage(range.start + i);
      const pageNum = i + 1;

      if (pageNum > 1) {
        this.doc
          .strokeColor(PALETTE.borderSoft)
          .lineWidth(0.6)
          .moveTo(MARGIN, 30)
          .lineTo(MARGIN + CONTENT_W, 30)
          .stroke();
        this.doc.font('Helvetica-Bold').fontSize(6.8).fillColor(PALETTE.subtle);
        this.doc.text(sanitizePdfText(`CYBERVAULT | ${moduleName.toUpperCase()} FORENSIC REPORT`), MARGIN, 18, {
          width: 300,
          lineBreak: false,
        });
        this.doc.font('Courier').fontSize(6.8).fillColor(PALETTE.subtle);
        this.doc.text(sanitizePdfText(`SCAN ID: ${scanId}`), PAGE_W - MARGIN - 180, 18, {
          width: 180,
          align: 'right',
          lineBreak: false,
        });
      }

      const footerY = PAGE_H - 26;
      this.doc
        .strokeColor(PALETTE.borderSoft)
        .lineWidth(0.6)
        .moveTo(MARGIN, footerY - 6)
        .lineTo(MARGIN + CONTENT_W, footerY - 6)
        .stroke();
      this.doc.font('Helvetica').fontSize(6.6).fillColor(PALETTE.subtle);
      this.doc.text(
        sanitizePdfText('CyberVault Security Intelligence Platform | Evidence-based static & telemetry analysis'),
        MARGIN,
        footerY,
        { width: 390, lineBreak: false }
      );
      this.doc.font('Helvetica-Bold').fontSize(6.8).fillColor(PALETTE.muted);
      this.doc.text(`Page ${pageNum} of ${total}`, PAGE_W - MARGIN - 110, footerY, {
        width: 110,
        align: 'right',
        lineBreak: false,
      });
    }
  }
}

export function createReportDocument(title: string, subject: string): PDFKit.PDFDocument {
  return new PDFDocument({
    size: 'A4',
    margin: 0,
    bufferPages: true,
    info: {
      Title: sanitizePdfText(title),
      Author: 'CyberVault Security Intelligence Platform',
      Subject: sanitizePdfText(subject),
    },
  });
}
