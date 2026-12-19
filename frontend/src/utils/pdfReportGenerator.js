import { jsPDF } from 'jspdf';
import autoTableImport from 'jspdf-autotable';

const runAutoTable =
  typeof autoTableImport === 'function'
    ? autoTableImport
    : autoTableImport?.default;

const SENSITIVE_TYPES = new Set([
  'INDIAN_MOBILE',
  'PHONE',
  'PHONE_NUMBER',
  'EMAIL',
  'UPI_ID',
  'PAYMENT_HANDLE',
  'BANK_ACCOUNT',
  'CARD_NUMBER',
]);

const SEVERITY_COLORS = {
  CRITICAL: { rgb: [239, 68, 68], label: 'CRITICAL' },
  HIGH: { rgb: [239, 68, 68], label: 'HIGH' },
  MEDIUM: { rgb: [245, 158, 11], label: 'MEDIUM' },
  LOW: { rgb: [16, 185, 129], label: 'LOW' },
};

export function maskSensitiveEntityValue(rawType, rawValue) {
  const value = String(rawValue || '').trim();
  if (!value) return '—';

  const type = String(rawType || '').toUpperCase();
  if (!SENSITIVE_TYPES.has(type)) {
    return value;
  }

  if (type === 'CARD_NUMBER') {
    if (value.includes('*')) return value;
    const digits = value.replace(/\D/g, '');
    return digits.length >= 4 ? `****-****-****-${digits.slice(-4)}` : '****';
  }

  if (type === 'BANK_ACCOUNT') {
    const digits = value.replace(/\D/g, '');
    if (digits.length <= 4) return '****';
    return `${'*'.repeat(Math.max(4, digits.length - 4))}${digits.slice(-4)}`;
  }

  if (type === 'INDIAN_MOBILE' || type === 'PHONE' || type === 'PHONE_NUMBER') {
    const digits = value.replace(/\D/g, '');
    if (digits.length <= 4) return '****';
    const prefix = value.startsWith('+')
      ? `+${digits.slice(0, Math.min(2, digits.length - 4))}`
      : '';
    const last4 = digits.slice(-4);
    const hiddenCount = Math.max(
      3,
      digits.length - (prefix ? prefix.length - 1 : 0) - 4
    );
    return `${prefix}${'*'.repeat(hiddenCount)}${last4}`;
  }

  if (type === 'EMAIL' || type === 'UPI_ID' || type === 'PAYMENT_HANDLE') {
    const atIndex = value.indexOf('@');
    if (atIndex > 0) {
      const local = value.slice(0, atIndex);
      const domain = value.slice(atIndex + 1);
      const maskedLocal =
        local.length <= 2
          ? `${local.charAt(0)}*`
          : `${local.slice(0, 2)}${'*'.repeat(
              Math.min(5, Math.max(2, local.length - 2))
            )}`;
      return `${maskedLocal}@${domain}`;
    }
    if (value.length > 4) {
      return `${value.slice(0, 2)}***${value.slice(-1)}`;
    }
    return '***';
  }

  return value;
}

export function maskIdentifierByGuess(value) {
  const str = String(value || '').trim();
  if (!str) return '—';
  if (str.includes('@')) {
    const domainPart = str.split('@')[1] || '';
    return maskSensitiveEntityValue(
      domainPart.includes('.') ? 'EMAIL' : 'UPI_ID',
      str
    );
  }
  if (/^\+?\d[\d\s-]{6,}$/.test(str)) {
    return maskSensitiveEntityValue('PHONE', str);
  }
  return str;
}

export function formatReportDate(value) {
  if (!value) return 'Unknown date';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown date';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatProviderLabel(aiMetadata = {}) {
  if (!aiMetadata?.enriched) {
    return 'Rule-based analysis (Deterministic engine)';
  }
  return 'AI-assisted (Hybrid AI + Rules Engine)';
}

function formatReadableCode(value) {
  if (!value) return 'Unknown';
  return String(value)
    .toLowerCase()
    .split('_')
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

/**
 * Normalizes whitespace and breaks extremely long unbroken tokens (e.g. long URLs)
 * so jsPDF splitTextToSize and jspdf-autotable never overflow horizontally.
 */
function sanitizeForPdfWrap(text, maxTokenLength = 54) {
  const normalized = String(text ?? '').replace(/\r\n/g, '\n');
  let cleaned = '';
  for (let i = 0; i < normalized.length; i += 1) {
    const code = normalized.charCodeAt(i);
    if (code === 10 || (code >= 32 && code !== 127)) {
      cleaned += normalized[i];
    } else {
      cleaned += ' ';
    }
  }

  return cleaned
    .split('\n')
    .map((line) =>
      line
        .split(' ')
        .map((token) => {
          if (token.length <= maxTokenLength) return token;
          const chunks = [];
          for (let i = 0; i < token.length; i += maxTokenLength) {
            chunks.push(token.slice(i, i + maxTokenLength));
          }
          return chunks.join(' ');
        })
        .join(' ')
    )
    .join('\n');
}

export function generateInvestigationPdf(investigation) {
  if (!investigation || typeof investigation !== 'object') {
    throw new Error('Cannot generate PDF report without investigation data.');
  }

  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const marginX = 14;
  const usableWidth = pageWidth - marginX * 2;
  const bottomSafeY = pageHeight - 20;
  let y = 14;

  const invId = String(investigation.investigationId || investigation._id || 'UNKNOWN');
  const score = Math.max(0, Math.min(100, Number(investigation.threatScore) || 0));
  const severity = String(investigation.threatSeverity || 'LOW').toUpperCase();
  const sevMeta = SEVERITY_COLORS[severity] || SEVERITY_COLORS.LOW;

  const ensureSpace = (neededMm) => {
    if (y + neededMm > bottomSafeY) {
      doc.addPage();
      y = 16;
    }
  };

  const drawSectionHeading = (title, subtitle = '') => {
    ensureSpace(subtitle ? 14 : 10);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(title, marginX, y);
    y += 1.8;
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.35);
    doc.line(marginX, y, pageWidth - marginX, y);
    y += 4.2;

    if (subtitle) {
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(100, 116, 139);
      const subLines = doc.splitTextToSize(subtitle, usableWidth);
      doc.text(subLines, marginX, y);
      y += subLines.length * 3.8 + 1.5;
    }
  };

  const drawCalloutBox = (
    text,
    { fill = [248, 250, 252], border = [203, 213, 225], textRgb = [71, 85, 105], bold = false } = {}
  ) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(9);
    const wrapped = doc.splitTextToSize(sanitizeForPdfWrap(text), usableWidth - 8);
    const boxHeight = wrapped.length * 4.2 + 6;
    ensureSpace(boxHeight + 2);

    doc.setFillColor(...fill);
    doc.setDrawColor(...border);
    doc.setLineWidth(0.35);
    doc.roundedRect(marginX, y, usableWidth, boxHeight, 2, 2, 'FD');

    doc.setTextColor(...textRgb);
    doc.text(wrapped, marginX + 4, y + 4.8);
    y += boxHeight + 4;
  };

  const drawPagedTextBlock = (text, { font = 'helvetica', fontSize = 9, lineHeight = 4.2, shaded = false } = {}) => {
    doc.setFont(font, 'normal');
    doc.setFontSize(fontSize);
    const lines = doc.splitTextToSize(
      sanitizeForPdfWrap(text),
      shaded ? usableWidth - 8 : usableWidth
    );

    if (lines.length === 0) return;

    let idx = 0;
    while (idx < lines.length) {
      const availableMm = bottomSafeY - y - (shaded ? 8 : 2);
      const maxLinesHere = Math.floor(availableMm / lineHeight);
      if (maxLinesHere <= 0) {
        doc.addPage();
        y = 16;
        continue;
      }

      const slice = lines.slice(idx, idx + maxLinesHere);
      const blockHeight = slice.length * lineHeight + (shaded ? 6 : 0);

      if (shaded) {
        doc.setFillColor(248, 250, 252);
        doc.setDrawColor(203, 213, 225);
        doc.setLineWidth(0.35);
        doc.roundedRect(marginX, y, usableWidth, blockHeight, 2, 2, 'FD');
        doc.setTextColor(30, 41, 59);
        doc.text(slice, marginX + 4, y + 4.6);
      } else {
        doc.setTextColor(30, 41, 59);
        doc.text(slice, marginX, y + 3.2);
      }

      y += blockHeight + 3;
      idx += slice.length;

      if (idx < lines.length) {
        doc.addPage();
        y = 16;
      }
    }
  };

  // 1. ScamLens AI Branding Header
  doc.setFillColor(9, 14, 31);
  doc.rect(0, 0, pageWidth, 27, 'F');
  doc.setFillColor(59, 130, 246);
  doc.rect(0, 25.5, pageWidth * 0.6, 1.5, 'F');
  doc.setFillColor(139, 92, 246);
  doc.rect(pageWidth * 0.6, 25.5, pageWidth * 0.4, 1.5, 'F');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(255, 255, 255);
  doc.text('ScamLens AI', marginX, 11.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(148, 163, 184);
  doc.text('Threat Intelligence & Forensic Investigation Report', marginX, 17.5);

  doc.setFont('courier', 'bold');
  doc.setFontSize(10);
  doc.setTextColor(96, 165, 250);
  doc.text(invId, pageWidth - marginX, 11.5, { align: 'right' });

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(203, 213, 225);
  doc.text(`Generated: ${formatReportDate(new Date())}`, pageWidth - marginX, 17.5, {
    align: 'right',
  });

  y = 34;

  // 2. Case Overview & Threat Score Card
  const metaBoxHeight = 32;
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(203, 213, 225);
  doc.setLineWidth(0.35);
  doc.roundedRect(marginX, y, usableWidth, metaBoxHeight, 2, 2, 'FD');

  // Left metadata column
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(100, 116, 139);
  doc.text('INVESTIGATION ID', marginX + 4, y + 6);
  doc.text('ANALYZED DATE', marginX + 4, y + 15);
  doc.text('SOURCE', marginX + 4, y + 24);

  doc.setFont('courier', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(15, 23, 42);
  doc.text(invId, marginX + 38, y + 6);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.text(formatReportDate(investigation.createdAt), marginX + 38, y + 15);
  doc.text(
    `${investigation.communicationSource || 'OTHER'}  •  Category: ${formatReadableCode(
      investigation.riskCategory || 'BENIGN'
    )}`,
    marginX + 38,
    y + 24
  );

  // Right Threat Score & Severity indicator
  const scoreColX = marginX + 122;
  doc.setDrawColor(226, 232, 240);
  doc.line(scoreColX - 4, y + 4, scoreColX - 4, y + metaBoxHeight - 4);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(100, 116, 139);
  doc.text('THREAT SCORE', scoreColX, y + 6);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.setTextColor(...sevMeta.rgb);
  doc.text(`${score}`, scoreColX, y + 15);
  doc.setFontSize(9);
  doc.setTextColor(100, 116, 139);
  doc.text('/ 100', scoreColX + doc.getTextWidth(`${score}`) + 7, y + 15);

  // Colored severity pill
  const pillW = 28;
  const pillX = pageWidth - marginX - pillW - 4;
  doc.setFillColor(...sevMeta.rgb);
  doc.roundedRect(pillX, y + 8.5, pillW, 6.5, 1.5, 1.5, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(255, 255, 255);
  doc.text(sevMeta.label, pillX + pillW / 2, y + 13, { align: 'center' });

  // Score meter bar
  const barW = usableWidth - (scoreColX - marginX) - 4;
  doc.setFillColor(226, 232, 240);
  doc.roundedRect(scoreColX, y + 21, barW, 3.2, 1.5, 1.5, 'F');
  if (score > 0) {
    doc.setFillColor(...sevMeta.rgb);
    doc.roundedRect(
      scoreColX,
      y + 21,
      Math.max(2.5, (barW * score) / 100),
      3.2,
      1.5,
      1.5,
      'F'
    );
  }

  y += metaBoxHeight + 7;

  // 3. Original Message (wrapped, plain inert text)
  drawSectionHeading(
    'Original Submitted Communication',
    'Rendered strictly as plain inert text; URLs and domains are never active links.'
  );
  drawPagedTextBlock(
    investigation.originalMessage || 'No message content recorded.',
    { font: 'courier', fontSize: 8.5, lineHeight: 4.1, shaded: true }
  );

  // 4. AI / Rule-Based Summary & Assessment
  drawSectionHeading(
    'Investigation Summary & Assessment',
    `Engine: ${formatProviderLabel(investigation.aiMetadata)}`
  );
  drawPagedTextBlock(
    investigation.investigationSummary ||
      investigation.explanation ||
      'No investigation summary available.',
    { font: 'helvetica', fontSize: 9.5, lineHeight: 4.5, shaded: false }
  );

  const aiAssessment = investigation.scoringExplanation?.aiAssessment;
  if (aiAssessment && typeof aiAssessment === 'object') {
    const confidencePct =
      Number.isFinite(Number(aiAssessment.confidence))
        ? `${Math.round(
            (Number(aiAssessment.confidence) <= 1
              ? Number(aiAssessment.confidence) * 100
              : Number(aiAssessment.confidence))
          )}%`
        : '—';
    const tactics = Array.isArray(aiAssessment.tactics) && aiAssessment.tactics.length > 0
      ? aiAssessment.tactics.join(', ')
      : 'None listed';
    const scoreCompare = aiAssessment.scoreRaisedByAi
      ? `AI raised the score from ${aiAssessment.ruleScore ?? '—'} to ${
          aiAssessment.finalScore ?? aiAssessment.aiScore ?? '—'
        }.`
      : 'AI agreed with the rule-based score.';

    runAutoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX, top: 16, bottom: 20 },
      theme: 'grid',
      styles: { fontSize: 8.5, cellPadding: 2.5, overflow: 'linebreak', textColor: [30, 41, 59] },
      headStyles: { fillColor: [91, 33, 182], textColor: [255, 255, 255], fontStyle: 'bold' },
      head: [['AI Scam Type', 'AI Confidence', 'Rule vs AI Score', 'Identified Tactics']],
      body: [
        [
          formatReadableCode(aiAssessment.scamType),
          confidencePct,
          `Rule: ${aiAssessment.ruleScore ?? '—'} / AI: ${aiAssessment.aiScore ?? '—'}\n${scoreCompare}`,
          sanitizeForPdfWrap(tactics),
        ],
      ],
      columnStyles: {
        0: { cellWidth: 34 },
        1: { cellWidth: 24 },
        2: { cellWidth: 52 },
        3: { cellWidth: 72 },
      },
    });
    y = (doc.lastAutoTable?.finalY || y) + 7;
  }

  // 5. Extracted Identifiers Table (sensitive values masked)
  const entities = Array.isArray(investigation.extractedEntities)
    ? investigation.extractedEntities
    : [];
  drawSectionHeading(
    `Extracted Digital Identifiers (${entities.length})`,
    'Sensitive identifiers (phone numbers, emails, UPI IDs, bank accounts, cards) are masked. URLs appear as plain text.'
  );

  if (entities.length === 0) {
    drawCalloutBox('No extracted identifiers were detected in this communication.');
  } else {
    runAutoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX, top: 16, bottom: 20 },
      theme: 'striped',
      showHead: 'everyPage',
      styles: { fontSize: 8, cellPadding: 2.3, overflow: 'linebreak', textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255], fontStyle: 'bold' },
      head: [['Type', 'Value (Masked / Inert)', 'Detection Method', 'Confidence']],
      body: entities.map((ent) => [
        formatReadableCode(ent.entityType),
        sanitizeForPdfWrap(
          maskSensitiveEntityValue(
            ent.entityType,
            ent.normalizedValue || ent.originalValue
          ),
          42
        ),
        sanitizeForPdfWrap(formatReadableCode(ent.detectionMethod || 'Rule'), 32),
        `${Math.round(Number(ent.confidence) || 0)}%`,
      ]),
      columnStyles: {
        0: { cellWidth: 32 },
        1: { cellWidth: 76, font: 'courier' },
        2: { cellWidth: 52 },
        3: { cellWidth: 22, halign: 'right' },
      },
    });
    y = (doc.lastAutoTable?.finalY || y) + 7;
  }

  // 6. Detected Threat Indicators Table
  const indicators = Array.isArray(investigation.detectedIndicators)
    ? investigation.detectedIndicators
    : [];
  drawSectionHeading(`Detected Threat Indicators (${indicators.length})`);

  if (indicators.length === 0) {
    drawCalloutBox(
      'No threat indicators were triggered by the deterministic rule engine.'
    );
  } else {
    runAutoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX, top: 16, bottom: 20 },
      theme: 'striped',
      showHead: 'everyPage',
      styles: { fontSize: 8, cellPadding: 2.3, overflow: 'linebreak', textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255], fontStyle: 'bold' },
      head: [['Indicator', 'Severity', 'Pts', 'Evidence (Inert)', 'Explanation']],
      body: indicators.map((ind) => {
        const evidence =
          ind.evidencePhrase ||
          ind.evidence ||
          (Array.isArray(ind.evidenceItems) ? ind.evidenceItems.join(', ') : '') ||
          '—';
        return [
          sanitizeForPdfWrap(ind.indicatorName || ind.label || ind.code || 'Indicator', 28),
          String(ind.severityContribution || ind.severity || 'LOW').toUpperCase(),
          `+${Number(ind.pointsAssigned ?? ind.weight ?? 0)}`,
          sanitizeForPdfWrap(evidence, 32),
          sanitizeForPdfWrap(ind.description || '—', 40),
        ];
      }),
      columnStyles: {
        0: { cellWidth: 36, fontStyle: 'bold' },
        1: { cellWidth: 20 },
        2: { cellWidth: 14, halign: 'right' },
        3: { cellWidth: 46, font: 'courier' },
        4: { cellWidth: 66 },
      },
    });
    y = (doc.lastAutoTable?.finalY || y) + 7;
  }

  // 7. Historical Incident Correlation
  const matches = Array.isArray(investigation.historicalMatches)
    ? investigation.historicalMatches
    : [];
  drawSectionHeading(`Historical Incident Correlation (${matches.length})`);

  if (matches.length === 0) {
    drawCalloutBox('No historical incident matches found in the demonstration database.');
  } else {
    if (matches.some((m) => m.isDemoData)) {
      drawCalloutBox(
        'Demonstration Data Disclaimer: Historical incidents labeled "Demonstration Data" are fictional scam scenarios seeded in the database for correlation testing.',
        {
          fill: [255, 251, 235],
          border: [245, 158, 11],
          textRgb: [146, 64, 14],
          bold: true,
        }
      );
    }

    runAutoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX, top: 16, bottom: 20 },
      theme: 'striped',
      showHead: 'everyPage',
      styles: { fontSize: 8, cellPadding: 2.3, overflow: 'linebreak', textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255], fontStyle: 'bold' },
      head: [['Incident ID', 'Title & Category', 'Similarity', 'Matched Identifiers (Masked)', 'Source']],
      body: matches.map((m) => {
        const maskedMatched = (m.matchedIdentifiers || [])
          .map((val) => maskIdentifierByGuess(val))
          .join(', ');
        return [
          m.incidentId || '—',
          sanitizeForPdfWrap(
            `${m.incidentTitle || '—'}\n(${formatReadableCode(m.scamCategory)})`,
            36
          ),
          `${Math.round(Number(m.similarityScore) || 0)}%`,
          sanitizeForPdfWrap(maskedMatched || '—', 34),
          m.isDemoData ? 'Demonstration Data' : 'Recorded Incident',
        ];
      }),
      columnStyles: {
        0: { cellWidth: 28, font: 'courier' },
        1: { cellWidth: 56 },
        2: { cellWidth: 20, halign: 'right' },
        3: { cellWidth: 48, font: 'courier' },
        4: { cellWidth: 30 },
      },
    });
    y = (doc.lastAutoTable?.finalY || y) + 7;
  }

  // 8. Safety Recommendations
  const recommendations = Array.isArray(investigation.recommendations)
    ? investigation.recommendations.filter(Boolean)
    : [];
  drawSectionHeading(`Recommended Safety Actions (${recommendations.length})`);

  if (recommendations.length === 0) {
    drawCalloutBox('Verify unexpected messages through official channels before acting.');
  } else {
    recommendations.forEach((rec, index) => {
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9);
      const lines = doc.splitTextToSize(
        `${index + 1}. ${sanitizeForPdfWrap(rec)}`,
        usableWidth - 4
      );
      ensureSpace(lines.length * 4.2 + 2.5);
      doc.setTextColor(30, 41, 59);
      doc.text(lines, marginX + 2, y + 3);
      y += lines.length * 4.2 + 2;
    });
    y += 3;
  }

  // 9. Required Heuristic Disclaimer
  drawCalloutBox(
    'Disclaimer: Heuristic score, not a validated fraud probability. AI interpretation and automated indicators should be verified independently before taking action.',
    {
      fill: [241, 245, 249],
      border: [148, 163, 184],
      textRgb: [51, 65, 85],
      bold: true,
    }
  );

  // 10. Footer with page numbers across all pages
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p += 1) {
    doc.setPage(p);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.3);
    doc.line(marginX, pageHeight - 14, pageWidth - marginX, pageHeight - 14);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `ScamLens AI Forensic Report • ${invId} • Heuristic score, not a validated fraud probability.`,
      marginX,
      pageHeight - 9
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - marginX, pageHeight - 9, {
      align: 'right',
    });
  }

  const safeFileId = invId.replace(/[^A-Za-z0-9_-]/g, '_');
  const filename = `ScamLens-Report-${safeFileId}.pdf`;
  return { doc, filename };
}

export function downloadInvestigationPdf(investigation) {
  const { doc, filename } = generateInvestigationPdf(investigation);
  doc.save(filename);
  return filename;
}
