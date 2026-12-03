import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import type { InvestigationRecord } from '../types/phishguard.ts';

function verdictRgb(verdict: string): [number, number, number] {
  switch (verdict) {
    case 'CONFIRMED PHISHING MATCH':
    case 'KNOWN MALWARE URL':
      return [185, 28, 28]; // crimson-700
    case 'HIGH-RISK / STRONGLY SUSPICIOUS':
      return [220, 38, 38]; // red-600
    case 'SUSPICIOUS':
      return [217, 119, 6]; // amber-600
    case 'LOW OBSERVED RISK':
      return [22, 163, 74]; // green-600
    default:
      return [71, 85, 105]; // slate-600
  }
}

export function generateForensicPdfReport(inv: InvestigationRecord): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 16;
  const contentWidth = pageWidth - margin * 2;
  const [vr, vg, vb] = verdictRgb(inv.finalAssessment.verdict);

  // ==================== COVER PAGE ====================
  doc.setFillColor(15, 23, 42); // slate-900
  doc.rect(0, 0, pageWidth, 86, 'F');

  doc.setTextColor(56, 189, 248); // sky-400
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('PHISHGUARD AI 2.0  ·  FORENSIC THREAT INTELLIGENCE REPORT', margin, 24);

  doc.setTextColor(248, 250, 252);
  doc.setFontSize(24);
  doc.text('URL Security & Phishing Investigation', margin, 40);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10.5);
  doc.setTextColor(203, 213, 225);
  doc.text(`Investigation ID: ${inv.id}`, margin, 56);
  doc.text(`Report Generated: ${new Date().toISOString()}`, margin, 63);
  doc.text(`Report Status: ${inv.report.status}${inv.report.approvedAt ? ` (Approved ${inv.report.approvedAt.slice(0, 10)})` : ''}`, margin, 70);

  // Submitted URL Box
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(203, 213, 225);
  doc.roundedRect(margin, 98, contentWidth, 34, 2, 2, 'FD');
  doc.setTextColor(71, 85, 105);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.text('SUBMITTED TARGET URL', margin + 5, 106);
  doc.setTextColor(15, 23, 42);
  doc.setFont('courier', 'normal');
  doc.setFontSize(10);
  const urlLines = doc.splitTextToSize(inv.submittedUrl, contentWidth - 10);
  doc.text(urlLines.slice(0, 2), margin + 5, 114);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(71, 85, 105);
  doc.text(`Analyzed Domain: ${inv.analyzedDomain}`, margin + 5, 127);

  // Executive Verdict Summary Box
  doc.setFillColor(vr, vg, vb);
  doc.roundedRect(margin, 142, contentWidth, 32, 2, 2, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.text('FINAL SECURITY VERDICT', margin + 6, 151);
  doc.setFontSize(16);
  doc.text(inv.finalAssessment.verdict, margin + 6, 161);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.text(
    `Risk Score: ${inv.riskAssessment.score}/100 (${inv.riskAssessment.classification})   ·   Analysis Confidence: ${inv.riskAssessment.confidence}`,
    margin + 6,
    169
  );

  // Cover Metrics Grid
  autoTable(doc, {
    startY: 186,
    margin: { left: margin, right: margin },
    theme: 'grid',
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 9 },
    bodyStyles: { fontSize: 9, textColor: [15, 23, 42] },
    head: [['Coverage Metric', 'Observed Value', 'Forensic Interpretation']],
    body: [
      [
        'Threat Intel Sources Queried',
        `${inv.riskAssessment.sourceCoverage.queriedSuccessfully} / ${inv.riskAssessment.sourceCoverage.totalProviders}`,
        `${inv.riskAssessment.sourceCoverage.configuredProviders} configured · ${inv.riskAssessment.sourceCoverage.reportingMatches} reporting threat match(es)`,
      ],
      [
        'Technical Detection Layers',
        `${inv.riskAssessment.sourceCoverage.technicalLayersCompleted} / ${inv.riskAssessment.sourceCoverage.totalTechnicalLayers}`,
        'URL Structure, Domain/DNS/TLS, Behaviour, TI Correlation, Heuristics',
      ],
      [
        'Evidence Strength',
        inv.riskAssessment.evidenceStrength,
        inv.riskAssessment.corroborationLevel,
      ],
      [
        'Documented Indicators',
        `${inv.indicators.length} total`,
        `${inv.riskAssessment.supportingEvidence.length} supporting · ${inv.riskAssessment.contradictoryEvidence.length} contradictory`,
      ],
    ],
  });

  doc.setFont('helvetica', 'italic');
  doc.setFontSize(8.5);
  doc.setTextColor(100, 116, 139);
  doc.text(
    'Confidential Forensic Report — Findings reflect technical observations at the timestamp above and are not a legal determination.',
    margin,
    pageHeight - 20
  );

  // ==================== PAGE 2: TECHNICAL ANALYSIS ====================
  doc.addPage();
  let y = 22;

  const sectionHeading = (title: string) => {
    if (y > pageHeight - 40) {
      doc.addPage();
      y = 22;
    }
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13);
    doc.setTextColor(15, 23, 42);
    doc.text(title, margin, y);
    y += 2;
    doc.setDrawColor(203, 213, 225);
    doc.line(margin, y, pageWidth - margin, y);
    y += 6;
  };

  sectionHeading('1. Technical Analysis — URL, Domain, DNS, TLS & Redirects');

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    headStyles: { fillColor: [30, 41, 59], fontSize: 8.5 },
    bodyStyles: { fontSize: 8.5 },
    head: [['Attribute', 'Observed Value']],
    body: [
      ['Normalized URL', inv.normalizedUrl],
      ['Scheme / Hostname / Registrable Domain', `${inv.urlStructure.scheme} · ${inv.urlStructure.hostname} · ${inv.urlStructure.registrableDomain}`],
      ['URL Length / Subdomains / Encoding', `${inv.urlStructure.urlLength} chars · ${inv.urlStructure.subdomainCount} subdomain(s) · ${inv.urlStructure.percentEncodingCount} encoded tokens`],
      ['IP-Literal / Punycode / Homograph', `IP: ${inv.urlStructure.isIpLiteral ? 'Yes' : 'No'} · Punycode: ${inv.urlStructure.hasPunycode ? 'Yes' : 'No'} · Homograph: ${inv.urlStructure.hasUnicodeHomograph ? 'Yes' : 'No'}`],
      ['Public IP(s) / DNS Records', inv.domainAnalysis.publicIps.join(', ') || (inv.domainAnalysis.dnsError ?? 'None resolved')],
      ['SPF / DMARC DNS Hygiene', `SPF: ${inv.domainAnalysis.hasSpf ? 'Present' : 'Absent'} · DMARC: ${inv.domainAnalysis.hasDmarc ? 'Present' : 'Absent'}`],
      ['Domain Registration Date (RDAP)', inv.domainAnalysis.rdapAvailable ? `${inv.domainAnalysis.domainRegisteredAt ?? 'N/A'} (${inv.domainAnalysis.domainAgeDays ?? '?'} days) · Registrar: ${inv.domainAnalysis.registrar ?? 'N/A'}` : (inv.domainAnalysis.rdapError ?? 'Unavailable')],
      ['TLS Certificate Issuance (Distinct from RDAP)', inv.domainAnalysis.tlsInspected ? `Valid: ${inv.domainAnalysis.tlsValid ? 'Yes' : 'No'} · Issuer: ${inv.domainAnalysis.tlsIssuer ?? 'N/A'} · Issued: ${inv.domainAnalysis.tlsValidFrom ?? 'N/A'}` : (inv.domainAnalysis.tlsError ?? 'Not inspected')],
      ['Redirect & Behaviour Inspection', inv.websiteBehaviour.inspected ? `HTTP ${inv.websiteBehaviour.httpStatus ?? '?'} · ${inv.websiteBehaviour.redirectChain.length} hop(s) · Final: ${inv.websiteBehaviour.finalDomain ?? 'N/A'} · Password Form: ${inv.websiteBehaviour.hasPasswordInput ? 'Yes' : 'No'}` : (inv.websiteBehaviour.skippedReason ?? 'Not run')],
    ],
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 10;

  sectionHeading('2. Threat Intelligence Provider Results');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    headStyles: { fillColor: [30, 41, 59], fontSize: 8.5 },
    bodyStyles: { fontSize: 8 },
    head: [['Provider', 'Status', 'Matches', 'Latency', 'Observed Result']],
    body: inv.intelligenceResults
      .filter((r) => r.status !== 'NOT CONFIGURED')
      .map((r) => [
        r.providerName,
        r.status,
        String(r.threatMatches),
        r.responseTimeMs !== null ? `${r.responseTimeMs} ms` : '—',
        r.summary,
      ]),
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 10;

  // Detection Layer Contribution Chart drawn directly onto PDF
  if (y > pageHeight - 60) {
    doc.addPage();
    y = 22;
  }
  sectionHeading('3. Detection Engine Layer Contributions (Score Breakdown)');

  const maxAbs = Math.max(
    20,
    ...inv.riskAssessment.layerContributions.map((l) => Math.abs(l.points))
  );
  for (const lc of inv.riskAssessment.layerContributions) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(30, 41, 59);
    doc.text(lc.layer, margin, y + 4);

    const barX = margin + 52;
    const barMaxW = contentWidth - 78;
    doc.setFillColor(241, 245, 249);
    doc.rect(barX, y, barMaxW, 5.5, 'F');

    const w = Math.max(2, (Math.abs(lc.points) / maxAbs) * barMaxW);
    if (lc.points > 0) doc.setFillColor(220, 38, 38);
    else if (lc.points < 0) doc.setFillColor(22, 163, 74);
    else doc.setFillColor(148, 163, 184);
    if (lc.points !== 0) {
      doc.rect(barX, y, w, 5.5, 'F');
    }

    doc.setFont('courier', 'bold');
    doc.text(`${lc.points > 0 ? '+' : ''}${lc.points} pts`, pageWidth - margin - 20, y + 4);
    y += 9;
  }

  // ==================== EVIDENCE ANALYSIS ====================
  y += 4;
  sectionHeading('4. Evidence Analysis & Technical Indicators');
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    headStyles: { fillColor: [30, 41, 59], fontSize: 8 },
    bodyStyles: { fontSize: 7.5 },
    head: [['ID', 'Layer', 'Severity', 'Weight', 'Source', 'Finding & Rationale']],
    body: inv.indicators.map((ind) => [
      ind.id,
      ind.layer,
      ind.severity.toUpperCase(),
      `${ind.weightApplied > 0 ? '+' : ''}${ind.weightApplied}${ind.deduplicated ? ' (dedup)' : ''}`,
      ind.source,
      `${ind.title}: ${ind.description}`,
    ]),
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 10;

  // ==================== INVESTIGATOR SECTION ====================
  sectionHeading('5. Investigator Hypotheses, Remarks & Guidance');

  if (inv.hypotheses.length > 0) {
    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], fontSize: 8.5 },
      bodyStyles: { fontSize: 8 },
      head: [['Hypothesis', 'Evaluation', 'Supporting IDs', 'Guidance']],
      body: inv.hypotheses.map((h) => [
        h.hypothesisText,
        h.evaluation,
        h.supportingIndicatorIds.join(', ') || 'None',
        h.guidance.join(' '),
      ]),
    });
    y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 8;
  } else {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text('No custom investigator hypotheses were recorded for this case.', margin, y);
    y += 8;
  }

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(15, 23, 42);
  doc.text('Investigator Remarks:', margin, y);
  y += 5;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  const remarksLines = doc.splitTextToSize(
    inv.report.investigatorRemarks || 'No additional investigator remarks recorded.',
    contentWidth
  );
  doc.text(remarksLines, margin, y);
  y += remarksLines.length * 4.5 + 6;

  // ==================== FINAL ASSESSMENT ====================
  sectionHeading('6. Final Security Assessment, Conclusion & Limitations');
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.2);
  doc.setTextColor(15, 23, 42);
  const narrativeLines = doc.splitTextToSize(inv.finalAssessment.conclusionNarrative, contentWidth);
  for (const line of narrativeLines) {
    if (y > pageHeight - 20) {
      doc.addPage();
      y = 22;
    }
    doc.text(line, margin, y);
    y += 4.5;
  }

  y += 5;
  if (y > pageHeight - 40) {
    doc.addPage();
    y = 22;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.text('Recommended Additional Checks & Next Steps:', margin, y);
  y += 5;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  for (const step of inv.finalAssessment.recommendedNextSteps) {
    const wrapped = doc.splitTextToSize(`• ${step}`, contentWidth);
    doc.text(wrapped, margin, y);
    y += wrapped.length * 4.2 + 1;
  }

  y += 4;
  if (y > pageHeight - 35) {
    doc.addPage();
    y = 22;
  }
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.text('Analytical Limitations:', margin, y);
  y += 5;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(71, 85, 105);
  for (const lim of inv.finalAssessment.limitations) {
    const wrapped = doc.splitTextToSize(`• ${lim}`, contentWidth);
    doc.text(wrapped, margin, y);
    y += wrapped.length * 4.2 + 1;
  }

  // Add running headers & page numbers to pages 2..N
  const totalPages = doc.getNumberOfPages();
  for (let i = 2; i <= totalPages; i++) {
    doc.setPage(i);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(`PhishGuard AI 2.0  ·  ${inv.id}  ·  ${inv.analyzedDomain}`, margin, 12);
    doc.text(`Page ${i} of ${totalPages}`, pageWidth - margin - 20, pageHeight - 10);
  }

  doc.save(`PhishGuard-Report-${inv.id}.pdf`);
}
