import crypto from 'node:crypto';
import type {
  DomainAnalysis,
  FinalAssessment,
  IntelligenceResult,
  InvestigationHint,
  InvestigationRecord,
  InvestigationReport,
  InvestigationSummary,
  InvestigatorHypothesis,
  RiskAssessment,
  TechnicalIndicator,
  UrlStructureAnalysis,
  ValidationCaseResult,
  ValidationSuiteSummary,
  WebsiteBehaviourAnalysis,
} from '../src/types/phishguard.ts';
import { db, logAuditEvent } from './db.ts';
import {
  analyzeDomainAndInfra,
  analyzeUrlStructure,
  buildIndicatorsAndScore,
  inspectWebsiteBehaviour,
} from './detectionEngine.ts';
import {
  buildFinalAssessment,
  evaluateInvestigatorHypothesis,
  generateInvestigationHints,
} from './hypothesisEngine.ts';
import { queryAllThreatIntel } from './threatIntel.ts';

export interface RunInvestigationInput {
  url: string;
  liveBehaviourInspection?: boolean;
  allowVirusTotalSubmission?: boolean;
  fixtureMode?: boolean;
  skipExternalIntel?: boolean;
  initialHypothesis?: string;
  userId?: string | null;
  actor?: string;
  overrideIntelResults?: IntelligenceResult[];
}

export async function runInvestigation(input: RunInvestigationInput): Promise<InvestigationRecord> {
  const investigationId = `INV-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  const createdAt = new Date().toISOString();
  const fixtureMode = Boolean(input.fixtureMode);
  const liveBehaviourInspection = Boolean(input.liveBehaviourInspection) && !fixtureMode;
  const allowVirusTotalSubmission = Boolean(input.allowVirusTotalSubmission) && !fixtureMode;

  const urlStructure = analyzeUrlStructure(input.url);
  const domainAnalysis = await analyzeDomainAndInfra(urlStructure, fixtureMode);
  const websiteBehaviour = await inspectWebsiteBehaviour(
    urlStructure,
    liveBehaviourInspection,
    fixtureMode
  );

  let intelligenceResults: IntelligenceResult[];
  if (input.overrideIntelResults) {
    intelligenceResults = input.overrideIntelResults;
  } else if (!urlStructure.valid) {
    intelligenceResults = await queryAllThreatIntel({
      url: input.url,
      domain: '',
      isIpLiteral: false,
      publicIps: [],
      allowVirusTotalSubmission: false,
      hasSensitiveParams: false,
      skipExternal: true,
    });
  } else {
    intelligenceResults = await queryAllThreatIntel({
      url: urlStructure.normalizedUrl,
      domain: urlStructure.registrableDomain || urlStructure.hostname,
      hostname: urlStructure.hostname,
      isIpLiteral: urlStructure.isIpLiteral,
      publicIps: domainAnalysis.publicIps,
      allowVirusTotalSubmission,
      hasSensitiveParams: urlStructure.hasSensitiveQueryParams,
      skipExternal: Boolean(input.skipExternalIntel),
    });
  }

  const { indicators, riskAssessment } = buildIndicatorsAndScore({
    urlInfo: urlStructure,
    domainAnalysis,
    websiteBehaviour,
    intelResults: intelligenceResults,
  });

  const hypotheses: InvestigatorHypothesis[] = [];
  if (input.initialHypothesis && input.initialHypothesis.trim().length > 0) {
    hypotheses.push(
      evaluateInvestigatorHypothesis({
        investigationId,
        hypothesisText: input.initialHypothesis.trim(),
        urlInfo: urlStructure,
        domainAnalysis,
        websiteBehaviour,
        intelResults: intelligenceResults,
        indicators,
        riskAssessment,
      })
    );
  }

  const hints = generateInvestigationHints({
    urlInfo: urlStructure,
    domainAnalysis,
    websiteBehaviour,
    intelResults: intelligenceResults,
    indicators,
  });

  const finalAssessment = buildFinalAssessment({
    investigationId,
    urlInfo: urlStructure,
    domainAnalysis,
    intelResults: intelligenceResults,
    indicators,
    riskAssessment,
    hypotheses,
    hints,
  });

  const completedAt = new Date().toISOString();
  finalAssessment.completedAt = completedAt;

  const report: InvestigationReport = {
    id: `RPT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
    investigationId,
    status: 'Draft',
    investigatorRemarks: '',
    approvedBy: null,
    approvedAt: null,
    generatedAt: completedAt,
  };

  const scanOptions = {
    liveBehaviourInspection,
    allowVirusTotalSubmission,
    fixtureMode,
  };

  const analyzedDomain = urlStructure.registrableDomain || urlStructure.hostname || '(invalid)';

  // Persist into all investigation tables atomically
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`
      INSERT INTO investigations (
        id, user_id, submitted_url, normalized_url, analyzed_domain,
        scan_options_json, url_structure_json, domain_analysis_json,
        website_behaviour_json, final_assessment_json, created_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      investigationId,
      input.userId ?? null,
      input.url,
      urlStructure.normalizedUrl,
      analyzedDomain,
      JSON.stringify(scanOptions),
      JSON.stringify(urlStructure),
      JSON.stringify(domainAnalysis),
      JSON.stringify(websiteBehaviour),
      JSON.stringify(finalAssessment),
      createdAt,
      completedAt
    );

    db.prepare(`
      INSERT INTO scanned_urls (
        id, investigation_id, submitted_url, normalized_url, scheme,
        hostname, registrable_domain, is_ip_literal, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      `URL-${crypto.randomUUID().slice(0, 8)}`,
      investigationId,
      input.url,
      urlStructure.normalizedUrl,
      urlStructure.scheme,
      urlStructure.hostname,
      urlStructure.registrableDomain,
      urlStructure.isIpLiteral ? 1 : 0,
      createdAt
    );

    const insertIntel = db.prepare(`
      INSERT INTO intelligence_results (
        id, investigation_id, provider_id, status, verdict, threat_matches,
        response_time_ms, summary, details_json, error_message, queried_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const r of intelligenceResults) {
      insertIntel.run(
        `TI-${crypto.randomUUID().slice(0, 8)}`,
        investigationId,
        r.providerId,
        r.status,
        r.verdict,
        r.threatMatches,
        r.responseTimeMs,
        r.summary,
        JSON.stringify(r.details),
        r.error ?? null,
        r.queriedAt
      );
    }

    const insertInd = db.prepare(`
      INSERT INTO technical_indicators (
        id, investigation_id, layer, code, title, description, severity,
        category, raw_weight, weight_applied, deduplicated, source, observed_at, metadata_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const ind of indicators) {
      insertInd.run(
        `${investigationId}:${ind.id}`,
        investigationId,
        ind.layer,
        ind.code,
        ind.title,
        ind.description,
        ind.severity,
        ind.category,
        ind.rawWeight,
        ind.weightApplied,
        ind.deduplicated ? 1 : 0,
        ind.source,
        ind.observedAt,
        ind.metadata ? JSON.stringify(ind.metadata) : null
      );
    }

    db.prepare(`
      INSERT INTO risk_assessments (
        investigation_id, score, classification, confidence, assessment_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      investigationId,
      riskAssessment.score,
      riskAssessment.classification,
      riskAssessment.confidence,
      JSON.stringify(riskAssessment),
      completedAt
    );

    const insertHyp = db.prepare(`
      INSERT INTO investigator_hypotheses (
        id, investigation_id, hypothesis_text, evaluation, supporting_ids_json,
        contradictory_ids_json, missing_evidence_json, guidance_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const h of hypotheses) {
      insertHyp.run(
        h.id,
        investigationId,
        h.hypothesisText,
        h.evaluation,
        JSON.stringify(h.supportingIndicatorIds),
        JSON.stringify(h.contradictoryIndicatorIds),
        JSON.stringify(h.missingEvidence),
        JSON.stringify(h.guidance),
        h.createdAt
      );
    }

    const insertHint = db.prepare(`
      INSERT INTO investigation_hints (
        id, investigation_id, category, title, priority, rationale, next_steps_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const hint of hints) {
      insertHint.run(
        `${investigationId}:${hint.id}`,
        investigationId,
        hint.category,
        hint.title,
        hint.priority,
        hint.rationale,
        JSON.stringify(hint.nextSteps)
      );
    }

    db.prepare(`
      INSERT INTO reports (
        id, investigation_id, status, investigator_remarks, approved_by, approved_at, generated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      report.id,
      investigationId,
      report.status,
      report.investigatorRemarks,
      report.approvedBy,
      report.approvedAt,
      report.generatedAt
    );

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  logAuditEvent(input.actor ?? 'investigator', 'INVESTIGATION_COMPLETED', 'investigation', investigationId, {
    verdict: finalAssessment.verdict,
    score: riskAssessment.score,
  });

  return {
    id: investigationId,
    submittedUrl: input.url,
    normalizedUrl: urlStructure.normalizedUrl,
    analyzedDomain,
    createdAt,
    completedAt,
    scanOptions,
    urlStructure,
    domainAnalysis,
    websiteBehaviour,
    intelligenceResults,
    indicators,
    riskAssessment,
    hypotheses,
    hints,
    finalAssessment,
    report,
  };
}

export function getInvestigationById(id: string): InvestigationRecord | null {
  const row = db
    .prepare('SELECT * FROM investigations WHERE id = ?')
    .get(id) as
    | {
        id: string;
        submitted_url: string;
        normalized_url: string;
        analyzed_domain: string;
        scan_options_json: string;
        url_structure_json: string;
        domain_analysis_json: string;
        website_behaviour_json: string;
        final_assessment_json: string;
        created_at: string;
        completed_at: string;
      }
    | undefined;

  if (!row) return null;

  const intelRows = db
    .prepare(`
      SELECT r.provider_id, p.name AS provider_name, p.role_description,
             r.status, r.verdict, r.threat_matches, r.response_time_ms,
             r.summary, r.details_json, r.error_message, r.queried_at
      FROM intelligence_results r
      JOIN threat_intelligence_providers p ON p.id = r.provider_id
      WHERE r.investigation_id = ?
    `)
    .all(id) as Array<{
      provider_id: IntelligenceResult['providerId'];
      provider_name: string;
      role_description: string;
      status: IntelligenceResult['status'];
      verdict: IntelligenceResult['verdict'];
      threat_matches: number;
      response_time_ms: number | null;
      summary: string;
      details_json: string;
      error_message: string | null;
      queried_at: string;
    }>;

  const indRows = db
    .prepare('SELECT * FROM technical_indicators WHERE investigation_id = ? ORDER BY id ASC')
    .all(id) as Array<{
      id: string;
      layer: TechnicalIndicator['layer'];
      code: string;
      title: string;
      description: string;
      severity: TechnicalIndicator['severity'];
      category: TechnicalIndicator['category'];
      raw_weight: number;
      weight_applied: number;
      deduplicated: number;
      source: string;
      observed_at: string;
      metadata_json: string | null;
    }>;

  const riskRow = db
    .prepare('SELECT assessment_json FROM risk_assessments WHERE investigation_id = ?')
    .get(id) as { assessment_json: string } | undefined;

  const hypRows = db
    .prepare('SELECT * FROM investigator_hypotheses WHERE investigation_id = ? ORDER BY created_at DESC')
    .all(id) as Array<{
      id: string;
      investigation_id: string;
      hypothesis_text: string;
      evaluation: InvestigatorHypothesis['evaluation'];
      supporting_ids_json: string;
      contradictory_ids_json: string;
      missing_evidence_json: string;
      guidance_json: string;
      created_at: string;
    }>;

  const hintRows = db
    .prepare('SELECT * FROM investigation_hints WHERE investigation_id = ?')
    .all(id) as Array<{
      id: string;
      category: string;
      title: string;
      priority: InvestigationHint['priority'];
      rationale: string;
      next_steps_json: string;
    }>;

  const reportRow = db
    .prepare('SELECT * FROM reports WHERE investigation_id = ?')
    .get(id) as
    | {
        id: string;
        investigation_id: string;
        status: 'Draft' | 'Approved';
        investigator_remarks: string;
        approved_by: string | null;
        approved_at: string | null;
        generated_at: string;
      }
    | undefined;

  return {
    id: row.id,
    submittedUrl: row.submitted_url,
    normalizedUrl: row.normalized_url,
    analyzedDomain: row.analyzed_domain,
    createdAt: row.created_at,
    completedAt: row.completed_at,
    scanOptions: JSON.parse(row.scan_options_json),
    urlStructure: JSON.parse(row.url_structure_json) as UrlStructureAnalysis,
    domainAnalysis: JSON.parse(row.domain_analysis_json) as DomainAnalysis,
    websiteBehaviour: JSON.parse(row.website_behaviour_json) as WebsiteBehaviourAnalysis,
    intelligenceResults: intelRows.map((r) => ({
      providerId: r.provider_id,
      providerName: r.provider_name,
      role: r.role_description,
      status: r.status,
      queriedAt: r.queried_at,
      responseTimeMs: r.response_time_ms,
      threatMatches: r.threat_matches,
      verdict: r.verdict,
      summary: r.summary,
      error: r.error_message ?? undefined,
      details: JSON.parse(r.details_json),
    })),
    indicators: indRows.map((i) => ({
      id: i.id.includes(':') ? i.id.split(':')[1] : i.id,
      layer: i.layer,
      code: i.code,
      title: i.title,
      description: i.description,
      severity: i.severity,
      category: i.category,
      rawWeight: i.raw_weight,
      weightApplied: i.weight_applied,
      deduplicated: Boolean(i.deduplicated),
      source: i.source,
      observedAt: i.observed_at,
      metadata: i.metadata_json ? JSON.parse(i.metadata_json) : undefined,
    })),
    riskAssessment: riskRow
      ? (JSON.parse(riskRow.assessment_json) as RiskAssessment)
      : ({} as RiskAssessment),
    hypotheses: hypRows.map((h) => ({
      id: h.id,
      investigationId: h.investigation_id,
      hypothesisText: h.hypothesis_text,
      evaluation: h.evaluation,
      supportingIndicatorIds: JSON.parse(h.supporting_ids_json),
      contradictoryIndicatorIds: JSON.parse(h.contradictory_ids_json),
      missingEvidence: JSON.parse(h.missing_evidence_json),
      guidance: JSON.parse(h.guidance_json),
      createdAt: h.created_at,
    })),
    hints: hintRows.map((h) => ({
      id: h.id.includes(':') ? h.id.split(':')[1] : h.id,
      category: h.category,
      title: h.title,
      priority: h.priority,
      rationale: h.rationale,
      nextSteps: JSON.parse(h.next_steps_json),
    })),
    finalAssessment: JSON.parse(row.final_assessment_json) as FinalAssessment,
    report: reportRow
      ? {
          id: reportRow.id,
          investigationId: reportRow.investigation_id,
          status: reportRow.status,
          investigatorRemarks: reportRow.investigator_remarks,
          approvedBy: reportRow.approved_by,
          approvedAt: reportRow.approved_at,
          generatedAt: reportRow.generated_at,
        }
      : {
          id: 'RPT-DEFAULT',
          investigationId: row.id,
          status: 'Draft',
          investigatorRemarks: '',
          approvedBy: null,
          approvedAt: null,
          generatedAt: row.completed_at,
        },
  };
}

export function getInvestigationOwner(id: string): { exists: boolean; userId: string | null } {
  const row = db
    .prepare('SELECT user_id FROM investigations WHERE id = ?')
    .get(id) as { user_id: string | null } | undefined;
  if (!row) return { exists: false, userId: null };
  return { exists: true, userId: row.user_id ?? null };
}

export function listInvestigations(
  limit = 50,
  viewer?: { id: string; role: string }
): InvestigationSummary[] {
  const isAdmin = viewer?.role === 'admin';
  const rows = (
    viewer && !isAdmin
      ? db
          .prepare(`
            SELECT i.id, i.submitted_url, i.analyzed_domain, i.created_at,
                   i.final_assessment_json, r.score, r.classification, r.confidence,
                   COALESCE(rep.status, 'Draft') AS report_status,
                   (SELECT COUNT(*) FROM intelligence_results ir WHERE ir.investigation_id = i.id AND ir.status = 'CONNECTED') AS providers_queried,
                   (SELECT COUNT(*) FROM intelligence_results ir WHERE ir.investigation_id = i.id AND ir.status = 'CONNECTED' AND ir.threat_matches > 0) AS providers_matched
            FROM investigations i
            JOIN risk_assessments r ON r.investigation_id = i.id
            LEFT JOIN reports rep ON rep.investigation_id = i.id
            WHERE i.user_id IS NULL OR i.user_id = ?
            ORDER BY i.created_at DESC
            LIMIT ?
          `)
          .all(viewer.id, limit)
      : db
          .prepare(`
            SELECT i.id, i.submitted_url, i.analyzed_domain, i.created_at,
                   i.final_assessment_json, r.score, r.classification, r.confidence,
                   COALESCE(rep.status, 'Draft') AS report_status,
                   (SELECT COUNT(*) FROM intelligence_results ir WHERE ir.investigation_id = i.id AND ir.status = 'CONNECTED') AS providers_queried,
                   (SELECT COUNT(*) FROM intelligence_results ir WHERE ir.investigation_id = i.id AND ir.status = 'CONNECTED' AND ir.threat_matches > 0) AS providers_matched
            FROM investigations i
            JOIN risk_assessments r ON r.investigation_id = i.id
            LEFT JOIN reports rep ON rep.investigation_id = i.id
            ORDER BY i.created_at DESC
            LIMIT ?
          `)
          .all(limit)
  ) as Array<{
    id: string;
    submitted_url: string;
    analyzed_domain: string;
    created_at: string;
    final_assessment_json: string;
    score: number;
    classification: InvestigationSummary['riskClassification'];
    confidence: InvestigationSummary['confidence'];
    report_status: 'Draft' | 'Approved';
    providers_queried: number;
    providers_matched: number;
  }>;

  return rows.map((r) => {
    const fa = JSON.parse(r.final_assessment_json) as FinalAssessment;
    return {
      id: r.id,
      submittedUrl: r.submitted_url,
      analyzedDomain: r.analyzed_domain,
      createdAt: r.created_at,
      riskScore: r.score,
      riskClassification: r.classification,
      confidence: r.confidence,
      verdict: fa.verdict,
      providersQueried: r.providers_queried,
      providersMatched: r.providers_matched,
      reportStatus: r.report_status,
    };
  });
}

export function deleteInvestigation(id: string, actor = 'investigator'): boolean {
  const res = db.prepare('DELETE FROM investigations WHERE id = ?').run(id);
  if (res.changes > 0) {
    logAuditEvent(actor, 'INVESTIGATION_DELETED', 'investigation', id);
    return true;
  }
  return false;
}

export function addHypothesisToInvestigation(
  investigationId: string,
  hypothesisText: string
): InvestigationRecord | null {
  const record = getInvestigationById(investigationId);
  if (!record) return null;

  const newHyp = evaluateInvestigatorHypothesis({
    investigationId,
    hypothesisText,
    urlInfo: record.urlStructure,
    domainAnalysis: record.domainAnalysis,
    websiteBehaviour: record.websiteBehaviour,
    intelResults: record.intelligenceResults,
    indicators: record.indicators,
    riskAssessment: record.riskAssessment,
  });

  db.prepare(`
    INSERT INTO investigator_hypotheses (
      id, investigation_id, hypothesis_text, evaluation, supporting_ids_json,
      contradictory_ids_json, missing_evidence_json, guidance_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    newHyp.id,
    investigationId,
    newHyp.hypothesisText,
    newHyp.evaluation,
    JSON.stringify(newHyp.supportingIndicatorIds),
    JSON.stringify(newHyp.contradictoryIndicatorIds),
    JSON.stringify(newHyp.missingEvidence),
    JSON.stringify(newHyp.guidance),
    newHyp.createdAt
  );

  const updatedHypotheses = [newHyp, ...record.hypotheses];
  const updatedFinal = buildFinalAssessment({
    investigationId,
    urlInfo: record.urlStructure,
    domainAnalysis: record.domainAnalysis,
    intelResults: record.intelligenceResults,
    indicators: record.indicators,
    riskAssessment: record.riskAssessment,
    hypotheses: updatedHypotheses,
    hints: record.hints,
  });

  db.prepare('UPDATE investigations SET final_assessment_json = ? WHERE id = ?').run(
    JSON.stringify(updatedFinal),
    investigationId
  );

  logAuditEvent('investigator', 'HYPOTHESIS_EVALUATED', 'hypothesis', newHyp.id, {
    investigationId,
    evaluation: newHyp.evaluation,
  });

  return getInvestigationById(investigationId);
}

export function updateInvestigationReport(
  investigationId: string,
  payload: { investigatorRemarks?: string; approve?: boolean; approvedBy?: string }
): InvestigationRecord | null {
  const record = getInvestigationById(investigationId);
  if (!record) return null;

  const remarks =
    typeof payload.investigatorRemarks === 'string'
      ? payload.investigatorRemarks
      : record.report.investigatorRemarks;
  const status = payload.approve === true ? 'Approved' : payload.approve === false ? 'Draft' : record.report.status;
  const approvedAt = status === 'Approved' ? new Date().toISOString() : null;
  const approvedBy = status === 'Approved' ? payload.approvedBy || 'Lead Investigator' : null;

  db.prepare(`
    UPDATE reports
    SET investigator_remarks = ?, status = ?, approved_by = ?, approved_at = ?
    WHERE investigation_id = ?
  `).run(remarks, status, approvedBy, approvedAt, investigationId);

  logAuditEvent('investigator', 'REPORT_UPDATED', 'report', record.report.id, {
    investigationId,
    status,
  });

  return getInvestigationById(investigationId);
}

export async function runValidationSuite(): Promise<ValidationSuiteSummary> {
  const now = new Date().toISOString();

  interface FixtureCase {
    id: string;
    name: string;
    category: string;
    inputUrl: string;
    expectedPositive: boolean;
    expectedVerdictHint: string;
    skipExternalIntel: boolean;
    overrideIntelResults?: IntelligenceResult[];
    notes: string;
  }

  const makeFixtureIntel = (
    providerId: IntelligenceResult['providerId'],
    providerName: string,
    verdict: IntelligenceResult['verdict'],
    matches: number,
    summary: string,
    details: Record<string, unknown> = {}
  ): IntelligenceResult => ({
    providerId,
    providerName,
    role: 'Benchmark Fixture',
    status: 'CONNECTED',
    queriedAt: now,
    responseTimeMs: 42,
    threatMatches: matches,
    verdict,
    summary,
    details,
  });

  const fixtures: FixtureCase[] = [
    {
      id: 'TEST-01',
      name: 'Legitimate Official Domain',
      category: 'Benign Baseline',
      inputUrl: 'https://www.google.com/accounts',
      expectedPositive: false,
      expectedVerdictHint: 'LOW OBSERVED RISK',
      skipExternalIntel: true,
      notes: 'Verifies clean official brand domain without false positives.',
    },
    {
      id: 'TEST-02',
      name: 'Lookalike Typosquatting Domain',
      category: 'Brand Impersonation',
      inputUrl: 'https://login-paypa1-security.example/signin/verify',
      expectedPositive: true,
      expectedVerdictHint: 'HIGH-RISK / STRONGLY SUSPICIOUS',
      skipExternalIntel: true,
      notes: 'Safe .example fixture testing homoglyph folding (paypa1 -> paypal) + auth tokens without external network hits.',
    },
    {
      id: 'TEST-03',
      name: 'Suspicious Subdomain Stuffing',
      category: 'Subdomain Deception',
      inputUrl: 'https://accounts.google.com.security-verify-session.example/auth/login',
      expectedPositive: true,
      expectedVerdictHint: 'HIGH-RISK / SUSPICIOUS',
      skipExternalIntel: true,
      notes: 'Tests multi-label brand keyword placement in subdomains.',
    },
    {
      id: 'TEST-04',
      name: 'IP-Address Hosted Login URL',
      category: 'IP-Literal Hosting',
      inputUrl: 'http://198.51.100.42/banking/login.php?verify=account',
      expectedPositive: true,
      expectedVerdictHint: 'SUSPICIOUS / HIGH-RISK',
      skipExternalIntel: true,
      notes: 'Uses RFC 5737 TEST-NET-2 non-routable IP fixture; never fetched externally.',
    },
    {
      id: 'TEST-05',
      name: 'Percent-Encoded & Open Redirect URL',
      category: 'Obfuscation',
      inputUrl: 'https://portal-check.example/%6c%6f%67%69%6e/%76%65%72%69%66%79?next=https%3A%2F%2Fevil.example%2Fauth',
      expectedPositive: true,
      expectedVerdictHint: 'SUSPICIOUS',
      skipExternalIntel: true,
      notes: 'Tests percent-encoding obfuscation + open-redirect target detection.',
    },
    {
      id: 'TEST-06',
      name: 'Labelled Phishing URL (Authorized Benchmark)',
      category: 'Confirmed Phishing Fixture',
      inputUrl: 'https://chase-online-auth-update.example/login/verify',
      expectedPositive: true,
      expectedVerdictHint: 'CONFIRMED PHISHING MATCH',
      skipExternalIntel: false,
      overrideIntelResults: [
        makeFixtureIntel(
          'phishtank',
          'PhishTank Verification API',
          'malicious',
          1,
          'CONFIRMED PHISHING RECORD (Benchmark Fixture #PT-9901)',
          { inDatabase: true, verified: true, valid: true, phishId: 'BENCHMARK-PT-9901', verifiedAt: now }
        ),
        makeFixtureIntel(
          'google_safe_browsing',
          'Google Safe Browsing / Web Risk',
          'malicious',
          1,
          'Matched SOCIAL_ENGINEERING threat list (Benchmark Fixture)',
          { matches: [{ threatType: 'SOCIAL_ENGINEERING', matchedUrl: 'https://chase-online-auth-update.example/login/verify' }] }
        ),
      ],
      notes: 'Evaluates confirmed phishing verdict + multi-feed deduplication (suppresses double-counting).',
    },
    {
      id: 'TEST-07',
      name: 'Labelled Malware URL (Authorized Benchmark)',
      category: 'Known Malware Fixture',
      inputUrl: 'http://payload-dropper.example/invoice/document.exe',
      expectedPositive: true,
      expectedVerdictHint: 'KNOWN MALWARE URL',
      skipExternalIntel: false,
      overrideIntelResults: [
        makeFixtureIntel(
          'urlhaus',
          'URLhaus (abuse.ch)',
          'malicious',
          1,
          'Known malware-distribution URL (Benchmark Fixture: malware_download)',
          { queryStatus: 'ok', threatClassification: 'malware_download', urlStatus: 'online' }
        ),
      ],
      notes: 'Verifies URLhaus malware classification triggers KNOWN MALWARE URL.',
    },
    {
      id: 'TEST-08',
      name: 'Zero Threat Intel Match on Legitimate News Path',
      category: 'Benign / Clean TI Baseline',
      inputUrl: 'https://example.org/docs/getting-started',
      expectedPositive: false,
      expectedVerdictHint: 'LOW OBSERVED RISK',
      skipExternalIntel: false,
      overrideIntelResults: [
        makeFixtureIntel('virustotal', 'VirusTotal API v3', 'clean_observed', 0, '0 malicious detections'),
        makeFixtureIntel('google_safe_browsing', 'Google Safe Browsing / Web Risk', 'clean_observed', 0, 'No threat matches'),
        makeFixtureIntel('urlhaus', 'URLhaus (abuse.ch)', 'clean_observed', 0, 'Not listed in URLhaus'),
        makeFixtureIntel('phishtank', 'PhishTank Verification API', 'clean_observed', 0, 'Not in PhishTank'),
      ],
      notes: 'Verifies 4 connected clean sources report LOW OBSERVED RISK (not Inconclusive and not 0 sources).',
    },
    {
      id: 'TEST-09',
      name: 'Malformed / Invalid URL Input',
      category: 'Input Error Handling',
      inputUrl: 'not-a-valid-url://??',
      expectedPositive: false,
      expectedVerdictHint: 'INCONCLUSIVE',
      skipExternalIntel: true,
      notes: 'Verifies invalid URLs are rejected safely without crashing.',
    },
    {
      id: 'TEST-10',
      name: 'Unavailable External APIs Scenario',
      category: 'Offline Heuristic Resilience',
      inputUrl: 'https://appleid-support-unlock.example/account/verify?token=abc',
      expectedPositive: true,
      expectedVerdictHint: 'HIGH-RISK / SUSPICIOUS',
      skipExternalIntel: true,
      notes: 'Confirms Layer 1 + Layer 5 local heuristics detect impersonation when 0 external APIs are available.',
    },
  ];

  const cases: ValidationCaseResult[] = [];
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;

  for (const fx of fixtures) {
    const urlStructure = analyzeUrlStructure(fx.inputUrl);
    const domainAnalysis = await analyzeDomainAndInfra(urlStructure, true);
    const websiteBehaviour = await inspectWebsiteBehaviour(urlStructure, false, true);
    const intelResults = fx.overrideIntelResults
      ? fx.overrideIntelResults
      : await queryAllThreatIntel({
          url: fx.inputUrl,
          domain: urlStructure.registrableDomain,
          isIpLiteral: urlStructure.isIpLiteral,
          publicIps: [],
          allowVirusTotalSubmission: false,
          hasSensitiveParams: urlStructure.hasSensitiveQueryParams,
          skipExternal: true,
        });

    const { indicators, riskAssessment } = buildIndicatorsAndScore({
      urlInfo: urlStructure,
      domainAnalysis,
      websiteBehaviour,
      intelResults,
    });

    const hints = generateInvestigationHints({
      urlInfo: urlStructure,
      domainAnalysis,
      websiteBehaviour,
      intelResults,
      indicators,
    });

    const finalAssessment = buildFinalAssessment({
      investigationId: fx.id,
      urlInfo: urlStructure,
      domainAnalysis,
      intelResults,
      indicators,
      riskAssessment,
      hypotheses: [],
      hints,
    });

    const positiveVerdicts = new Set([
      'CONFIRMED PHISHING MATCH',
      'KNOWN MALWARE URL',
      'HIGH-RISK / STRONGLY SUSPICIOUS',
      'SUSPICIOUS',
    ]);
    const predictedPositive = positiveVerdicts.has(finalAssessment.verdict);

    let passedExpectation = predictedPositive === fx.expectedPositive;
    if (fx.id === 'TEST-09') {
      passedExpectation = finalAssessment.verdict === 'INCONCLUSIVE';
    } else if (fx.id === 'TEST-06') {
      passedExpectation = finalAssessment.verdict === 'CONFIRMED PHISHING MATCH';
    } else if (fx.id === 'TEST-07') {
      passedExpectation = finalAssessment.verdict === 'KNOWN MALWARE URL';
    }

    // Confusion matrix computed over valid labelled fixtures (excluding invalid syntax test TEST-09)
    if (fx.id !== 'TEST-09') {
      if (fx.expectedPositive && predictedPositive) tp++;
      else if (!fx.expectedPositive && !predictedPositive) tn++;
      else if (!fx.expectedPositive && predictedPositive) fp++;
      else if (fx.expectedPositive && !predictedPositive) fn++;
    }

    cases.push({
      id: fx.id,
      name: fx.name,
      category: fx.category,
      inputUrl: fx.inputUrl,
      expectedPositive: fx.expectedPositive,
      predictedPositive,
      expectedVerdictHint: fx.expectedVerdictHint,
      actualVerdict: finalAssessment.verdict,
      riskScore: riskAssessment.score,
      confidence: riskAssessment.confidence,
      providersQueried: riskAssessment.sourceCoverage.queriedSuccessfully,
      providersMatched: riskAssessment.sourceCoverage.reportingMatches,
      passedExpectation,
      notes: fx.notes,
    });
  }

  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : null;
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : null;
  const falsePositiveRate = fp + tn > 0 ? Number((fp / (fp + tn)).toFixed(4)) : null;
  const falseNegativeRate = fn + tp > 0 ? Number((fn / (fn + tp)).toFixed(4)) : null;

  return {
    executedAt: now,
    totalCases: cases.length,
    passedCases: cases.filter((c) => c.passedExpectation).length,
    truePositives: tp,
    trueNegatives: tn,
    falsePositives: fp,
    falseNegatives: fn,
    precision,
    recall,
    falsePositiveRate,
    falseNegativeRate,
    cases,
  };
}
