import { GoogleGenAI, ThinkingLevel } from '@google/genai';
import type { InvestigationRecord } from '../src/types/phishguard.ts';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('GEMINI_API_KEY is not configured in server environment secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export async function askInvestigatorAssistant(params: {
  investigation: InvestigationRecord;
  question: string;
}): Promise<{ answer: string; model: string }> {
  const { investigation, question } = params;
  const ai = getGeminiClient();

  const evidenceContext = {
    investigationId: investigation.id,
    submittedUrl: investigation.submittedUrl,
    analyzedDomain: investigation.analyzedDomain,
    finalVerdict: investigation.finalAssessment.verdict,
    riskScore: investigation.riskAssessment.score,
    riskClassification: investigation.riskAssessment.classification,
    analysisConfidence: investigation.riskAssessment.confidence,
    confidenceExplanation: investigation.riskAssessment.confidenceExplanation,
    missingChecks: investigation.riskAssessment.missingChecks,
    urlStructure: investigation.urlStructure,
    domainAnalysis: {
      dnsResolved: investigation.domainAnalysis.dnsResolved,
      publicIps: investigation.domainAnalysis.publicIps,
      hasSpf: investigation.domainAnalysis.hasSpf,
      hasDmarc: investigation.domainAnalysis.hasDmarc,
      rdapAvailable: investigation.domainAnalysis.rdapAvailable,
      domainRegisteredAt: investigation.domainAnalysis.domainRegisteredAt,
      domainAgeDays: investigation.domainAnalysis.domainAgeDays,
      registrar: investigation.domainAnalysis.registrar,
      tlsInspected: investigation.domainAnalysis.tlsInspected,
      tlsValid: investigation.domainAnalysis.tlsValid,
      tlsIssuer: investigation.domainAnalysis.tlsIssuer,
      tlsValidFrom: investigation.domainAnalysis.tlsValidFrom,
      brandSimilarityMatches: investigation.domainAnalysis.brandSimilarityMatches,
    },
    websiteBehaviour: investigation.websiteBehaviour,
    threatIntelligence: investigation.intelligenceResults.map((r) => ({
      provider: r.providerName,
      status: r.status,
      verdict: r.verdict,
      threatMatches: r.threatMatches,
      summary: r.summary,
      details: r.details,
    })),
    technicalIndicators: investigation.indicators.map((ind) => ({
      id: ind.id,
      layer: ind.layer,
      code: ind.code,
      title: ind.title,
      description: ind.description,
      severity: ind.severity,
      category: ind.category,
      weightApplied: ind.weightApplied,
      deduplicated: ind.deduplicated,
      source: ind.source,
    })),
    hypotheses: investigation.hypotheses,
  };

  const systemInstruction = `You are a Principal DFIR & Phishing Investigation Assistant inside PhishGuard AI 2.0.
Strict Grounding & Forensic Integrity Rules:
1. Reference ONLY facts, indicator IDs (e.g., [IND-01]), provider names, and technical fields present in the provided EVIDENCE_JSON.
2. NEVER fabricate threat intelligence matches, DNS records, registration dates, certificates, or findings not in EVIDENCE_JSON.
3. NEVER blindly agree with the investigator's hypothesis to be polite. If a hypothesis is unsupported, contradicted, or lacks required evidence, state that explicitly and cite the exact contradictory or missing items.
4. Distinguish clearly between: (a) confirmed external threat intel, (b) local technical/heuristic indicators, (c) shared IP reputation vs website intent, and (d) domain registration date vs TLS certificate issuance date.
5. Never claim criminal intent or identify an attacker/threat actor.
6. Provide concise, structured, evidence-cited forensic reasoning (under 350 words).`;

  const prompt = `EVIDENCE_JSON:
${JSON.stringify(evidenceContext, null, 2)}

INVESTIGATOR_QUESTION:
${question}`;

  const model = 'gemini-4-hydrogen';
  const response = await ai.models.generateContent({
    model,
    contents: prompt,
    config: {
      systemInstruction,
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
    },
  });

  return {
    answer: response.text || 'No response text was generated.',
    model,
  };
}
